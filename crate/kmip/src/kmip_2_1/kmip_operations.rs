use std::{
    fmt::{self, Display},
    ops::Not,
};

use kmip_derive::{KmipEnumDeserialize, KmipEnumSerialize, kmip_enum};
use num_bigint_dig::BigInt;
use serde::{Deserialize, Serialize};
use strum::Display;
use time::OffsetDateTime;

use super::{
    kmip_attributes::{Attribute, Attributes},
    kmip_data_structures::{
        CapabilityInformation, DefaultsInformation, DerivationParameters, ExtensionInformation,
        KeyWrappingSpecification, ServerInformation, SupportedProtectionStorageMasks,
    },
    kmip_objects::{Certificate, Object, ObjectType},
    kmip_types::{
        AdjustmentType, AdjustmentValue, AttributeReference, CertificateRequestType,
        CryptographicParameters, DerivationMethod, KeyCompressionType, KeyFormatType,
        ObjectGroupMember, OperationEnumeration, ProtectionStorageMasks, QueryFunction,
        SplitKeyMethod, StorageStatusMask, UniqueIdentifier, UsageLimits, ValidityIndicator,
    },
};
use crate::{
    Deserializer, SensitiveBytes, Serializer,
    error::KmipError,
    kmip_0::{
        kmip_data_structures::ValidationInformation,
        kmip_operations::{DiscoverVersions, DiscoverVersionsResponse},
        kmip_types::{
            AttestationType, CryptographicUsageMask, Direction, KeyWrapType, RevocationReason,
            SecretDataType, Ticket,
        },
    },
    kmip_2_1::kmip_data_structures::{ProfileInformation, RNGParameters},
    len_display::LenDisplay,
    ttlv::Interval,
};

/// Implements `Display` for KMIP operation structs with required and optional fields.
///
/// # Syntax
/// ```ignore
/// impl_display!(StructName, "DisplayName", {
///     req field_name,       // required field (always displayed)
///     opt field_name,       // optional field (displayed only if Some)
///     req_debug field_name, // required field displayed with Debug
///     req_len field_name,   // required byte string, only its length is displayed
///     opt_len field_name,   // optional byte string, only its length is displayed (skipped if None)
/// });
/// ```
macro_rules! impl_display {
    ($ty:ty, $name:expr, { $($kind:ident $field:ident),* $(,)? }) => {
        impl fmt::Display for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!($name, " {{"))?;
                $(impl_display!(@field f, self, $kind, $field);)*
                write!(f, "}}")
            }
        }
    };
    (@field $f:ident, $self:ident, req, $field:ident) => {
        write!($f, concat!("  ", stringify!($field), ": {}"), $self.$field)?;
    };
    (@field $f:ident, $self:ident, opt, $field:ident) => {
        if let Some(v) = &$self.$field {
            write!($f, concat!("  ", stringify!($field), ": {}"), v)?;
        }
    };
    (@field $f:ident, $self:ident, req_debug, $field:ident) => {
        write!($f, concat!("  ", stringify!($field), ": {:?}"), $self.$field)?;
    };
    // Byte strings (plaintext, ciphertext, IV, tag, MAC, signature, seed, ...) are never written
    // to a string, so a `{request}` log line cannot leak them: only their length is shown.
    (@field $f:ident, $self:ident, req_len, $field:ident) => {
        write!($f, concat!("  ", stringify!($field), ": {}"), $self.$field.len_display())?;
    };
    (@field $f:ident, $self:ident, opt_len, $field:ident) => {
        if let Some(v) = &$self.$field {
            write!($f, concat!("  ", stringify!($field), ": {}"), v.len_display())?;
        }
    };
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(untagged)]
pub enum Operation {
    Activate(Activate),
    ActivateResponse(ActivateResponse),
    AddAttribute(AddAttribute),
    AddAttributeResponse(AddAttributeResponse),
    AdjustAttribute(AdjustAttribute),
    AdjustAttributeResponse(AdjustAttributeResponse),
    Archive(Archive),
    ArchiveResponse(ArchiveResponse),
    Certify(Box<Certify>),
    CertifyResponse(CertifyResponse),
    Check(Check),
    CheckResponse(CheckResponse),
    Create(Box<Create>),
    CreateKeyPair(Box<CreateKeyPair>),
    CreateKeyPairResponse(CreateKeyPairResponse),
    CreateResponse(CreateResponse),
    CreateSplitKey(Box<CreateSplitKey>),
    CreateSplitKeyResponse(CreateSplitKeyResponse),
    Decrypt(Box<Decrypt>),
    DecryptResponse(DecryptResponse),
    DeleteAttribute(DeleteAttribute),
    DeleteAttributeResponse(DeleteAttributeResponse),
    DeriveKey(Box<DeriveKey>),
    DeriveKeyResponse(DeriveKeyResponse),
    Destroy(Destroy),
    DestroyResponse(DestroyResponse),
    DiscoverVersions(DiscoverVersions),
    DiscoverVersionsResponse(DiscoverVersionsResponse),
    Encrypt(Box<Encrypt>),
    EncryptResponse(EncryptResponse),
    Export(Export),
    ExportResponse(Box<ExportResponse>),
    Get(Get),
    GetAttributeList(GetAttributeList),
    GetAttributeListResponse(GetAttributeListResponse),
    GetAttributes(GetAttributes),
    GetAttributesResponse(Box<GetAttributesResponse>),
    GetConstraints(GetConstraints),
    GetConstraintsResponse(GetConstraintsResponse),
    GetResponse(Box<GetResponse>),
    GetUsageAllocation(GetUsageAllocation),
    GetUsageAllocationResponse(GetUsageAllocationResponse),
    Hash(Hash),
    HashResponse(HashResponse),
    Import(Box<Import>),
    ImportResponse(ImportResponse),
    #[cfg(feature = "interop")]
    Interop(Interop),
    #[cfg(feature = "interop")]
    InteropResponse(InteropResponse),
    JoinSplitKey(Box<JoinSplitKey>),
    JoinSplitKeyResponse(JoinSplitKeyResponse),
    Locate(Box<Locate>),
    LocateResponse(LocateResponse),
    Log(Log),
    LogResponse(LogResponse),
    Login(Login),
    LoginResponse(LoginResponse),
    Logout(Logout),
    LogoutResponse(LogoutResponse),
    MAC(MAC),
    MACResponse(MACResponse),
    MACVerify(MACVerify),
    MACVerifyResponse(MACVerifyResponse),
    ModifyAttribute(ModifyAttribute),
    ModifyAttributeResponse(ModifyAttributeResponse),
    PKCS11(PKCS11),
    PKCS11Response(PKCS11Response),
    Ping(Ping),
    PingResponse(PingResponse),
    Query(Query),
    QueryResponse(Box<QueryResponse>),
    ReCertify(Box<ReCertify>),
    ReCertifyResponse(ReCertifyResponse),
    Recover(Recover),
    RecoverResponse(RecoverResponse),
    ReKey(Box<ReKey>),
    ReKeyKeyPair(Box<ReKeyKeyPair>),
    ReKeyKeyPairResponse(ReKeyKeyPairResponse),
    ReKeyResponse(ReKeyResponse),
    Register(Box<Register>),
    RegisterResponse(RegisterResponse),
    Revoke(Revoke),
    RevokeResponse(RevokeResponse),
    RNGRetrieve(RNGRetrieve),
    RNGRetrieveResponse(RNGRetrieveResponse),
    RNGSeed(RNGSeed),
    RNGSeedResponse(RNGSeedResponse),
    SetConstraints(SetConstraints),
    SetConstraintsResponse(SetConstraintsResponse),
    SetAttribute(SetAttribute),
    SetAttributeResponse(SetAttributeResponse),
    SetDefaults(SetDefaults),
    SetDefaultsResponse(SetDefaultsResponse),
    Sign(Sign),
    SignResponse(SignResponse),
    SignatureVerify(SignatureVerify),
    SignatureVerifyResponse(SignatureVerifyResponse),
    Validate(Validate),
    ValidateResponse(ValidateResponse),
}

impl Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Operation {{")?;
        match self {
            Self::Activate(op) => write!(f, "{op}")?,
            Self::ActivateResponse(op) => write!(f, "{op}")?,
            Self::AddAttribute(op) => write!(f, "{op}")?,
            Self::AddAttributeResponse(op) => write!(f, "{op}")?,
            Self::AdjustAttribute(op) => write!(f, "{op}")?,
            Self::AdjustAttributeResponse(op) => write!(f, "{op}")?,
            Self::Archive(op) => write!(f, "{op}")?,
            Self::ArchiveResponse(op) => write!(f, "{op}")?,
            Self::Certify(op) => write!(f, "{op}")?,
            Self::CertifyResponse(op) => write!(f, "{op}")?,
            Self::Check(op) => write!(f, "{op}")?,
            Self::CheckResponse(op) => write!(f, "{op}")?,
            Self::Create(op) => write!(f, "{op}")?,
            Self::CreateKeyPair(op) => write!(f, "{op}")?,
            Self::CreateKeyPairResponse(op) => write!(f, "{op}")?,
            Self::CreateResponse(op) => write!(f, "{op}")?,
            Self::CreateSplitKey(op) => write!(f, "{op}")?,
            Self::CreateSplitKeyResponse(op) => write!(f, "{op}")?,
            Self::Decrypt(op) => write!(f, "{op}")?,
            Self::DecryptResponse(op) => write!(f, "{op}")?,
            Self::DeleteAttribute(op) => write!(f, "{op}")?,
            Self::DeleteAttributeResponse(op) => write!(f, "{op}")?,
            Self::DeriveKey(op) => write!(f, "{op}")?,
            Self::DeriveKeyResponse(op) => write!(f, "{op}")?,
            Self::Destroy(op) => write!(f, "{op}")?,
            Self::DestroyResponse(op) => write!(f, "{op}")?,
            Self::DiscoverVersions(op) => write!(f, "{op}")?,
            Self::DiscoverVersionsResponse(op) => {
                write!(f, "{op}")?;
            }
            Self::Encrypt(op) => write!(f, "{op}")?,
            Self::EncryptResponse(op) => write!(f, "{op}")?,
            Self::Export(op) => write!(f, "{op}")?,
            Self::ExportResponse(op) => write!(f, "{op}")?,
            Self::Get(op) => write!(f, "{op}")?,
            Self::GetAttributeList(op) => write!(f, "{op}")?,
            Self::GetAttributeListResponse(op) => {
                write!(f, "{op}")?;
            }
            Self::GetAttributes(op) => write!(f, "{op}")?,
            Self::GetAttributesResponse(op) => write!(f, "{op}")?,
            Self::GetResponse(op) => write!(f, "{op}")?,
            Self::GetConstraints(op) => write!(f, "{op}")?,
            Self::GetConstraintsResponse(op) => write!(f, "{op}")?,
            Self::GetUsageAllocation(op) => write!(f, "{op}")?,
            Self::GetUsageAllocationResponse(op) => write!(f, "{op}")?,
            Self::Hash(op) => write!(f, "{op}")?,
            Self::HashResponse(op) => write!(f, "{op}")?,
            Self::Import(op) => write!(f, "{op}")?,
            Self::ImportResponse(op) => write!(f, "{op}")?,
            #[cfg(feature = "interop")]
            Self::Interop(op) => write!(f, "{op}")?,
            #[cfg(feature = "interop")]
            Self::InteropResponse(op) => write!(f, "{op}")?,
            Self::JoinSplitKey(op) => write!(f, "{op}")?,
            Self::JoinSplitKeyResponse(op) => write!(f, "{op}")?,
            Self::Locate(op) => write!(f, "{op}")?,
            Self::LocateResponse(op) => write!(f, "{op}")?,
            Self::Log(op) => write!(f, "{op}")?,
            Self::LogResponse(op) => write!(f, "{op}")?,
            Self::Login(op) => write!(f, "{op}")?,
            Self::LoginResponse(op) => write!(f, "{op}")?,
            Self::Logout(op) => write!(f, "{op}")?,
            Self::LogoutResponse(op) => write!(f, "{op}")?,
            Self::MAC(op) => write!(f, "{op}")?,
            Self::MACResponse(op) => write!(f, "{op}")?,
            Self::MACVerify(op) => write!(f, "{op}")?,
            Self::MACVerifyResponse(op) => write!(f, "{op}")?,
            Self::ModifyAttribute(op) => write!(f, "{op}")?,
            Self::ModifyAttributeResponse(op) => write!(f, "{op}")?,
            Self::PKCS11(op) => write!(f, "{op}")?,
            Self::PKCS11Response(op) => write!(f, "{op}")?,
            Self::Ping(op) => write!(f, "{op}")?,
            Self::PingResponse(op) => write!(f, "{op}")?,
            Self::Query(op) => write!(f, "{op}")?,
            Self::QueryResponse(op) => write!(f, "{op}")?,
            Self::ReCertify(op) => write!(f, "{op}")?,
            Self::ReCertifyResponse(op) => write!(f, "{op}")?,
            Self::Recover(op) => write!(f, "{op}")?,
            Self::RecoverResponse(op) => write!(f, "{op}")?,
            Self::ReKey(op) => write!(f, "{op}")?,
            Self::ReKeyKeyPair(op) => write!(f, "{op}")?,
            Self::ReKeyKeyPairResponse(op) => write!(f, "{op}")?,
            Self::ReKeyResponse(op) => write!(f, "{op}")?,
            Self::Register(op) => write!(f, "{op}")?,
            Self::RegisterResponse(op) => write!(f, "{op}")?,
            Self::Revoke(op) => write!(f, "{op}")?,
            Self::RevokeResponse(op) => write!(f, "{op}")?,
            Self::RNGRetrieve(op) => write!(f, "{op}")?,
            Self::RNGRetrieveResponse(op) => write!(f, "{op}")?,
            Self::RNGSeed(op) => write!(f, "{op}")?,
            Self::RNGSeedResponse(op) => write!(f, "{op}")?,
            Self::SetConstraints(op) => write!(f, "{op}")?,
            Self::SetConstraintsResponse(op) => write!(f, "{op}")?,
            Self::SetAttribute(op) => write!(f, "{op}")?,
            Self::SetAttributeResponse(op) => write!(f, "{op}")?,
            Self::SetDefaults(op) => write!(f, "{op}")?,
            Self::SetDefaultsResponse(op) => write!(f, "{op}")?,
            Self::Sign(op) => write!(f, "{op}")?,
            Self::SignResponse(op) => write!(f, "{op}")?,
            Self::SignatureVerify(op) => write!(f, "{op}")?,
            Self::SignatureVerifyResponse(op) => write!(f, "{op}")?,
            Self::Validate(op) => write!(f, "{op}")?,
            Self::ValidateResponse(op) => write!(f, "{op}")?,
        }
        write!(f, "}}")?;
        Ok(())
    }
}

impl Operation {
    #[must_use]
    pub const fn direction(&self) -> Direction {
        match self {
            // All Response variants
            Self::ActivateResponse(_)
            | Self::AddAttributeResponse(_)
            | Self::AdjustAttributeResponse(_)
            | Self::ArchiveResponse(_)
            | Self::CertifyResponse(_)
            | Self::CheckResponse(_)
            | Self::CreateKeyPairResponse(_)
            | Self::CreateResponse(_)
            | Self::CreateSplitKeyResponse(_)
            | Self::DecryptResponse(_)
            | Self::DeleteAttributeResponse(_)
            | Self::DeriveKeyResponse(_)
            | Self::DestroyResponse(_)
            | Self::DiscoverVersionsResponse(_)
            | Self::EncryptResponse(_)
            | Self::ExportResponse(_)
            | Self::GetAttributeListResponse(_)
            | Self::GetConstraintsResponse(_)
            | Self::GetAttributesResponse(_)
            | Self::GetResponse(_)
            | Self::GetUsageAllocationResponse(_)
            | Self::HashResponse(_)
            | Self::ImportResponse(_)
            | Self::JoinSplitKeyResponse(_)
            | Self::LocateResponse(_)
            | Self::LoginResponse(_)
            | Self::LogoutResponse(_)
            | Self::LogResponse(_)
            | Self::MACResponse(_)
            | Self::MACVerifyResponse(_)
            | Self::ModifyAttributeResponse(_)
            | Self::PKCS11Response(_)
            | Self::PingResponse(_)
            | Self::QueryResponse(_)
            | Self::ReCertifyResponse(_)
            | Self::RecoverResponse(_)
            | Self::ReKeyKeyPairResponse(_)
            | Self::ReKeyResponse(_)
            | Self::RegisterResponse(_)
            | Self::RevokeResponse(_)
            | Self::RNGRetrieveResponse(_)
            | Self::RNGSeedResponse(_)
            | Self::SetConstraintsResponse(_)
            | Self::SetAttributeResponse(_)
            | Self::SetDefaultsResponse(_)
            | Self::SignResponse(_)
            | Self::SignatureVerifyResponse(_)
            | Self::ValidateResponse(_) => Direction::Response,
            #[cfg(feature = "interop")]
            Self::InteropResponse(_) => Direction::Response,
            // All Request variants
            _ => Direction::Request,
        }
    }

    #[must_use]
    pub const fn operation_enum(&self) -> OperationEnumeration {
        match self {
            // Alphabetical by operation name
            Self::Activate(_) | Self::ActivateResponse(_) => OperationEnumeration::Activate,
            Self::AddAttribute(_) | Self::AddAttributeResponse(_) => {
                OperationEnumeration::AddAttribute
            }
            Self::AdjustAttribute(_) | Self::AdjustAttributeResponse(_) => {
                OperationEnumeration::AdjustAttribute
            }
            Self::Archive(_) | Self::ArchiveResponse(_) => OperationEnumeration::Archive,
            Self::Certify(_) | Self::CertifyResponse(_) => OperationEnumeration::Certify,
            Self::Check(_) | Self::CheckResponse(_) => OperationEnumeration::Check,
            Self::Create(_) | Self::CreateResponse(_) => OperationEnumeration::Create,
            Self::CreateKeyPair(_) | Self::CreateKeyPairResponse(_) => {
                OperationEnumeration::CreateKeyPair
            }
            Self::CreateSplitKey(_) | Self::CreateSplitKeyResponse(_) => {
                OperationEnumeration::CreateSplitKey
            }
            Self::Decrypt(_) | Self::DecryptResponse(_) => OperationEnumeration::Decrypt,
            Self::DeleteAttribute(_) | Self::DeleteAttributeResponse(_) => {
                OperationEnumeration::DeleteAttribute
            }
            Self::DeriveKey(_) | Self::DeriveKeyResponse(_) => OperationEnumeration::DeriveKey,
            Self::Destroy(_) | Self::DestroyResponse(_) => OperationEnumeration::Destroy,
            Self::DiscoverVersions(_) | Self::DiscoverVersionsResponse(_) => {
                OperationEnumeration::DiscoverVersions
            }
            Self::Encrypt(_) | Self::EncryptResponse(_) => OperationEnumeration::Encrypt,
            Self::Export(_) | Self::ExportResponse(_) => OperationEnumeration::Export,
            Self::GetConstraints(_) | Self::GetConstraintsResponse(_) => {
                OperationEnumeration::GetConstraints
            }
            Self::Get(_) | Self::GetResponse(_) => OperationEnumeration::Get,
            Self::GetAttributeList(_) | Self::GetAttributeListResponse(_) => {
                OperationEnumeration::GetAttributeList
            }
            Self::GetAttributes(_) | Self::GetAttributesResponse(_) => {
                OperationEnumeration::GetAttributes
            }
            Self::GetUsageAllocation(_) | Self::GetUsageAllocationResponse(_) => {
                OperationEnumeration::GetUsageAllocation
            }
            Self::Hash(_) | Self::HashResponse(_) => OperationEnumeration::Hash,
            Self::Import(_) | Self::ImportResponse(_) => OperationEnumeration::Import,
            Self::JoinSplitKey(_) | Self::JoinSplitKeyResponse(_) => {
                OperationEnumeration::JoinSplitKey
            }
            Self::Locate(_) | Self::LocateResponse(_) => OperationEnumeration::Locate,
            Self::Login(_) | Self::LoginResponse(_) => OperationEnumeration::Login,
            Self::Logout(_) | Self::LogoutResponse(_) => OperationEnumeration::Logout,
            Self::Log(_) | Self::LogResponse(_) => OperationEnumeration::Log,
            Self::MAC(_) | Self::MACResponse(_) => OperationEnumeration::MAC,
            Self::MACVerify(_) | Self::MACVerifyResponse(_) => OperationEnumeration::MACVerify,
            Self::ModifyAttribute(_) | Self::ModifyAttributeResponse(_) => {
                OperationEnumeration::ModifyAttribute
            }
            Self::PKCS11(_) | Self::PKCS11Response(_) => OperationEnumeration::PKCS11,
            Self::Ping(_) | Self::PingResponse(_) => OperationEnumeration::Ping,
            Self::Query(_) | Self::QueryResponse(_) => OperationEnumeration::Query,
            Self::ReCertify(_) | Self::ReCertifyResponse(_) => OperationEnumeration::ReCertify,
            Self::Recover(_) | Self::RecoverResponse(_) => OperationEnumeration::Recover,
            Self::Register(_) | Self::RegisterResponse(_) => OperationEnumeration::Register,
            Self::ReKey(_) | Self::ReKeyResponse(_) => OperationEnumeration::ReKey,
            Self::ReKeyKeyPair(_) | Self::ReKeyKeyPairResponse(_) => {
                OperationEnumeration::ReKeyKeyPair
            }
            Self::Revoke(_) | Self::RevokeResponse(_) => OperationEnumeration::Revoke,
            Self::RNGRetrieve(_) | Self::RNGRetrieveResponse(_) => {
                OperationEnumeration::RNGRetrieve
            }
            Self::RNGSeed(_) | Self::RNGSeedResponse(_) => OperationEnumeration::RNGSeed,
            Self::SetConstraints(_) | Self::SetConstraintsResponse(_) => {
                OperationEnumeration::SetConstraints
            }
            Self::SetAttribute(_) | Self::SetAttributeResponse(_) => {
                OperationEnumeration::SetAttribute
            }
            Self::SetDefaults(_) | Self::SetDefaultsResponse(_) => {
                OperationEnumeration::SetDefaults
            }
            Self::Sign(_) | Self::SignResponse(_) => OperationEnumeration::Sign,
            Self::SignatureVerify(_) | Self::SignatureVerifyResponse(_) => {
                OperationEnumeration::SignatureVerify
            }
            Self::Validate(_) | Self::ValidateResponse(_) => OperationEnumeration::Validate,
            #[cfg(feature = "interop")]
            Self::Interop(_) | Self::InteropResponse(_) => OperationEnumeration::Interop,
        }
    }
}

/// This operation enables the server to perform a PKCS#11 operation.
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct PKCS11 {
    /// Name of the PKCS#11 interface (KMIP 2.1 Table 273). Absent means the default V3.0 interface.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "PKCS11Interface"
    )]
    pub pkcs11_interface: Option<String>,
    // Accept historical / profile vector forms: PKCS11Function, Pkcs11Function, PKCS_11Function, Pkcs_11Function
    #[serde(
        skip_serializing_if = "Option::is_none",
        rename = "PKCS11Function",
        alias = "Pkcs11Function",
        alias = "PKCS_11Function",
        alias = "Pkcs_11Function"
    )]
    pub pkcs11_function: Option<PKCS11Function>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        rename = "PKCS11InputParameters",
        alias = "Pkcs11InputParameters",
        alias = "PKCS_11InputParameters",
        alias = "Pkcs_11InputParameters"
    )]
    pub pkcs11_input_parameters: Option<SensitiveBytes>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        rename = "CorrelationValue",
        alias = "correlation_value"
    )]
    pub correlation_value: Option<Vec<u8>>,
}

impl Display for PKCS11 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PKCS11 {{")?;
        if let Some(func) = &self.pkcs11_function {
            write!(f, "  PKCS11Function: {func:?}")?;
        } else {
            write!(f, "  PKCS11Function: None")?;
        }
        write!(
            f,
            "  PKCS11InputParameters: {}",
            self.pkcs11_input_parameters
                .as_ref()
                .map_or_else(|| "None".to_owned(), ToString::to_string)
        )?;
        write!(
            f,
            "  CorrelationValue: {}",
            self.correlation_value.len_display()
        )?;
        write!(f, "}}")?;
        Ok(())
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct PKCS11Response {
    /// Name of the PKCS#11 interface (KMIP 2.1 Table 274). Absent means the default V3.0 interface.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "PKCS11Interface"
    )]
    pub pkcs11_interface: Option<String>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        rename = "PKCS11Function",
        alias = "Pkcs11Function",
        alias = "PKCS_11Function",
        alias = "Pkcs_11Function"
    )]
    pub pkcs11_function: Option<PKCS11Function>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        rename = "PKCS11OutputParameters",
        alias = "Pkcs11OutputParameters",
        alias = "PKCS_11OutputParameters",
        alias = "Pkcs_11OutputParameters"
    )]
    pub pkcs11_output_parameters: Option<SensitiveBytes>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        rename = "PKCS11ReturnCode",
        alias = "Pkcs11ReturnCode",
        alias = "PKCS_11ReturnCode",
        alias = "Pkcs_11ReturnCode"
    )]
    pub pkcs11_return_code: Option<PKCS11ReturnCode>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        rename = "CorrelationValue",
        alias = "correlation_value"
    )]
    pub correlation_value: Option<Vec<u8>>,
}

impl Display for PKCS11Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PKCS11Response {{")?;
        if let Some(func) = &self.pkcs11_function {
            write!(f, "  PKCS11Function: {func:?}")?;
        } else {
            write!(f, "  PKCS11Function: None")?;
        }
        write!(
            f,
            "  PKCS11OutputParameters: {}",
            self.pkcs11_output_parameters
                .as_ref()
                .map_or_else(|| "None".to_owned(), ToString::to_string)
        )?;
        if let Some(code) = &self.pkcs11_return_code {
            write!(f, "  PKCS11ReturnCode: {code:?}")?;
        } else {
            write!(f, "  PKCS11ReturnCode: None")?;
        }
        write!(
            f,
            "  CorrelationValue: {}",
            self.correlation_value.len_display()
        )?;
        write!(f, "}}")?;
        Ok(())
    }
}

/// PKCS#11 Function enumeration (KMIP 2.1 §11.38): the 1-based offset of the
/// function in the `CK_FUNCTION_LIST_3_0` structure (the `version` member is not counted).
#[kmip_enum]
pub enum PKCS11Function {
    C_Initialize = 0x0000_0001,
    C_Finalize = 0x0000_0002,
    C_GetInfo = 0x0000_0003,
    C_GetFunctionList = 0x0000_0004,
    C_GetSlotList = 0x0000_0005,
    C_GetSlotInfo = 0x0000_0006,
    C_GetTokenInfo = 0x0000_0007,
    C_GetMechanismList = 0x0000_0008,
    C_GetMechanismInfo = 0x0000_0009,
    C_InitToken = 0x0000_000A,
    C_InitPIN = 0x0000_000B,
    C_SetPIN = 0x0000_000C,
    C_OpenSession = 0x0000_000D,
    C_CloseSession = 0x0000_000E,
    C_CloseAllSessions = 0x0000_000F,
    C_GetSessionInfo = 0x0000_0010,
    C_GetOperationState = 0x0000_0011,
    C_SetOperationState = 0x0000_0012,
    C_Login = 0x0000_0013,
    C_Logout = 0x0000_0014,
    C_CreateObject = 0x0000_0015,
    C_CopyObject = 0x0000_0016,
    C_DestroyObject = 0x0000_0017,
    C_GetObjectSize = 0x0000_0018,
    C_GetAttributeValue = 0x0000_0019,
    C_SetAttributeValue = 0x0000_001A,
    C_FindObjectsInit = 0x0000_001B,
    C_FindObjects = 0x0000_001C,
    C_FindObjectsFinal = 0x0000_001D,
    C_EncryptInit = 0x0000_001E,
    C_Encrypt = 0x0000_001F,
    C_EncryptUpdate = 0x0000_0020,
    C_EncryptFinal = 0x0000_0021,
    C_DecryptInit = 0x0000_0022,
    C_Decrypt = 0x0000_0023,
    C_DecryptUpdate = 0x0000_0024,
    C_DecryptFinal = 0x0000_0025,
    C_DigestInit = 0x0000_0026,
    C_Digest = 0x0000_0027,
    C_DigestUpdate = 0x0000_0028,
    C_DigestKey = 0x0000_0029,
    C_DigestFinal = 0x0000_002A,
    C_SignInit = 0x0000_002B,
    C_Sign = 0x0000_002C,
    C_SignUpdate = 0x0000_002D,
    C_SignFinal = 0x0000_002E,
    C_SignRecoverInit = 0x0000_002F,
    C_SignRecover = 0x0000_0030,
    C_VerifyInit = 0x0000_0031,
    C_Verify = 0x0000_0032,
    C_VerifyUpdate = 0x0000_0033,
    C_VerifyFinal = 0x0000_0034,
    C_VerifyRecoverInit = 0x0000_0035,
    C_VerifyRecover = 0x0000_0036,
    C_DigestEncryptUpdate = 0x0000_0037,
    C_DecryptDigestUpdate = 0x0000_0038,
    C_SignEncryptUpdate = 0x0000_0039,
    C_DecryptVerifyUpdate = 0x0000_003A,
    C_GenerateKey = 0x0000_003B,
    C_GenerateKeyPair = 0x0000_003C,
    C_WrapKey = 0x0000_003D,
    C_UnwrapKey = 0x0000_003E,
    C_DeriveKey = 0x0000_003F,
    C_SeedRandom = 0x0000_0040,
    C_GenerateRandom = 0x0000_0041,
    C_GetFunctionStatus = 0x0000_0042,
    C_CancelFunction = 0x0000_0043,
    C_WaitForSlotEvent = 0x0000_0044,
    C_GetInterfaceList = 0x0000_0045,
    C_GetInterface = 0x0000_0046,
    C_LoginUser = 0x0000_0047,
    C_SessionCancel = 0x0000_0048,
    C_MessageEncryptInit = 0x0000_0049,
    C_EncryptMessage = 0x0000_004A,
    C_EncryptMessageBegin = 0x0000_004B,
    C_EncryptMessageNext = 0x0000_004C,
    C_MessageEncryptFinal = 0x0000_004D,
    C_MessageDecryptInit = 0x0000_004E,
    C_DecryptMessage = 0x0000_004F,
    C_DecryptMessageBegin = 0x0000_0050,
    C_DecryptMessageNext = 0x0000_0051,
    C_MessageDecryptFinal = 0x0000_0052,
    C_MessageSignInit = 0x0000_0053,
    C_SignMessage = 0x0000_0054,
    C_SignMessageBegin = 0x0000_0055,
    C_SignMessageNext = 0x0000_0056,
    C_MessageSignFinal = 0x0000_0057,
    C_MessageVerifyInit = 0x0000_0058,
    C_VerifyMessage = 0x0000_0059,
    C_VerifyMessageBegin = 0x0000_005A,
    C_VerifyMessageNext = 0x0000_005B,
    C_MessageVerifyFinal = 0x0000_005C,
}

#[kmip_enum]
pub enum PKCS11ReturnCode {
    OK = 0x0000_0000,
    CKR_GENERAL_ERROR = 0x0000_0005,
    CKR_FUNCTION_NOT_SUPPORTED = 0x0000_0054,
    CKR_ARGUMENTS_BAD = 0x0000_0007,
    CKR_CRYPTOKI_NOT_INITIALIZED = 0x0000_0190,
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Log {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_message: Option<String>,
}

impl Display for Log {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Log {{")?;
        if let Some(msg) = &self.log_message {
            write!(f, "  LogMessage: {msg}")?;
        } else {
            write!(f, "  LogMessage: None")?;
        }
        write!(f, "}}")?;
        Ok(())
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Default, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct LogResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_message: Option<String>,
}

impl Display for LogResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LogResponse {{")?;
        if let Some(msg) = &self.log_message {
            write!(f, "  LogMessage: {msg}")?;
        } else {
            write!(f, "  LogMessage: None")?;
        }
        write!(f, "}}")?;
        Ok(())
    }
}

/// Object Types of a [`Constraint`] (KMIP 2.1 §7.6 Table 357).
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug, Default)]
#[serde(rename_all = "PascalCase")]
pub struct ObjectTypes {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub object_type: Vec<ObjectType>,
}

/// Object Groups of a [`Constraint`] (KMIP 2.1 §7.6 Table 357).
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug, Default)]
#[serde(rename_all = "PascalCase")]
pub struct ObjectGroups {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub object_group: Vec<String>,
}

/// A constraint applied to operations that create Managed Objects (KMIP 2.1 §7.6).
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug, Default)]
#[serde(rename_all = "PascalCase")]
pub struct Constraint {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_types: Option<ObjectTypes>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_groups: Option<ObjectGroups>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Attributes>,
}

/// A set of [`Constraint`] structures (KMIP 2.1 §7.7).
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug, Default)]
#[serde(rename_all = "PascalCase")]
pub struct Constraints {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub constraint: Vec<Constraint>,
}

impl Display for Constraints {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.constraint)
    }
}

/// Login (KMIP 2.1 §6.1.30): requests a ticket that authenticates future requests.
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug, Default)]
#[serde(rename_all = "PascalCase")]
pub struct Login {
    /// Lifetime of the ticket. Only the Interval form is modelled (not Date Time).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_time: Option<Interval>,
    /// Number of requests the ticket may authenticate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_count: Option<i32>,
    /// Usage limits of the operations performed with the ticket.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage_limits: Option<UsageLimits>,
}

impl_display!(Login, "Login", { opt lease_time, opt request_count, opt usage_limits });

/// Response to a [`Login`] request.
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct LoginResponse {
    pub ticket: Ticket,
}

impl Display for LoginResponse {
    // The ticket value is a bearer credential: never displayed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "LoginResponse {{ ticket_type: {}, ticket_value: {} }}",
            self.ticket.ticket_type,
            self.ticket.ticket_value.len_display()
        )
    }
}

/// Logout (KMIP 2.1 §6.1.31): invalidates a ticket issued by [`Login`].
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Logout {
    /// The ticket to invalidate.
    pub ticket: Ticket,
}

impl Display for Logout {
    // The ticket value is a bearer credential: never displayed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Logout {{ ticket_type: {} }}", self.ticket.ticket_type)
    }
}

/// Response to a [`Logout`] request (empty payload).
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug, Default)]
pub struct LogoutResponse;

impl Display for LogoutResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LogoutResponse {{}}")
    }
}

/// Set Constraints (KMIP 2.1 §6.1.52): sets the constraints applied to operations that
/// create Managed Objects. Absent Constraints clear them (as TC-MD-24-21 does).
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug, Default)]
#[serde(rename_all = "PascalCase")]
pub struct SetConstraints {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub constraints: Option<Constraints>,
}

impl_display!(SetConstraints, "SetConstraints", { opt constraints });

/// Response to a [`SetConstraints`] request (empty payload).
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug, Default)]
pub struct SetConstraintsResponse;

impl Display for SetConstraintsResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SetConstraintsResponse {{}}")
    }
}

/// Set Defaults (KMIP 2.1 §6.1.53): sets the defaults the server applies to objects it
/// creates. Absent Defaults Information clears them.
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug, Default)]
#[serde(rename_all = "PascalCase")]
pub struct SetDefaults {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub defaults_information: Option<DefaultsInformation>,
}

impl_display!(SetDefaults, "SetDefaults", { opt defaults_information });

/// Response to a [`SetDefaults`] request (empty payload).
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug, Default)]
pub struct SetDefaultsResponse;

impl Display for SetDefaultsResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SetDefaultsResponse {{}}")
    }
}

/// Archive (KMIP 2.1 §6.1.4): tells the server the object may be moved off-line. Only an
/// indication: the server policy decides what archiving does. Absent Unique Identifier means
/// the ID Placeholder.
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Archive {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_identifier: Option<UniqueIdentifier>,
}

impl_display!(Archive, "Archive", { opt unique_identifier });

/// Response to an [`Archive`] request.
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct ArchiveResponse {
    pub unique_identifier: UniqueIdentifier,
}

impl_display!(ArchiveResponse, "ArchiveResponse", { req unique_identifier });

/// Recover (KMIP 2.1 §6.1.42): asks the server to bring an archived object back on-line.
/// Absent Unique Identifier means the ID Placeholder.
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Recover {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_identifier: Option<UniqueIdentifier>,
}

impl_display!(Recover, "Recover", { opt unique_identifier });

/// Response to a [`Recover`] request.
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct RecoverResponse {
    pub unique_identifier: UniqueIdentifier,
}

impl_display!(RecoverResponse, "RecoverResponse", { req unique_identifier });

/// Adjust Attribute (KMIP 2.1 §6.1.3, Table 170): increments, decrements or negates the value
/// of a single-instance attribute. An absent Adjustment Value means the default amount
/// (1, or 1 second for a Date-Time); an absent Unique Identifier means the ID Placeholder.
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct AdjustAttribute {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_identifier: Option<UniqueIdentifier>,
    pub attribute_reference: AttributeReference,
    pub adjustment_type: AdjustmentType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adjustment_value: Option<AdjustmentValue>,
}

impl_display!(AdjustAttribute, "AdjustAttribute", {
    opt unique_identifier,
    req attribute_reference,
    req adjustment_type,
    opt adjustment_value,
});

/// Response to an [`AdjustAttribute`] request.
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct AdjustAttributeResponse {
    pub unique_identifier: UniqueIdentifier,
}

impl_display!(AdjustAttributeResponse, "AdjustAttributeResponse", { req unique_identifier });

/// Get Usage Allocation (KMIP 2.1 §6.1.23, Table 232): reserves `usage_limits_count` units of
/// the object's Usage Limits for client-side protection. Absent Unique Identifier means the
/// ID Placeholder.
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct GetUsageAllocation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_identifier: Option<UniqueIdentifier>,
    pub usage_limits_count: i64,
}

impl_display!(GetUsageAllocation, "GetUsageAllocation", {
    opt unique_identifier,
    req usage_limits_count,
});

/// Response to a [`GetUsageAllocation`] request.
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct GetUsageAllocationResponse {
    pub unique_identifier: UniqueIdentifier,
}

impl_display!(GetUsageAllocationResponse, "GetUsageAllocationResponse", {
    req unique_identifier
});

/// Get Constraints (KMIP 2.1 §6.1.22): returns the constraints applied to operations that
/// create Managed Objects (empty payload).
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug, Default)]
pub struct GetConstraints;

impl Display for GetConstraints {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GetConstraints {{}}")
    }
}

/// KMIP 2.1 §6.1.36 Ping: empty request checking the server is responsive.
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug, Default)]
pub struct Ping;

impl Display for Ping {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ping {{}}")
    }
}

/// Response to a [`Ping`] request: an empty payload.
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug, Default)]
pub struct PingResponse;

impl Display for PingResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PingResponse {{}}")
    }
}

/// Response to a [`GetConstraints`] request.
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug, Default)]
#[serde(rename_all = "PascalCase")]
pub struct GetConstraintsResponse {
    pub constraints: Constraints,
}

impl_display!(GetConstraintsResponse, "GetConstraintsResponse", { req constraints });

/// This operation informs the server about the status if interop tests.
/// It SHALL NOT be available in a production server. The Interop Operation uses three Interop Functions (Begin, End and Reset).
#[cfg(feature = "interop")]
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Interop {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interop_function: Option<InteropFunction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interop_identifier: Option<String>,
}

#[cfg(feature = "interop")]
impl Display for Interop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Interop {{")?;
        if let Some(func) = &self.interop_function {
            let func_str = match func {
                InteropFunction::Begin => "Begin",
                InteropFunction::End => "End",
                InteropFunction::Reset => "Reset",
            };
            write!(f, "  InteropFunction: {func_str}")?;
        } else {
            write!(f, "  InteropFunction: None")?;
        }
        if let Some(id) = &self.interop_identifier {
            write!(f, "  InteropIdentifier: {id}")?;
        } else {
            write!(f, "  InteropIdentifier: None")?;
        }
        write!(f, "}}")?;
        Ok(())
    }
}

#[cfg(feature = "interop")]
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
#[derive(Default)]
pub struct InteropResponse;

#[cfg(feature = "interop")]
impl Display for InteropResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "InteropResponse {{")?;
        write!(f, "}}")?;
        Ok(())
    }
}

#[cfg(feature = "interop")]
#[kmip_enum]
pub enum InteropFunction {
    Begin = 0x0000_0001,
    End = 0x0000_0002,
    Reset = 0x0000_0003,
}

/// 4.x Check
/// This operation requests that the server check whether a Managed Object can be used
/// according to values specified in the request. The server evaluates the request
/// against its policy and, if compliant, indicates success; otherwise it returns a
/// failure with an appropriate reason (e.g., `IncompatibleCryptographicUsageMask`).
///
/// Request fields:
/// - Unique Identifier (optional): Determines the object being checked. If omitted,
///   `KMIP` Check operation (KMIP v2.0, Section 4.2.2.4; also applies to v2.1)
///
/// The Check operation allows a client to query the server to determine if use of a
/// particular Managed Object would be permitted under the server's current policy.
/// The Client may ask the server to validate one or more of the following elements:
///
/// - Unique Identifier (optional): Determines the object being checked. If omitted,
///   the server uses the ID Placeholder value as the Unique Identifier.
/// - Usage Limits Count (optional): Number of Usage Limits Units whose protection is
///   to be checked against server policy.
/// - Cryptographic Usage Mask (optional): Intended cryptographic usages to validate
///   against server policy.
/// - Lease Time (optional): Desired lease time value to validate against server policy.
///
/// On success, the Response Payload MAY include the Unique Identifier and MAY include
/// the policy-adjusted values for the requested elements. If any policy validation
/// fails (e.g., an incompatible Cryptographic Usage Mask), the server SHALL return an
/// `OperationFailed` with the appropriate `ResultReason` (e.g.,
/// `IncompatibleCryptographicUsageMask`). In batched requests using Undo semantics, a
/// later failure MAY cause prior successful operations (including Check) to be marked
/// `OperationUndone` in the response, potentially including only the Unique Identifier
/// in the payload as per the KMIP profiles.
///
/// Reference: <https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.html#_Toc57115639>
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Check {
    /// Determines the object being checked. If omitted, then the ID Placeholder value
    /// is used by the server as the Unique Identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_identifier: Option<UniqueIdentifier>,
    /// Specifies the number of Usage Limits Units to be protected to be checked against server policy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage_limits_count: Option<i64>,
    /// Specifies the Cryptographic Usage for which the client intends to use the object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cryptographic_usage_mask: Option<CryptographicUsageMask>,
    /// Specifies a Lease Time value that the Client is asking the server to validate against policy.
    /// KMIP Interval type (32-bit signed integer in TTLV).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_time: Option<i32>,
}

impl Display for Check {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Check {{")?;
        if let Some(uid) = &self.unique_identifier {
            write!(f, "  UniqueIdentifier: {uid}")?;
        } else {
            write!(f, "  UniqueIdentifier: None")?;
        }
        if let Some(count) = &self.usage_limits_count {
            write!(f, "  UsageLimitsCount: {count}")?;
        } else {
            write!(f, "  UsageLimitsCount: None")?;
        }
        if let Some(cum) = &self.cryptographic_usage_mask {
            write!(f, "  CryptographicUsageMask: {cum}")?;
        } else {
            write!(f, "  CryptographicUsageMask: None")?;
        }
        if let Some(lt) = &self.lease_time {
            write!(f, "  LeaseTime: {lt}")?;
        } else {
            write!(f, "  LeaseTime: None")?;
        }
        write!(f, "}}")?;
        Ok(())
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct CheckResponse {
    /// The Unique Identifier of the object. Present on success; omitted on failure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_identifier: Option<UniqueIdentifier>,
    /// Returned if the Usage Limits Count specified in the request exceeds allowed policy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage_limits_count: Option<i64>,
    /// Returned if the Cryptographic Usage Mask is rejected by the server for policy violation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cryptographic_usage_mask: Option<CryptographicUsageMask>,
    /// Returned if the Lease Time requested exceeds a valid Lease Time the server MAY grant.
    /// KMIP Interval type (32-bit signed integer in TTLV).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_time: Option<i32>,
}

impl Display for CheckResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CheckResponse {{")?;
        if let Some(uid) = &self.unique_identifier {
            write!(f, "  UniqueIdentifier: {uid}")?;
        } else {
            write!(f, "  UniqueIdentifier: None")?;
        }
        if let Some(count) = &self.usage_limits_count {
            write!(f, "  UsageLimitsCount: {count}")?;
        } else {
            write!(f, "  UsageLimitsCount: None")?;
        }
        if let Some(mask) = &self.cryptographic_usage_mask {
            write!(f, "  CryptographicUsageMask: {mask}")?;
        } else {
            write!(f, "  CryptographicUsageMask: None")?;
        }
        if let Some(lt) = &self.lease_time {
            write!(f, "  LeaseTime: {lt}")?;
        } else {
            write!(f, "  LeaseTime: None")?;
        }
        write!(f, "}}")?;
        Ok(())
    }
}

/// `RNGRetrieve` operation
///
/// Requests the server to return cryptographically secure random data.
/// The request contains the desired Data Length.
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct RNGRetrieve {
    /// Length in bytes of random data to return.
    pub data_length: i32,
}

impl_display!(RNGRetrieve, "RNGRetrieve", { req data_length });

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct RNGRetrieveResponse {
    /// Random data generated by the server.
    pub data: Vec<u8>,
}

impl_display!(RNGRetrieveResponse, "RNGRetrieveResponse", { req_len data });

/// `RNGSeed` operation
///
/// Requests the server to seed an RNG instance with the provided Data.
/// The response returns the Amount of Seed Data consumed.
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone)]
#[serde(rename_all = "PascalCase")]
pub struct RNGSeed {
    /// Seed material provided by the client.
    pub data: Vec<u8>,
}

impl_display!(RNGSeed, "RNGSeed", { req_len data });

/// The seed is entropy input: `Debug` shows its length only.
impl fmt::Debug for RNGSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RNGSeed")
            .field("data", &format_args!("{}", self.data.len_display()))
            .finish()
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct RNGSeedResponse {
    /// KMIP 2.1 §6.1.50: the response field is `Data Length`.
    /// `AmountOfSeedData` is still accepted from servers older than this fix.
    #[serde(rename = "DataLength", alias = "AmountOfSeedData")]
    pub amount_of_seed_data: i32,
}

impl_display!(RNGSeedResponse, "RNGSeedResponse", { req amount_of_seed_data });

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct ModifyAttribute {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_identifier: Option<UniqueIdentifier>,
    // KMIP XML vectors (e.g. SKLC-M-3-21) use <NewAttribute> element inside
    // ModifyAttribute request payload (same container name as AddAttribute),
    // while the spec text can be ambiguous across versions. We normalize on
    // a single internal field named `new_attribute` and alias it to
    // "NewAttribute" for XML/TTLV (de)serialization so the parser can map
    // vectors without special casing.
    /// Identifies which instance of a multi-instance attribute to modify
    /// (KMIP 2.1 Table 265 Current Attribute).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_attribute: Option<Attribute>,
    #[serde(rename = "NewAttribute")]
    pub new_attribute: Attribute,
}

impl_display!(ModifyAttribute, "ModifyAttribute", { opt unique_identifier, req new_attribute });

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct ModifyAttributeResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_identifier: Option<UniqueIdentifier>,
    /// Carries the modified attribute for KMIP 1.x response down-conversion only.
    /// Skipped during serialization so it never appears on the KMIP 2.1 wire.
    #[serde(skip)]
    pub echoed_attribute: Option<Attribute>,
}

impl_display!(ModifyAttributeResponse, "ModifyAttributeResponse", { opt unique_identifier });

/// This operation requests the server to activate a Managed Object.
///
/// The operation SHALL only be performed on an object in the Pre-Active state
/// and has the effect of changing its state to Active, and setting its Activation Date to the current date and time
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Activate {
    /// Determines the object being activated. If omitted, then the ID Placeholder
    /// value is used by the server as the Unique Identifier.
    #[serde(default = "UniqueIdentifier::id_placeholder")]
    pub unique_identifier: UniqueIdentifier,
}

impl_display!(Activate, "Activate", { req unique_identifier });

/// Response to an Activate request
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct ActivateResponse {
    pub unique_identifier: UniqueIdentifier,
}

impl_display!(ActivateResponse, "ActivateResponse", { req unique_identifier });

/// This operation requests the server to add a new attribute instance to be associated with
/// a Managed Object and set its value. The request contains the Unique Identifier of the
/// Managed Object to which the attribute pertains, along with the attribute name and value.
/// For single-instance attributes, this creates the attribute value. For multi-instance
/// attributes, this is how the first and subsequent values are created. Existing attribute
/// values SHALL NOT be changed by this operation. Read-Only attributes SHALL NOT be added
/// using the Add Attribute operation.
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct AddAttribute {
    #[serde(default = "UniqueIdentifier::id_placeholder")]
    pub unique_identifier: UniqueIdentifier,
    pub new_attribute: Attribute,
}

impl_display!(AddAttribute, "AddAttribute", { req unique_identifier, req new_attribute });

/// Response to an Add Attribute request
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct AddAttributeResponse {
    pub unique_identifier: UniqueIdentifier,
    /// Attribute value as added; carried for KMIP 1.x response down-conversion only
    /// (KMIP 1.4 Table 201 requires it). Never on the KMIP 2.1 wire.
    #[serde(skip)]
    pub echoed_attribute: Option<Attribute>,
}

impl_display!(AddAttributeResponse, "AddAttributeResponse", { req unique_identifier });

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct GetAttributeList {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_identifier: Option<UniqueIdentifier>,
}

impl_display!(GetAttributeList, "GetAttributeList", { opt unique_identifier });

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct GetAttributeListResponse {
    pub unique_identifier: UniqueIdentifier,
    #[serde(rename = "AttributeReference", skip_serializing_if = "Option::is_none")]
    pub attribute_references: Option<Vec<AttributeReference>>,
}

impl Display for GetAttributeListResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GetAttributeListResponse {{")?;
        write!(f, "  unique_identifier: {}", self.unique_identifier)?;
        if let Some(attrs) = &self.attribute_references {
            write!(f, "  attribute_references: [")?;
            for attr in attrs {
                write!(f, "    {attr}")?;
            }
            write!(f, "  ]")?;
        }
        write!(f, "}}")?;
        Ok(())
    }
}

/// Certify
///
/// This request is used to generate a Certificate object for a public key. This
/// request supports the certification of a new public key, as well as the
/// certification of a public key that has already been certified (i.e.,
/// certificate update). Only a single certificate SHALL be requested at a time.
///
/// The Certificate Request object MAY be omitted, in which case the public key
/// for which a Certificate object is generated SHALL be specified by its Unique
/// Identifier only. If the Certificate Request Type and the Certificate Request
/// objects are omitted from the request, then the Certificate Type SHALL be
/// specified using the Attributes object.
///
/// The Certificate Request is passed as
/// a Byte String, which allows multiple certificate request types for X.509
/// certificates (e.g., PKCS#10, PEM, etc.) to be submitted to the server.
///
/// The generated Certificate object whose Unique Identifier is returned MAY be
/// obtained by the client via a Get operation in the same batch, using the ID
/// Placeholder mechanism. For the public key, the server SHALL create a Link
/// attribute of Link Type Certificate pointing to the generated certificate.
/// For the generated certificate, the server SHALL create a Link attribute of
/// Link Type Public Key pointing to the Public Key.
///
/// The server SHALL copy the
/// Unique Identifier of the generated certificate returned by this operation
/// into the ID Placeholder variable. If the information in the Certificate
/// Request conflicts with the attributes specified in the Attributes, then the
/// information in the Certificate Request takes precedence.
#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Certify {
    // The Unique Identifier of the Public Key or the Certificate Request being certified. If
    // omitted and Certificate Request is not present, then the ID Placeholder value is used by the
    // server as the Unique Identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_identifier: Option<UniqueIdentifier>,
    /// An Enumeration object specifying the type of certificate request. It is
    /// REQUIRED if the Certificate Request is present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_request_type: Option<CertificateRequestType>,
    /// A Byte String object with the certificate request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_request_value: Option<Vec<u8>>,
    /// Specifies desired attributes to be associated with the new object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Attributes>,
    /// Specifies all permissible Protection Storage Mask selections for the new
    /// object
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protection_storage_masks: Option<ProtectionStorageMasks>,
}

impl_display!(Certify, "Certify", {
    opt unique_identifier,
    opt certificate_request_type,
    opt_len certificate_request_value,
    opt attributes,
    opt protection_storage_masks,
});

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct CertifyResponse {
    /// The Unique Identifier of the newly created object.
    pub unique_identifier: UniqueIdentifier,
}

impl_display!(CertifyResponse, "CertifyResponse", { req unique_identifier });

/// `ReCertify`
///
/// This operation requests the server to generate a new certificate for an
/// existing public key whose certificate has expired or is about to expire.
/// The request contains the Unique Identifier of the existing certificate to be
/// renewed, an optional certificate request, and optional attributes for the new
/// certificate.
///
/// The server creates a new Certificate object with a fresh Unique Identifier,
/// sets a `ReplacedObjectLink` on the new certificate pointing to the old one,
/// and sets a `ReplacementObjectLink` on the old certificate pointing to the new one.
///
/// KMIP 2.1 §6.1.45 / KMIP 1.4 §4.8
#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct ReCertify {
    /// The Unique Identifier of the Certificate being renewed.
    /// If omitted, then the ID Placeholder value is used by the server as the Unique Identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_identifier: Option<UniqueIdentifier>,
    /// The Unique Identifier of a managed Certificate Request object to certify.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_request_unique_identifier: Option<UniqueIdentifier>,
    /// An Enumeration object specifying the type of certificate request.
    /// Required if Certificate Request Value is present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_request_type: Option<CertificateRequestType>,
    /// A Byte String object with the certificate request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_request_value: Option<Vec<u8>>,
    /// An Offset MAY be used to indicate the difference between the Initial Date
    /// and the Activation Date of the new certificate.  Per KMIP 2.1 §6.1.45,
    /// the new certificate's Activation Date = Initial Date + Offset.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::ttlv::interval::serialize_option_secs"
    )]
    pub offset: Option<i64>,
    /// Specifies desired attributes to be associated with the new certificate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Attributes>,
    /// Specifies all permissible Protection Storage Mask selections for the new
    /// object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protection_storage_masks: Option<ProtectionStorageMasks>,
}

impl_display!(ReCertify, "ReCertify", {
    opt unique_identifier,
    opt certificate_request_unique_identifier,
    opt certificate_request_type,
    opt_len certificate_request_value,
    opt offset,
    opt attributes,
    opt protection_storage_masks,
});

/// Response to a `ReCertify` request.
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct ReCertifyResponse {
    /// The Unique Identifier of the newly created replacement certificate.
    pub unique_identifier: UniqueIdentifier,
}

impl_display!(ReCertifyResponse, "ReCertifyResponse", { req unique_identifier });

/// Create
///
/// This operation requests the server to generate a new symmetric key or
/// generate Secret Data as aManaged Cryptographic Object. The request contains
/// information about the type of object being created, and some of the
/// attributes to be assigned to the object (e.g., Cryptographic Algorithm,
/// Cryptographic Length, etc.). The response contains the Unique Identifier of
/// the created object. The server SHALL copy the Unique Identifier returned by
/// this operation into the ID Placeholder variable.
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Create {
    /// Determines the type of object to be created.
    pub object_type: ObjectType,
    /// Specifies desired attributes to be associated with the new object.
    pub attributes: Attributes,
    /// Specifies all permissible Protection Storage Mask selections for the new
    /// object
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protection_storage_masks: Option<ProtectionStorageMasks>,
}

impl_display!(Create, "Create", { req object_type, req attributes, opt protection_storage_masks });

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct CreateResponse {
    /// Type of object created.
    pub object_type: ObjectType,
    /// The Unique Identifier of the newly created object.
    pub unique_identifier: UniqueIdentifier,
}

impl_display!(CreateResponse, "CreateResponse", { req object_type, req unique_identifier });

/// `CreateKeyPair`
///
/// This operation requests the server to generate a new public/private key pair
/// and register the two corresponding new Managed Cryptographic Object
/// The request contains attributes to be assigned to the objects (e.g.,
/// Cryptographic Algorithm, Cryptographic Length, etc.). Attributes MAY be
/// specified for both keys at the same time by specifying a Common Attributes
/// object in the request. Attributes not common to both keys (e.g., Name,
/// Cryptographic Usage Mask) MAY be specified using the Private Key Attributes
/// and Public Key Attributes objects in the request, which take precedence over
/// the Common Attributes object. For the Private Key, the server SHALL create a
/// Link attribute of Link Type Public Key pointing to the Public Key.
/// For the Public Key, the server SHALL create a Link attribute of Link Type
/// Private Key pointing to the Private Key. The response contains the Unique
/// Identifiers of both created objects. The ID Placeholder value SHALL be set
/// to the Unique Identifier of the Private Key
#[derive(Deserialize, Serialize, Default, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct CreateKeyPair {
    /// Specifies desired attributes to be associated with the new object that
    /// apply to both the Private and Public Key Objects
    #[serde(skip_serializing_if = "Option::is_none")]
    pub common_attributes: Option<Attributes>,
    /// Specifies the attributes to be associated with the new object that apply
    /// to the Private Key Object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_key_attributes: Option<Attributes>,
    /// Specifies the attributes to be associated with the new object that apply
    /// to the Public Key Object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key_attributes: Option<Attributes>,
    /// Specifies all `ProtectionStorage` Mask selections that are permissible for
    /// the new Private Key and Public Key objects.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub common_protection_storage_masks: Option<ProtectionStorageMasks>,
    /// Specifies all `ProtectionStorage` Mask selections that are permissible for
    /// the new Private Key object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_protection_storage_masks: Option<ProtectionStorageMasks>,
    /// Specifies all `ProtectionStorage` Mask selections that are permissible for
    /// the new `PublicKey` object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_protection_storage_masks: Option<ProtectionStorageMasks>,
}

impl_display!(CreateKeyPair, "CreateKeyPair", {
    opt common_attributes,
    opt private_key_attributes,
    opt public_key_attributes,
    opt common_protection_storage_masks,
    opt private_protection_storage_masks,
    opt public_protection_storage_masks,
});

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct CreateKeyPairResponse {
    /// The Unique Identifier of the newly created private key object.
    pub private_key_unique_identifier: UniqueIdentifier,
    /// The Unique Identifier of the newly created public key object.
    pub public_key_unique_identifier: UniqueIdentifier,
}

impl_display!(CreateKeyPairResponse, "CreateKeyPairResponse", {
    req private_key_unique_identifier,
    req public_key_unique_identifier,
});

#[derive(Serialize, Deserialize, Default, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Decrypt {
    /// The Unique Identifier of the Managed
    /// Cryptographic Object that is the key to
    /// use for the decryption operation. If
    /// omitted, then the ID Placeholder value
    /// SHALL be used by the server as the
    /// Unique Identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_identifier: Option<UniqueIdentifier>,

    /// The Cryptographic Parameters (Block
    /// Cipher Mode, Padding Method)
    /// corresponding to the particular
    /// decryption method requested.
    /// If there are no Cryptographic
    /// Parameters associated with the
    /// Managed Cryptographic Object and
    /// the algorithm requires parameters then
    /// the operation SHALL return with a
    /// Result Status of Operation Failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cryptographic_parameters: Option<CryptographicParameters>,

    /// The data to be decrypted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Vec<u8>>,

    /// The initialization vector, counter or
    /// nonce to be used (where appropriate)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub i_v_counter_nonce: Option<SensitiveBytes>,

    /// Specifies the existing stream or by-
    /// parts cryptographic operation (as
    /// returned from a previous call to this
    /// operation)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_value: Option<Vec<u8>>,

    /// Initial operation as Boolean
    #[serde(skip_serializing_if = "Option::is_none")]
    pub init_indicator: Option<bool>,

    /// Final operation as Boolean
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_indicator: Option<bool>,

    /// Additional data to be authenticated via
    /// the Authenticated Encryption Tag. If
    /// supplied in multi-part decryption, this
    /// data MUST be supplied on the initial
    /// Decrypt request
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authenticated_encryption_additional_data: Option<SensitiveBytes>,

    /// Specifies the tag that will be needed to
    /// authenticate the decrypted data and
    /// the additional authenticated data. If
    /// supplied in multi-part decryption, this
    /// data MUST be supplied on the initial
    /// Decrypt request
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authenticated_encryption_tag: Option<SensitiveBytes>,
}

impl_display!(Decrypt, "Decrypt", {
    opt unique_identifier,
    opt cryptographic_parameters,
    opt_len data,
    opt i_v_counter_nonce,
    opt_len correlation_value,
    opt init_indicator,
    opt final_indicator,
    opt authenticated_encryption_additional_data,
    opt authenticated_encryption_tag,
});

/// When decrypting data with Cover Crypt we can have some
/// additional metadata stored inside the header and encrypted
/// with de DEM. We need to return these data to the user but
/// the KMIP protocol do not provide a way to do it. So we prepend
/// the decrypted bytes with the decrypted additional metadata.
/// This struct is not useful (and shouldn't be use) if the user
/// ask to encrypt with something else than Cover Crypt (for example an AES encrypt.)
/// See also `DataToEncrypt` struct.
/// The binary format of this struct is:
/// 1. LEB128 unsigned length of the metadata
/// 2. metadata decrypted bytes
/// 3. data decrypted
pub struct DecryptedData {
    pub metadata: Vec<u8>,
    pub plaintext: SensitiveBytes,
}

impl TryInto<Vec<u8>> for DecryptedData {
    type Error = KmipError;

    fn try_into(self) -> Result<Vec<u8>, Self::Error> {
        let mut ser = Serializer::new();
        ser.write_vec(&self.metadata)?;

        let mut result = ser.finalize().to_vec();
        result.extend_from_slice(&self.plaintext);
        Ok(result)
    }
}

impl TryFrom<&[u8]> for DecryptedData {
    type Error = KmipError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let mut de = Deserializer::new(bytes);

        // Read the metadata
        let metadata = de.read_vec()?;

        // Remaining is the decrypted plaintext
        let plaintext = de.finalize().into();

        Ok(Self {
            metadata,
            plaintext,
        })
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct DecryptResponse {
    /// The Unique Identifier of the Managed
    /// Cryptographic Object that was the key
    /// used for the decryption operation.
    pub unique_identifier: UniqueIdentifier,
    /// The decrypted data
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<SensitiveBytes>,
    /// Specifies the stream or by-parts value
    /// to be provided in subsequent calls to
    /// this operation for performing
    /// cryptographic operations.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_value: Option<Vec<u8>>,
}

impl_display!(DecryptResponse, "DecryptResponse", {
    req unique_identifier,
    opt data,
    opt_len correlation_value,
});

#[derive(Default, Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct DeleteAttribute {
    /// Determines the object whose attributes are being deleted. If omitted, then the ID Placeholder value is used by the server as the Unique Identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_identifier: Option<UniqueIdentifier>,
    /// Specifies the attribute associated with the object to be deleted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_attribute: Option<Attribute>,
    /// Specifies the reference for the attribute associated with the object to be deleted.
    #[serde(rename = "AttributeReference", alias = "AttributeReferences")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attribute_references: Option<Vec<AttributeReference>>,
}

impl Display for DeleteAttribute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeleteAttribute {{")?;
        if let Some(v) = &self.unique_identifier {
            write!(f, "  unique_identifier: {v}")?;
        }
        if let Some(v) = &self.current_attribute {
            write!(f, "  current_attribute: {v}")?;
        }
        if let Some(v) = &self.attribute_references {
            for v in v {
                write!(f, "  attribute_reference: {v}")?;
            }
        }
        write!(f, "}}")
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct DeleteAttributeResponse {
    /// The Unique Identifier of the object
    pub unique_identifier: UniqueIdentifier,
    /// Carries the deleted attribute for KMIP 1.x response down-conversion only.
    /// KMIP 1.4 §4.16 Table 205 requires the deleted `Attribute` in the response
    /// payload, whereas KMIP 2.1 §6.1.13 Table 203 requires only the Unique
    /// Identifier. Skipped during serialization so it never appears on the
    /// KMIP 2.1 wire.
    #[serde(skip)]
    pub echoed_attribute: Option<Attribute>,
}

impl_display!(DeleteAttributeResponse, "DeleteAttributeResponse", { req unique_identifier });

#[derive(Serialize, Deserialize, PartialEq, Eq, Default, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Destroy {
    /// Determines the object being destroyed. If omitted, then the ID
    /// Placeholder value is used by the server as the Unique Identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_identifier: Option<UniqueIdentifier>,
    /// Remove the object from the server's database.
    /// This is a Cosmian extension; the KMIP specification mandates that objects
    /// metadata should be kept even if the object is destroyed. This extension allows
    /// for the removal of the object metadata, typically for GDPR compliance and fixing
    /// creation errors.
    #[serde(skip_serializing_if = "<&bool>::not", default)]
    pub remove: bool,
    /// Cosmian extension: when true, Destroy will cascade to linked objects (e.g.,
    /// destroying a `PrivateKey` will also destroy its linked `PublicKey`, and vice versa).
    /// Default is false to match KMIP profiles that do not cascade by default.
    #[serde(skip_serializing_if = "<&bool>::not", default)]
    pub cascade: bool,
    /// Cosmian extension: when set and the Unique Identifier refers to an HSM object
    /// (prefixed with `hsm::`), the server SHALL verify via PKCS#11 attributes that the
    /// actual key type matches this expected object type before destroying.
    /// This prevents accidentally destroying the wrong key type (e.g., an AES key via
    /// `rsa keys destroy` when both key types share the same label on the HSM).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_object_type: Option<ObjectType>,
}

impl Display for Destroy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Destroy {{")?;
        if let Some(v) = &self.unique_identifier {
            write!(f, "  unique_identifier: {v}")?;
        }
        if self.remove {
            write!(f, "  remove: true")?;
        }
        if self.cascade {
            write!(f, "  cascade: true")?;
        }
        if let Some(t) = &self.expected_object_type {
            write!(f, "  expected_object_type: {t:?}")?;
        }
        write!(f, "}}")
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct DestroyResponse {
    /// The Unique Identifier of the object.
    pub unique_identifier: UniqueIdentifier,
}

impl_display!(DestroyResponse, "DestroyResponse", { req unique_identifier });

/// `DeriveKey`
///
/// This request is used to derive a Symmetric Key or Secret Data object from keys or Secret Data objects that are already known to the key management system. The request SHALL only apply to Managed Objects that have the Derive Key bit set in the Cryptographic Usage Mask attribute of the specified Managed Object (i.e., are able to be used for key derivation). If the operation is issued for an object that does not have this bit set, then the server SHALL return an error. For all derivation methods, the client SHALL specify the desired length of the derived key or Secret Data object using the Cryptographic Length attribute. If a key is created, then the client SHALL specify both its Cryptographic Length and Cryptographic Algorithm. If the specified length exceeds the output of the derivation method, then the server SHALL return an error. Clients MAY derive multiple keys and IVs by requesting the creation of a Secret Data object and specifying a Cryptographic Length that is the total length of the derived object. If the specified length exceeds the output of the derivation method, then the server SHALL return an error.
///
/// The fields in the Derive Key request specify the Unique Identifiers of the keys or Secret Data objects to be used for derivation (e.g., some derivation methods MAY use multiple keys or Secret Data objects to derive the result), the method to be used to perform the derivation, and any parameters needed by the specified method.
///
/// The server SHALL perform the derivation function, and then register the derived object as a new Managed Object, returning the new Unique Identifier for the new object in the response. The server SHALL copy the Unique Identifier returned by this operation into the ID Placeholder variable.
///
/// For the keys or Secret Data objects from which the key or Secret Data object is derived, the server SHALL create a Link attribute of Link Type Derived Key pointing to the Symmetric Key or Secret Data object derived as a result of this operation. For the Symmetric Key or Secret Data object derived as a result of this operation, the server SHALL create a Link attribute of Link Type Derivation Base Object pointing to the keys or Secret Data objects from which the key or Secret Data object is derived.
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct DeriveKey {
    /// Determines the type of object to be created.
    pub object_type: ObjectType,
    /// Determines the object or objects to be used to derive a new key. Note
    /// that the current value of the ID Placeholder SHALL NOT be used in place
    /// of a Unique Identifier in this operation.
    #[serde(
        rename = "UniqueIdentifier",
        alias = "ObjectUniqueIdentifier",
        skip_serializing_if = "Vec::is_empty",
        default
    )]
    pub object_unique_identifier: Vec<UniqueIdentifier>,
    /// An Enumeration object specifying the method to be used to derive the new
    /// key.
    pub derivation_method: DerivationMethod,
    /// A Structure object containing the parameters needed by the specified
    /// derivation method.
    pub derivation_parameters: DerivationParameters,
    /// Specifies desired attributes to be associated with the new object; the
    /// length and algorithm SHALL always be specified for the creation of a
    /// symmetric key.
    pub attributes: Attributes,
}

impl DeriveKey {
    /// Build a `DeriveKey` request from a single base object identifier.
    #[must_use]
    pub fn new_single_base(
        object_type: ObjectType,
        object_unique_identifier: UniqueIdentifier,
        derivation_method: DerivationMethod,
        derivation_parameters: DerivationParameters,
        attributes: Attributes,
    ) -> Self {
        Self {
            object_type,
            object_unique_identifier: vec![object_unique_identifier],
            derivation_method,
            derivation_parameters,
            attributes,
        }
    }

    /// Build an asymmetric `DeriveKey` request using a private/base key and a peer public key.
    #[must_use]
    pub fn new_asymmetric(
        private_key_identifier: UniqueIdentifier,
        peer_public_key_identifier: UniqueIdentifier,
        derivation_parameters: DerivationParameters,
        attributes: Attributes,
    ) -> Self {
        Self {
            object_type: ObjectType::SecretData,
            object_unique_identifier: vec![private_key_identifier, peer_public_key_identifier],
            derivation_method: DerivationMethod::Asymmetric_Key,
            derivation_parameters,
            attributes,
        }
    }
}

impl_display!(DeriveKey, "DeriveKey", {
    req object_type,
    req_debug object_unique_identifier,
    req derivation_method,
    req derivation_parameters,
    req attributes,
});

/// `DeriveKeyResponse`
///
/// Response to a `DeriveKey` request. Contains the unique identifier
/// of the newly derived key or secret data object.
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct DeriveKeyResponse {
    /// The Unique Identifier of the newly derived object.
    pub unique_identifier: UniqueIdentifier,
}

impl_display!(DeriveKeyResponse, "DeriveKeyResponse", { req unique_identifier });

#[derive(Serialize, Deserialize, Default, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Encrypt {
    /// The Unique Identifier of the Managed
    /// Cryptographic Object that is the key to
    /// use for the encryption operation. If
    /// omitted, then the ID Placeholder value
    /// SHALL be used by the server as the
    /// Unique Identifier
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_identifier: Option<UniqueIdentifier>,

    /// The Cryptographic Parameters (Block
    /// Cipher Mode, Padding Method,
    /// `RandomIV`) corresponding to the
    /// particular encryption method
    /// requested.
    /// If there are no Cryptographic
    /// Parameters associated with the
    /// Managed Cryptographic Object and
    /// the algorithm requires parameters then
    /// the operation SHALL return with a
    /// Result Status of Operation Failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cryptographic_parameters: Option<CryptographicParameters>,

    /// The data to be encrypted
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<SensitiveBytes>,

    /// The initialization vector, counter or
    /// nonce to be used (where appropriate).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub i_v_counter_nonce: Option<SensitiveBytes>,

    /// Specifies the existing stream or by-
    /// parts cryptographic operation (as
    /// returned from a previous call to this
    /// operation)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_value: Option<Vec<u8>>,

    /// Initial operation as Boolean
    #[serde(skip_serializing_if = "Option::is_none")]
    pub init_indicator: Option<bool>,

    /// Final operation as Boolean
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_indicator: Option<bool>,

    /// Any additional data to be authenticated via the Authenticated Encryption
    /// Tag. If supplied in multi-part encryption,
    /// this data MUST be supplied on the initial Encrypt request
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authenticated_encryption_additional_data: Option<SensitiveBytes>,
}

impl_display!(Encrypt, "Encrypt", {
    opt unique_identifier,
    opt cryptographic_parameters,
    opt data,
    opt i_v_counter_nonce,
    opt_len correlation_value,
    opt init_indicator,
    opt final_indicator,
    opt authenticated_encryption_additional_data,
});

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct EncryptResponse {
    /// The Unique Identifier of the Managed
    /// Cryptographic Object that was the key
    /// used for the encryption operation.
    pub unique_identifier: UniqueIdentifier,
    /// The encrypted data (as a Byte String). For a KEM encapsulation this carries the shared
    /// secret, hence the redacting type.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<SensitiveBytes>,
    /// The value used if the Cryptographic
    /// Parameters specified Random IV and
    /// the IV/Counter/Nonce value was not
    /// provided in the request and the
    /// algorithm requires the provision of an
    /// IV/Counter/Nonce.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub i_v_counter_nonce: Option<SensitiveBytes>,
    /// Specifies the stream or by-parts value
    /// to be provided in subsequent calls to
    /// this operation for performing
    /// cryptographic operations.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_value: Option<Vec<u8>>,
    /// Specifies the tag that will be needed to
    /// authenticate the decrypted data (and
    /// any "additional data"). Only returned on
    /// completion of the encryption of the last
    /// of the plaintext by an authenticated
    /// encryption cipher.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authenticated_encryption_tag: Option<SensitiveBytes>,
}

impl_display!(EncryptResponse, "EncryptResponse", {
    req unique_identifier,
    opt_len data,
    opt i_v_counter_nonce,
    opt_len correlation_value,
    opt authenticated_encryption_tag,
});

/// Export
///
/// This operation requests that the server returns a Managed Object specified by its Unique Identifier,
/// together with its attributes.
/// The Key Format Type, Key Wrap Type, Key Compression Type and Key Wrapping Specification
/// SHALL have the same semantics as for the Get operation.
/// If the Managed Object has been Destroyed then the key material for the specified managed object
/// SHALL not be returned in the response.
/// The server SHALL copy the Unique Identifier returned by this operations
/// into the ID Placeholder variable.
#[derive(Serialize, Deserialize, Default, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Export {
    /// Determines the object being requested. If omitted, then the ID
    /// Placeholder value is used by the server as the Unique Identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_identifier: Option<UniqueIdentifier>,
    /// Determines the key format type to be returned.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_format_type: Option<KeyFormatType>,
    /// Determines the Key Wrap Type of the returned key value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_wrap_type: Option<KeyWrapType>,
    /// Determines the compression method for elliptic curve public keys.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_compression_type: Option<KeyCompressionType>,
    /// Specifies keys and other information for wrapping the returned object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_wrapping_specification: Option<KeyWrappingSpecification>,
}

impl_display!(Export, "Export", {
    opt unique_identifier,
    opt key_format_type,
    opt key_wrap_type,
    opt key_compression_type,
    opt key_wrapping_specification,
});

impl Export {
    /// Create a `ExportRequest` for an Object
    /// # Arguments
    /// * `uid` - The Unique Identifier of the object to be retrieved
    /// * `unwrap` - If true, the object is returned unwrapped
    /// * `key_wrapping_data` - If unwrap is false, this is the key wrapping data to be used
    /// * `key_format_type` - The key format type to be returned
    /// # Returns
    /// A `ExportRequest`
    /// # Example
    /// ```
    /// use cosmian_kmip::kmip_2_1::kmip_operations::Export;
    ///
    /// let export_request = Export::new("1234", false, None, None);
    /// ```
    #[must_use]
    pub const fn new(
        uid: UniqueIdentifier,
        unwrap: bool,
        key_wrapping_specification: Option<KeyWrappingSpecification>,
        key_format_type: Option<KeyFormatType>,
    ) -> Self {
        let key_wrap_type = if unwrap {
            // ignore key_wrapping_data if unwrap is true
            Some(KeyWrapType::NotWrapped)
        } else if key_wrapping_specification.is_none() {
            Some(KeyWrapType::AsRegistered)
        } else {
            None
        };

        Self {
            unique_identifier: Some(uid),
            key_format_type,
            key_wrap_type,
            key_compression_type: None,
            key_wrapping_specification,
        }
    }
}

impl From<String> for Export {
    // Create a ExportRequest for an object to be returned "as registered"
    fn from(uid: String) -> Self {
        Self::new(UniqueIdentifier::TextString(uid), false, None, None)
    }
}
impl From<&String> for Export {
    // Create a ExportRequest for an object to be returned "as registered"
    fn from(uid: &String) -> Self {
        Self::from(uid.clone())
    }
}
impl From<&str> for Export {
    // Create a ExportRequest for an object to be returned "as registered"
    fn from(uid: &str) -> Self {
        Self::from(uid.to_owned())
    }
}

impl From<Get> for Export {
    // This is used to convert a GetRequest to an ExportRequest
    // to use the common code of export-utils
    fn from(get: Get) -> Self {
        Self {
            unique_identifier: get.unique_identifier,
            key_format_type: get.key_format_type,
            key_wrap_type: get.key_wrap_type,
            key_compression_type: get.key_compression_type,
            key_wrapping_specification: get.key_wrapping_specification,
        }
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct ExportResponse {
    pub object_type: ObjectType,
    pub unique_identifier: UniqueIdentifier,
    pub attributes: Attributes,
    pub object: Object,
}

impl_display!(ExportResponse, "ExportResponse", {
    req object_type,
    req unique_identifier,
    req attributes,
    req object,
});

/// This operation requests that the server returns the Managed Object specified by its Unique Identifier.
///
/// Only a single object is returned. The response contains the Unique Identifier of the object, along with the
/// object itself, which MAY be wrapped using a wrapping key as specified in the request.
///
/// The following key format capabilities SHALL be assumed by the client; restrictions apply when the client
/// requests the server to return an object in a particular format:
///
/// · If a client registered a key in a given format, the server SHALL be able to return the key during the
/// Get operation in the same format that was used when the key was registered.
///
/// · Any other format conversion MAY be supported by the server.
///
/// If Key Format Type is specified to be PKCS#12, then the response payload shall be a PKCS#12 container as
/// specified by RFC7292. The Unique Identifier shall be either that of a private key or certificate to be
/// included in the response. The container shall be protected using the Secret Data object specified via the
/// private key or certificate's PKCS#12 Password Link. The current certificate chain shall also be included as
/// determined by using the private key's Public Key link to get the corresponding public key (where relevant),
/// and then using that public key's PKCS#12 Certificate Link to get the base certificate, and then using each
/// certificate's Certificate Link to build the certificate chain. It is an error if there is more than one valid
/// certificate chain.
///
/// Specifying a value of Not Wrapped ensures that the server returns the unwrapped key value.
/// A value of As Registered can be used to retrieve the key value as it was provided in the Register operation.
/// In the latter case, the wrapping key need not be known to the server.
///
/// If no Key Wrap Type is provided, then the server may choose to return the key either wrapped or unwrapped.
/// A Get operation may use both a Key Wrap Type and a Wrapping Key Specification,
/// in which case the Key Wrap Type is processed as if there was no Wrapping Key Specification,
/// and the result is then wrapped as specified.
#[derive(Serialize, Deserialize, Default, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Get {
    /// Determines the object being requested. If omitted, then the ID
    /// Placeholder value is used by the server as the Unique Identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_identifier: Option<UniqueIdentifier>,
    /// Determines the key format type to be returned.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_format_type: Option<KeyFormatType>,
    /// Determines the Key Wrap Type of the returned key value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_wrap_type: Option<KeyWrapType>,
    /// Determines the compression method for elliptic curve public keys.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_compression_type: Option<KeyCompressionType>,
    /// Specifies keys and other information for wrapping the returned object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_wrapping_specification: Option<KeyWrappingSpecification>,
}

impl_display!(Get, "Get", {
    opt unique_identifier,
    opt key_format_type,
    opt key_wrap_type,
    opt key_compression_type,
    opt key_wrapping_specification,
});

impl Get {
    /// Create a `GetRequest` for an Object
    /// # Arguments
    /// * `unique_identifier` - The Unique Identifier of the object to be retrieved
    /// * `unwrap` - If true, the object is returned unwrapped
    /// * `key_wrapping_specification` - If unwrap is false, this is the key wrapping data to be used
    /// * `key_format_type` - The key format type to be returned
    /// # Returns
    /// A `GetRequest`
    /// # Example
    /// ```
    /// use cosmian_kmip::kmip_2_1::kmip_operations::Get;
    /// use cosmian_kmip::kmip_2_1::kmip_types::UniqueIdentifier;
    ///
    /// let get_request = Get::new(UniqueIdentifier::TextString("1234".to_owned()), false, None, None);
    /// ```
    #[must_use]
    pub const fn new(
        unique_identifier: UniqueIdentifier,
        unwrap: bool,
        key_wrapping_specification: Option<KeyWrappingSpecification>,
        key_format_type: Option<KeyFormatType>,
    ) -> Self {
        let key_wrap_type = if unwrap {
            // ignore key_wrapping_data if unwrap is true
            Some(KeyWrapType::NotWrapped)
        } else if key_wrapping_specification.is_none() {
            Some(KeyWrapType::AsRegistered)
        } else {
            None
        };

        Self {
            unique_identifier: Some(unique_identifier),
            key_format_type,
            key_wrap_type,
            key_compression_type: None,
            key_wrapping_specification,
        }
    }
}

impl From<UniqueIdentifier> for Get {
    // Create a GetRequest for an object to be returned "as registered"
    fn from(uid: UniqueIdentifier) -> Self {
        Self::new(uid, false, None, None)
    }
}
impl From<&UniqueIdentifier> for Get {
    // Create a GetRequest for an object to be returned "as registered"
    fn from(uid: &UniqueIdentifier) -> Self {
        Self::new(uid.clone(), false, None, None)
    }
}
impl From<String> for Get {
    // Create a GetRequest for an object to be returned "as registered"
    fn from(uid: String) -> Self {
        Self::new(UniqueIdentifier::TextString(uid), false, None, None)
    }
}
impl From<&String> for Get {
    // Create a GetRequest for an object to be returned "as registered"
    fn from(uid: &String) -> Self {
        Self::new(UniqueIdentifier::TextString(uid.clone()), false, None, None)
    }
}
impl From<&str> for Get {
    // Create a GetRequest for an object to be returned "as registered"
    fn from(uid: &str) -> Self {
        Self::new(
            UniqueIdentifier::TextString(uid.to_owned()),
            false,
            None,
            None,
        )
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct GetResponse {
    pub object_type: ObjectType,
    pub unique_identifier: UniqueIdentifier,
    pub object: Object,
}

impl_display!(GetResponse, "GetResponse", { req object_type, req unique_identifier, req object });

impl From<ExportResponse> for GetResponse {
    fn from(export_response: ExportResponse) -> Self {
        Self {
            object_type: export_response.object_type,
            unique_identifier: export_response.unique_identifier,
            object: export_response.object,
        }
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct GetAttributes {
    /// Determines the object whose attributes
    /// are being requested. If omitted, then
    /// the ID Placeholder value is used by the
    /// server as the Unique Identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_identifier: Option<UniqueIdentifier>,
    /// Specifies an attribute associated with
    /// the object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attribute_reference: Option<Vec<AttributeReference>>,
}

impl Display for GetAttributes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GetAttributes {{")?;
        if let Some(v) = &self.unique_identifier {
            write!(f, "  unique_identifier: {v}")?;
        }
        if let Some(v) = &self.attribute_reference {
            for v in v {
                write!(f, "  attribute_reference: {v}")?;
            }
        }
        write!(f, "}}")
    }
}

impl From<String> for GetAttributes {
    fn from(uid: String) -> Self {
        Self {
            unique_identifier: Some(UniqueIdentifier::TextString(uid)),
            attribute_reference: None,
        }
    }
}
impl From<&String> for GetAttributes {
    fn from(uid: &String) -> Self {
        Self::from(uid.clone())
    }
}
impl From<&str> for GetAttributes {
    fn from(uid: &str) -> Self {
        Self::from(uid.to_owned())
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct GetAttributesResponse {
    /// The Unique Identifier of the object
    pub unique_identifier: UniqueIdentifier,
    /// Attributes
    pub attributes: Attributes,
}

impl_display!(GetAttributesResponse, "GetAttributesResponse", { req unique_identifier, req attributes });

#[derive(Serialize, Deserialize, PartialEq, Eq, Default, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Hash {
    /// The Cryptographic Parameters (Hashing Algorithm) corresponding to the particular hash method requested.
    pub cryptographic_parameters: CryptographicParameters,
    /// The data to be hashed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Vec<u8>>,
    /// Specifies the existing stream or by-parts cryptographic operation (as returned from a previous call to this operation).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_value: Option<Vec<u8>>,
    /// Initial operation as Boolean
    #[serde(skip_serializing_if = "Option::is_none")]
    pub init_indicator: Option<bool>,
    /// Final operation as Boolean
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_indicator: Option<bool>,
}

impl_display!(Hash, "Hash", {
    req cryptographic_parameters,
    opt_len data,
    opt_len correlation_value,
    opt init_indicator,
    opt final_indicator,
});

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct HashResponse {
    /// The hashed data (as a Byte String).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Vec<u8>>,
    /// Specifies the stream or by-parts value to be provided in subsequent calls to this operation for performing cryptographic operations.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_value: Option<Vec<u8>>,
}

impl_display!(HashResponse, "HashResponse", {
    opt_len data,
    opt_len correlation_value,
});

/// `CreateSplitKey`
///
/// This operation requests the server to generate a new split key and register all the
/// splits as individual new Managed Cryptographic Objects.  The request MAY contain the
/// Unique Identifier of an existing key to split; if absent the server generates a new key.
///
/// KMIP 2.1 specification §6.1.10, Table 193
/// `https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.html`
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct CreateSplitKey {
    /// Determines the type of object to be created (the split key parts).
    pub object_type: ObjectType,
    /// The Unique Identifier of the key to be split.
    /// Optional — if absent the server generates a new key and splits it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_identifier: Option<UniqueIdentifier>,
    /// The total number of parts the key is to be split into.
    pub split_key_parts: i32,
    /// The minimum number of parts needed to reconstruct the entire key.
    pub split_key_threshold: i32,
    /// The method to be used to split the key.
    pub split_key_method: SplitKeyMethod,
    /// Prime field size, REQUIRED only for the Polynomial Sharing Prime Field method.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prime_field_size: Option<BigInt>,
    /// Specifies desired object attributes for the newly created split key parts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Attributes>,
    /// Specifies all permissible Protection Storage Mask selections for the new objects.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protection_storage_masks: Option<ProtectionStorageMasks>,
}

impl_display!(CreateSplitKey, "CreateSplitKey", {
    req object_type,
    opt unique_identifier,
    req split_key_parts,
    req split_key_threshold,
    req split_key_method,
});

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct CreateSplitKeyResponse {
    /// The Unique Identifiers of all newly created split key share objects.
    /// Per KMIP 2.1 §6.1.10, Table 194: Unique Identifier, Yes, MAY be repeated.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub unique_identifier: Vec<UniqueIdentifier>,
}

impl_display!(CreateSplitKeyResponse, "CreateSplitKeyResponse", {});

/// `JoinSplitKey`
///
/// This operation requests the server to join a number of Managed Split Key objects to
/// reconstruct the original Managed Cryptographic Object.
///
/// KMIP 2.1 specification §6.1.27, Table 244
/// `https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.html`
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct JoinSplitKey {
    /// The type of object to construct from the parts.
    pub object_type: ObjectType,
    /// Unique identifiers of the split key share objects to join.
    /// Per spec: Unique Identifier, Yes, MAY be repeated.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub unique_identifier: Vec<UniqueIdentifier>,
    /// Determines which Secret Data type the Split Keys form (only when `object_type` is Secret Data).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_data_type: Option<SecretDataType>,
    /// Optional attributes for the reconstructed key object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Attributes>,
    /// Specifies all permissible Protection Storage Mask selections for the new object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protection_storage_masks: Option<ProtectionStorageMasks>,
}

impl_display!(JoinSplitKey, "JoinSplitKey", {
    req object_type,
});

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct JoinSplitKeyResponse {
    /// The Unique Identifier of the reconstructed object.
    pub unique_identifier: UniqueIdentifier,
}

impl_display!(JoinSplitKeyResponse, "JoinSplitKeyResponse", { req unique_identifier });

/// Import
///
/// This operation requests the server to Import a Managed Object specified by
/// its Unique Identifier. The request specifies the object being imported and
/// all the attributes to be assigned to the object. The attribute rules for
/// each attribute for "Initially set by" and "When implicitly set" SHALL NOT be
/// enforced as all attributes MUST be set to the supplied values rather than
/// any server generated values.
///
/// The response contains the Unique Identifier provided in the request or
/// assigned by the server. The server SHALL copy the Unique Identifier returned
/// by this operation into the ID Placeholder variable.
/// `https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.html#_Toc57115657`
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Import {
    /// The Unique Identifier of the object to be imported
    pub unique_identifier: UniqueIdentifier,
    /// Determines the type of object being imported.
    pub object_type: ObjectType,
    /// A Boolean.  If specified and true then any existing object with the same
    /// Unique Identifier SHALL be replaced by this operation. If absent or
    /// false and an object exists with the same Unique Identifier then an error
    /// SHALL be returned.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replace_existing: Option<bool>,
    /// If Not Wrapped then the server SHALL unwrap the object before storing
    /// it, and return an error if the wrapping key is not available.
    /// Otherwise the server SHALL store the object as provided.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_wrap_type: Option<KeyWrapType>,
    /// Specifies object attributes to be associated with the new object.
    pub attributes: Attributes,
    /// The object being imported. The object and attributes MAY be wrapped.
    pub object: Object,
}

impl_display!(Import, "Import", {
    req unique_identifier,
    req object_type,
    opt replace_existing,
    opt key_wrap_type,
    req attributes,
    req object,
});

#[derive(Serialize, Deserialize, Eq, PartialEq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct ImportResponse {
    /// The Unique Identifier of the newly imported object.
    pub unique_identifier: UniqueIdentifier,
}

impl_display!(ImportResponse, "ImportResponse", { req unique_identifier });

/// Locate
///
/// This operation requests that the server search for one or more Managed
/// Objects, depending on the attributes specified in the request. All attributes
/// are allowed to be used. The request MAY contain a Maximum Items field, which
/// specifies the maximum number of objects to be returned. If the Maximum Items
/// field is omitted, then the server MAY return all objects matched, or MAY
/// impose an internal maximum limit due to resource limitations.
///
/// The request MAY contain an Offset Items field, which specifies the number of
/// objects to skip that satisfy the identification criteria specified in the
/// request. An Offset Items field of 0 is the same as omitting the Offset Items
/// field. If both Offset Items and Maximum Items are specified in the request,
/// the server skips Offset Items objects and returns up to Maximum Items
/// objects.
///
/// If more than one object satisfies the identification criteria specified in
/// the request, then the response MAY contain Unique Identifiers for multiple
/// Managed Objects. Responses containing Unique Identifiers for multiple objects
/// SHALL be returned in descending order of object creation (most recently
/// created object first). Returned objects SHALL match all of the attributes in
/// the request. If no objects match, then an empty response payload is returned.
/// If no attribute is specified in the request, any object SHALL be deemed to
/// match the Locate request. The response MAY include Located Items which is the
/// count of all objects that satisfy the identification criteria.
///
/// The server returns a list of Unique Identifiers of the found objects, which
/// then MAY be retrieved using the Get operation. If the objects are archived,
/// then the Recover and Get operations are REQUIRED to be used to obtain those
/// objects. If a single Unique Identifier is returned to the client, then the
/// server SHALL copy the Unique Identifier returned by this operation into the
/// ID Placeholder variable. If the Locate operation matches more than one
/// object, and the Maximum Items value is omitted in the request, or is set to a
/// value larger than one, then the server SHALL empty the ID Placeholder,
/// causing any subsequent operations that are batched with the Locate, and which
/// do not specify a Unique Identifier explicitly, to fail. This ensures that
/// these batched operations SHALL proceed only if a single object is returned by
/// Locate.
///
/// The Date attributes in the Locate request (e.g., Initial Date, Activation
/// Date, etc.) are used to specify a time or a time range for the search. If a
/// single instance of a given Date attribute is used in the request (e.g., the
/// Activation Date), then objects with the same Date attribute are considered to
/// be matching candidate objects. If two instances of the same Date attribute
/// are used (i.e., with two different values specifying a range), then objects
/// for which the Date attribute is inside or at a limit of the range are
/// considered to be matching candidate objects. If a Date attribute is set to
/// its largest possible value, then it is equivalent to an undefined attribute.
///
/// When the Cryptographic Usage Mask attribute is specified in the request,
/// candidate objects are compared against this field via an operation that
/// consists of a logical AND of the requested mask with the mask in the
/// candidate object, and then a comparison of the resulting value with the
/// requested mask. For example, if the request contains a mask value of
/// 10001100010000, and a candidate object mask contains 10000100010000, then the
/// logical AND of the two masks is 10000100010000, which is compared against the
/// mask value in the request (10001100010000) and the match fails. This means
/// that a matching candidate object has all of the bits set in its mask that are
/// set in the requested mask, but MAY have additional bits set.
///
/// When the Usage Limits attribute is specified in the request, matching
/// candidate objects SHALL have a Usage Limits Count and Usage Limits Total
/// equal to or larger than the values specified in the request.
///
/// When an attribute that is defined as a structure is specified, all of the
/// structure fields are not REQUIRED to be specified. For instance, for the Link
/// attribute, if the Linked Object Identifier value is specified without the
/// Link Type value, then matching candidate objects have the Linked Object
/// Identifier as specified, irrespective of their Link Type.
///
/// When the Object Group attribute and the Object Group Member flag are
/// specified in the request, and the value specified for Object Group Member is
/// 'Group Member Fresh', matching candidate objects SHALL be fresh objects from
/// the object group. If there are no more fresh objects in the group, the server
/// MAY choose to generate a new object on-the-fly, based on server policy. If
/// the value specified for Object Group Member is 'Group Member Default', the
/// server locates the default object as defined by server policy.
///
/// The Storage Status Mask field is used to indicate whether on-line objects
/// (not archived or destroyed), archived objects, destroyed objects or any
/// combination of the above are to be searched.The server SHALL NOT return
/// unique identifiers for objects that are destroyed unless the Storage Status
/// Mask field includes the Destroyed Storage indicator. The server SHALL NOT
/// return unique identifiers for objects that are archived unless the Storage
/// Status Mask field includes the Archived Storage indicator.
#[derive(Serialize, Deserialize, Default, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Locate {
    /// An Integer object that indicates the maximum number of object
    /// identifiers the server MAY return.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maximum_items: Option<i32>,
    /// An Integer object that indicates the number of object identifiers to
    /// skip that satisfy the identification criteria specified in the request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset_items: Option<i32>,
    /// An Integer object (used as a bit mask) that indicates whether only
    /// on-line objects, only archived objects, destroyed objects or any
    /// combination of these, are to be searched. If omitted, then only on-line
    /// objects SHALL be returned.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage_status_mask: Option<StorageStatusMask>,
    /// An Enumeration object that indicates the object group member type.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_group_member: Option<ObjectGroupMember>,
    /// Specifies an attribute and its value(s) that are REQUIRED to match those
    /// in a candidate object (according to the matching rules defined above).
    pub attributes: Attributes,
    /// Inclusive Date ranges that candidates must satisfy (KMIP 2.1 §6.1.28).
    ///
    /// On the wire a range is two instances of the same Date attribute inside `attributes`; the
    /// TTLV layer moves them into this field when decoding and back when encoding (see
    /// `ttlv::locate_date_ranges`), so this field itself is never a wire element.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        rename = "LocateDateRange"
    )]
    pub date_ranges: Vec<LocateDateRange>,
}

impl_display!(Locate, "Locate", {
    opt maximum_items,
    opt offset_items,
    opt storage_status_mask,
    opt object_group_member,
    req attributes,
    req_debug date_ranges,
});

/// Names of the Date attributes a Locate request can restrict with a range, as they appear in
/// `Attributes`.
pub const LOCATE_DATE_ATTRIBUTES: [&str; 12] = [
    "ActivationDate",
    "ArchiveDate",
    "CompromiseDate",
    "CompromiseOccurrenceDate",
    "DeactivationDate",
    "DestroyDate",
    "InitialDate",
    "LastChangeDate",
    "OriginalCreationDate",
    "ProcessStartDate",
    "ProtectStopDate",
    "RotateDate",
];

/// An inclusive range on a Date attribute of a Locate request (KMIP 2.1 §6.1.28: two instances of
/// the same Date attribute). Neither bound is guaranteed to be the smaller one.
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct LocateDateRange {
    /// One of [`LOCATE_DATE_ATTRIBUTES`].
    pub attribute_name: String,
    pub start: OffsetDateTime,
    pub end: OffsetDateTime,
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct LocateResponse {
    /// An Integer object that indicates the number of object identifiers that
    /// satisfy the identification criteria specified in the request. A server
    /// MAY elect to omit this value from the Response if it is unable or
    /// unwilling to determine the total count of matched items.
    // A server MAY elect to return the Located Items value even if Offset Items is not present in
    // the Request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub located_items: Option<i32>,
    /// The Unique Identifier of the located objects.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_identifier: Option<Vec<UniqueIdentifier>>,
}

impl Display for LocateResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LocateResponse {{")?;
        if let Some(v) = self.located_items {
            write!(f, "  located_items: {v}")?;
        }
        if let Some(v) = &self.unique_identifier {
            for v in v {
                write!(f, "  unique_identifier: {v}")?;
            }
        }
        write!(f, "}}")
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Default, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct MAC {
    /// The Unique Identifier of the Managed Cryptographic Object that is the key to use for the MAC operation. If omitted, then the ID Placeholder value SHALL be used by the server as the Unique Identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_identifier: Option<UniqueIdentifier>,
    /// The Cryptographic Parameters (Hashing Algorithm) corresponding to the particular hash method requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cryptographic_parameters: Option<CryptographicParameters>,
    /// The data to be hashed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Vec<u8>>,
    /// Vendor extension (also a field of `Encrypt`): the initialization vector of an AES-GMAC.
    /// KMIP 2.1 `MAC` has no IV field; when absent the server draws a random IV.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub i_v_counter_nonce: Option<SensitiveBytes>,
    /// Specifies the existing stream or by-parts cryptographic operation (as returned from a previous call to this operation).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_value: Option<Vec<u8>>,
    /// Initial operation as Boolean
    #[serde(skip_serializing_if = "Option::is_none")]
    pub init_indicator: Option<bool>,
    /// Final operation as Boolean
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_indicator: Option<bool>,
}

impl_display!(MAC, "Mac", {
    opt unique_identifier,
    opt cryptographic_parameters,
    opt_len data,
    opt i_v_counter_nonce,
    opt_len correlation_value,
    opt init_indicator,
    opt final_indicator,
});

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct MACResponse {
    /// The Unique Identifier of the Managed Cryptographic Object that is the key used for the MAC operation.
    pub unique_identifier: UniqueIdentifier,
    /// The hashed data (as a Byte String).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "MACData")]
    pub mac_data: Option<Vec<u8>>,
    /// Specifies the stream or by-parts value to be provided in subsequent calls to this operation for performing cryptographic operations.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_value: Option<Vec<u8>>,
}

impl_display!(MACResponse, "MacResponse", {
    req unique_identifier,
    opt_len mac_data,
    opt_len correlation_value,
});

/// MAC Verify (KMIP 2.1 §6.1.33, Table 262)
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct MACVerify {
    #[serde(default = "UniqueIdentifier::id_placeholder")]
    pub unique_identifier: UniqueIdentifier,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cryptographic_parameters: Option<CryptographicParameters>,
    /// The data the MAC was computed over (optional; absent means no data in this part).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub data: Vec<u8>,
    /// The MAC to verify: required for single-part, optional for multi-part
    /// (it may be sent on the initial or the final part).
    #[serde(rename = "MACData", default, skip_serializing_if = "Vec::is_empty")]
    pub mac_data: Vec<u8>,
    /// Specifies the existing stream or by-parts cryptographic operation (as returned from a previous call to this operation).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_value: Option<Vec<u8>>,
    /// Initial operation as Boolean
    #[serde(skip_serializing_if = "Option::is_none")]
    pub init_indicator: Option<bool>,
    /// Final operation as Boolean
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_indicator: Option<bool>,
}

impl_display!(MACVerify, "MACVerify", {
    req unique_identifier,
    opt cryptographic_parameters,
    req_len data,
    req_len mac_data,
    opt_len correlation_value,
    opt init_indicator,
    opt final_indicator,
});

/// Response to a MAC Verify request (KMIP 2.1 Table 263)
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct MACVerifyResponse {
    pub unique_identifier: UniqueIdentifier,
    /// Present for single-part operations and for the final part of a multi-part operation only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validity_indicator: Option<ValidityIndicator>,
    /// Specifies the stream or by-parts value to be provided in subsequent calls to this operation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_value: Option<Vec<u8>>,
}

impl_display!(MACVerifyResponse, "MACVerifyResponse", {
    req unique_identifier,
    opt validity_indicator,
    opt_len correlation_value,
});

#[derive(Serialize, Deserialize, Default, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Query {
    /// Determines what information about the server is being queried.
    /// If omitted, then the server SHALL return all information that the
    /// client is allowed to see.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query_function: Option<Vec<QueryFunction>>,
    /// The Object Group(s) for which the Query is being performed (KMIP 2.1 Table 282).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "ObjectGroup"
    )]
    pub object_groups: Option<Vec<String>>,
}

impl Display for Query {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Query {{")?;
        if let Some(v) = &self.query_function {
            for func in v {
                write!(f, "  query_function: {func}")?;
            }
        }
        write!(f, "}}")
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug, Default)]
#[serde(rename_all = "PascalCase")]
pub struct QueryResponse {
    /// List of operations supported by the server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation: Option<Vec<OperationEnumeration>>,

    /// List of object types that the server supports.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_type: Option<Vec<ObjectType>>,

    /// List of vendor extensions supported by the server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor_identification: Option<String>,

    /// List of namespaces supported by the server.
    #[serde(rename = "ApplicationNamespace", alias = "ApplicationNamespaces")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application_namespaces: Option<Vec<String>>,

    /// Detailed information about the server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_information: Option<ServerInformation>,

    /// List of extensions supported by the server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension_information: Option<Vec<ExtensionInformation>>,

    /// List of attestation types supported by the server.
    #[serde(rename = "AttestationType", alias = "AttestationTypes")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation_types: Option<Vec<AttestationType>>,

    /// The RNG Parameters base object is a structure that contains a mandatory RNG Algorithm
    /// and a set of OPTIONAL fields that describe a Random Number Generator
    #[serde(rename = "RNGParameters", alias = "RngParameters")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rng_parameters: Option<Vec<RNGParameters>>,

    /// List of profiles supported by the server.
    #[serde(rename = "ProfileInformation", alias = "ProfilesInformation")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profiles_information: Option<Vec<ProfileInformation>>,

    /// List of supported validation authorities.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validation_information: Option<Vec<ValidationInformation>>,

    /// List of supported capabilities.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capability_information: Option<Vec<CapabilityInformation>>,

    /// List of default profiles.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub defaults_information: Option<DefaultsInformation>,

    /// Protection Storage Masks supported by the server (KMIP 2.1 §6.1.40, Table 283).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protection_storage_masks: Option<SupportedProtectionStorageMasks>,
}

impl Display for QueryResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "QueryResponse {{")?;
        if let Some(v) = &self.operation {
            for op in v {
                write!(f, "  operation: {op}")?;
            }
        }
        if let Some(v) = &self.object_type {
            for object_type in v {
                write!(f, "  object_type: {object_type}")?;
            }
        }
        if let Some(v) = &self.vendor_identification {
            write!(f, "  vendor_identification: {v}")?;
        }
        if let Some(v) = &self.application_namespaces {
            for v in v {
                write!(f, "  application_namespaces: {v}")?;
            }
        }
        if let Some(v) = &self.server_information {
            write!(f, "  server_information: {v}")?;
        }
        if let Some(v) = &self.extension_information {
            write!(f, "  extension_information: <items:{}>", v.len())?;
        }
        if let Some(v) = &self.attestation_types {
            for at in v {
                write!(f, "  attestation_types: {at}")?;
            }
        }
        if let Some(v) = &self.rng_parameters {
            write!(f, "  rng_parameters: <items:{}>", v.len())?;
        }
        if let Some(v) = &self.profiles_information {
            write!(f, "  profiles_information: <items:{}>", v.len())?;
        }
        if let Some(v) = &self.validation_information {
            write!(f, "  validation_information: <items:{}>", v.len())?;
        }
        if let Some(v) = &self.capability_information {
            for v in v {
                write!(f, "  capability_information: {v}")?;
            }
        }
        if let Some(v) = &self.defaults_information {
            write!(f, "  defaults_information: {v}")?;
        }
        if let Some(v) = &self.protection_storage_masks {
            write!(f, "  protection_storage_masks: {v}")?;
        }
        write!(f, "}}")
    }
}
/// Register
///
/// This operation requests the server to register a Managed Object that was
/// created by the client or obtained by the client through some other means,
/// allowing the server to manage the object. The arguments in the request are
/// similar to those in the Create operation, but contain the object itself for
/// storage by the server.
/// The request contains information about the type of object being registered
/// and attributes to be assigned to the object (e.g., Cryptographic Algorithm,
/// Cryptographic Length, etc.). This information SHALL be specified by the use
/// of a Attributes object.
/// If the Managed Object being registered is wrapped, the server SHALL create a
/// Link attribute of Link Type Wrapping Key Link pointing to the Managed Object
/// with which the Managed Object being registered is wrapped.
/// The response contains the Unique Identifier assigned by the server to the
/// registered object. The server SHALL copy the Unique Identifier returned by
/// this operation into the ID Placeholder variable. The Initial Date attribute
/// of the object SHALL be set to the current time.

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Register {
    /// Determines the type of object to be registered.
    pub object_type: ObjectType,
    /// Specifies desired attributes to be associated with the new object.
    pub attributes: Attributes,
    /// The object being registered. The object and attributes MAY be wrapped.
    pub object: Object,
    /// Specifies all permissible Protection Storage Mask selections for the new
    /// object
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protection_storage_masks: Option<ProtectionStorageMasks>,
}

impl_display!(Register, "Register", {
    req object_type,
    req attributes,
    req object,
    opt protection_storage_masks,
});

impl From<Register> for Import {
    fn from(register: Register) -> Self {
        Self {
            unique_identifier: UniqueIdentifier::from(""),
            object_type: register.object_type,
            replace_existing: Some(false),
            key_wrap_type: None,
            attributes: register.attributes,
            object: register.object,
        }
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct RegisterResponse {
    /// The Unique Identifier of the newly registered object.
    pub unique_identifier: UniqueIdentifier,
}

impl_display!(RegisterResponse, "RegisterResponse", { req unique_identifier });

/// Revoke
///
/// This operation requests the server to revoke a Managed Cryptographic Object
/// or an Opaque Object. The request contains a reason for the revocation (e.g.,
/// "key compromise", "cessation of operation", etc.). The operation has one of
/// two effects.
///
/// If the revocation reason is "key compromise" or "CA compromise",
/// then the object is placed into the "compromised" state; the Date is set to
/// the current date and time; and the Compromise Occurrence Date is set to the
/// value (if provided) in the Revoke request and if a value is not provided in
/// the Revoke request then Compromise Occurrence Date SHOULD be set to the
/// Initial Date for the object.
///
/// If the revocation reason is neither "key
/// compromise" nor "CA compromise", the object is placed into the "deactivated"
/// state, and the Deactivation Date is set to the current date and time.
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Revoke {
    /// Determines the object being revoked. If omitted, then the ID Placeholder
    /// value is used by the server as the Unique Identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_identifier: Option<UniqueIdentifier>,
    /// Specifies the reason for revocation.
    pub revocation_reason: RevocationReason,
    /// SHOULD be specified if the Revocation Reason is 'key compromise' or 'CA
    /// compromise' and SHALL NOT be specified for other Revocation Reason
    /// enumerations.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compromise_occurrence_date: Option<OffsetDateTime>,
    /// Cosmian extension: when true, the server will cascade revocation to linked key(s)
    /// in the same key pair. Defaults to false when omitted to preserve KMIP vector behavior.
    #[serde(skip_serializing_if = "<&bool>::not", default)]
    pub cascade: bool,
}

impl_display!(Revoke, "Revoke", {
    opt unique_identifier,
    req revocation_reason,
    opt compromise_occurrence_date,
    req cascade,
});

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct RevokeResponse {
    /// The Unique Identifier of the object.
    pub unique_identifier: UniqueIdentifier,
}

impl_display!(RevokeResponse, "RevokeResponse", { req unique_identifier });

/// This request is used to generate a replacement key for an existing symmetric key.
///
/// It is analogous to the Create operation, except that attributes of
/// the replacement key are copied from the existing key, with the exception of
/// the attributes listed in Re-key Attribute Requirements.
/// As the replacement key takes over the name attribute of the existing key, Re-key SHOULD only be performed once on a given key.
///
/// The server SHALL copy the Unique Identifier of the replacement key returned by this operation into the ID Placeholder variable.
/// For the existing key, the server SHALL create a Link attribute of Link Type Replacement Object pointing to the replacement key. For the replacement key, the server SHALL create a Link attribute of Link Type Replaced Key pointing to the existing key.
/// An Offset MAY be used to indicate the difference between the Initial Date and the Activation Date of the replacement key. If no Offset is specified, the Activation Date, Process Start Date, Protect Stop Date and Deactivation Date values are copied from the existing key.
#[derive(Serialize, Deserialize, Default, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct ReKey {
    // Determines the existing Symmetric Key being re-keyed. If omitted, then the ID Placeholder value is used by the server as the Unique Identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_identifier: Option<UniqueIdentifier>,

    // An Interval object indicating the difference between the Initial Date and the Activation Date of the replacement key to be created.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::ttlv::interval::serialize_option_secs"
    )]
    pub offset: Option<i64>,

    /// Specifies desired attributes to be associated with the new object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Attributes>,

    /// Specifies all permissible Protection Storage Mask selections for the new
    /// object
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protection_storage_masks: Option<ProtectionStorageMasks>,
}

impl_display!(ReKey, "ReKey", {
    opt unique_identifier,
    opt offset,
    opt attributes,
    opt protection_storage_masks,
});

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct ReKeyResponse {
    // The Unique Identifier of the newly created replacement Private Key object.
    pub unique_identifier: UniqueIdentifier,
}

impl_display!(ReKeyResponse, "ReKeyResponse", { req unique_identifier });

/// `RekeyKeyPair`
/// This request is used to generate a replacement key pair for an existing
/// public/private key pair. It is analogous to the Create Key Pair operation,
/// except that attributes of the replacement key pair are copied from the
/// existing key pair, with the exception of the attributes listed in Re-key Key
/// Pair Attribute Requirements tor.
///
/// As the replacement of the key pair takes over the name attribute for the
/// existing public/private key pair, Re-key Key Pair SHOULD only be performed
/// once on a given key pair.
///
/// For both the existing public key and private key, the server SHALL create a
/// Link attribute of Link Type Replacement Key pointing to the replacement
/// public and private key, respectively. For both the replacement public and
/// private key, the server SHALL create a Link attribute of Link Type Replaced
/// Key pointing to the existing public and private key, respectively.
///
/// The server SHALL copy the Private Key Unique Identifier of the replacement
/// private key returned by this operation into the ID Placeholder variable.
///
/// An Offset MAY be used to indicate the difference between the Initial Date and
/// the Activation Date of the replacement key pair. If no Offset is specified,
/// the Activation Date and Deactivation Date values are copied from the existing
/// key pair. If Offset is set and dates exist for the existing key pair, then
/// the dates of the replacement key pair SHALL be set based on the dates of the
/// existing key pair as follows
#[derive(Serialize, Deserialize, Default, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct ReKeyKeyPair {
    // Determines the existing Asymmetric key pair to be re-keyed.  If omitted, then the ID
    // Placeholder is substituted by the server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_key_unique_identifier: Option<UniqueIdentifier>,

    // An Interval object indicating the difference between the Initial Date and the Activation
    // Date of the replacement key pair to be created.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::ttlv::interval::serialize_option_secs"
    )]
    pub offset: Option<i64>,

    // Specifies desired attributes that apply to both the Private and Public Key Objects.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub common_attributes: Option<Attributes>,

    // Specifies attributes that apply to the Private Key Object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_key_attributes: Option<Attributes>,

    // Specifies attributes that apply to the Public Key Object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key_attributes: Option<Attributes>,

    // Specifies all Protection Storage Mask selections that are permissible for the new Private
    // Key and new Public Key objects
    #[serde(skip_serializing_if = "Option::is_none")]
    pub common_protection_storage_masks: Option<ProtectionStorageMasks>,

    // Specifies all Protection
    // Storage Mask selections that are permissible for the new Private Key object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_protection_storage_masks: Option<ProtectionStorageMasks>,

    // Specifies all Protection
    // Storage Mask selections that are permissible for the new Public Key object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_protection_storage_masks: Option<ProtectionStorageMasks>,
}

impl_display!(ReKeyKeyPair, "ReKeyKeyPair", {
    opt private_key_unique_identifier,
    opt offset,
    opt common_attributes,
    opt private_key_attributes,
    opt public_key_attributes,
    opt common_protection_storage_masks,
    opt private_protection_storage_masks,
    opt public_protection_storage_masks,
});

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct ReKeyKeyPairResponse {
    pub private_key_unique_identifier: UniqueIdentifier,
    pub public_key_unique_identifier: UniqueIdentifier,
}

impl_display!(ReKeyKeyPairResponse, "ReKeyKeyPairResponse", {
    req private_key_unique_identifier,
    req public_key_unique_identifier,
});

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct SetAttribute {
    /// The Unique Identifier of the object. If omitted, then the ID Placeholder value is used by the server as the Unique Identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_identifier: Option<UniqueIdentifier>,
    /// Specifies the new value for the attribute associated with the object.
    pub new_attribute: Attribute,
}

impl_display!(SetAttribute, "SetAttribute", { opt unique_identifier, req new_attribute });

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct SetAttributeResponse {
    /// The Unique Identifier of the object
    pub unique_identifier: UniqueIdentifier,
}

impl_display!(SetAttributeResponse, "SetAttributeResponse", { req unique_identifier });

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
pub struct StatusResponse {
    pub kacls_url: String,
}

/// Validate
///
/// This operation requests the server to validate a certificate chain and return
/// information on its validity. Only a single certificate chain SHALL be
/// included in each request.
///
/// The request MAY contain a list of certificate objects, and/or a list of
/// Unique Identifiers that identify Managed Certificate objects.
/// Together, the two lists compose a certificate chain to be validated.
/// The request MAY also contain a date for which all certificates in the
/// certificate chain are REQUIRED to be valid.
/// The method or policy by which validation is conducted is a decision of the
/// server and is outside of the scope of this protocol.
/// Likewise, the order in which the supplied certificate chain is validated and
/// the specification of trust anchors used to terminate validation are also
/// controlled by the server.
#[derive(Serialize, Clone, Deserialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Validate {
    /// One or more Certificates (KMIP 2.1 §6.1.57 Table 340: Certificate structures).
    // The TTLV deserializer reports a `Certificate` structure inside a structure under the
    // key `Object` (it is a KMIP Object variant), hence the alias.
    #[serde(alias = "Object", skip_serializing_if = "Option::is_none")]
    pub certificate: Option<Vec<Certificate>>,
    /// One or more Unique Identifiers of Certificate Objects.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_identifier: Option<Vec<UniqueIdentifier>>,
    /// A Date-Time object indicating when the certificate chain needs to be
    /// valid. If omitted, the current date and time SHALL be assumed.
    #[serde(
        rename = "ValidityDate",
        alias = "ValidityTime",
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::ttlv::asn1_date_time"
    )]
    pub validity_time: Option<String>,
}

impl Display for Validate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Validate {{")?;
        if let Some(certificates) = &self.certificate {
            for certificate in certificates {
                write!(
                    f,
                    "  certificate: {}",
                    certificate.certificate_value.len_display()
                )?;
            }
        }
        if let Some(v) = &self.unique_identifier {
            for uid in v {
                write!(f, "  unique_identifier: {uid}")?;
            }
        }
        if let Some(v) = &self.validity_time {
            write!(f, "  validity_time: {v}")?;
        }
        write!(f, "}}")
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct ValidateResponse {
    /// An Enumeration object indicating whether the certificate chain is valid,
    /// invalid, or unknown.
    pub validity_indicator: ValidityIndicator,
}

impl_display!(ValidateResponse, "ValidateResponse", { req validity_indicator });

/// This operation requests the server to perform a signature operation on the provided data using a Managed Cryptographic Object as the key for the signature operation.
///
/// The request contains information about the cryptographic parameters (digital signature algorithm or cryptographic algorithm and hash algorithm) and the data to be signed. The cryptographic parameters MAY be omitted from the request as they can be specified as associated attributes of the Managed Cryptographic Object.
///
/// If the Managed Cryptographic Object referenced has a Usage Limits attribute then the server SHALL obtain an allocation from the current Usage Limits value prior to performing the signing operation. If the allocation is unable to be obtained the operation SHALL return with a result status of Operation Failed and result reason of Permission Denied.
///
/// The response contains the Unique Identifier of the Managed Cryptographic Object used as the key and the result of the signature operation.
///
/// The success or failure of the operation is indicated by the Result Status (and if failure the Result Reason) in the response header.
#[derive(Serialize, Deserialize, Default, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Sign {
    /// The Unique Identifier of the Managed
    /// Cryptographic Object that is the key to
    /// use for the signature operation. If
    /// omitted, then the ID Placeholder value
    /// SHALL be used by the server as the
    /// Unique Identifier
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_identifier: Option<UniqueIdentifier>,

    /// The Cryptographic Parameters corresponding to the
    /// particular signature method requested.
    /// If there are no Cryptographic
    /// Parameters associated with the
    /// Managed Cryptographic Object and
    /// the algorithm requires parameters then
    /// the operation SHALL return with a
    /// Result Status of Operation Failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cryptographic_parameters: Option<CryptographicParameters>,

    /// The data to be signed
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<SensitiveBytes>,

    /// The digest of the data to be signed.
    /// Provided when the data has been pre-hashed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digested_data: Option<Vec<u8>>,

    /// Specifies the existing stream or by-
    /// parts cryptographic operation (as
    /// returned from a previous call to this
    /// operation)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_value: Option<Vec<u8>>,

    /// Initial operation as Boolean
    #[serde(skip_serializing_if = "Option::is_none")]
    pub init_indicator: Option<bool>,

    /// Final operation as Boolean
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_indicator: Option<bool>,
}

impl_display!(Sign, "Sign", {
    opt unique_identifier,
    opt cryptographic_parameters,
    opt data,
    opt_len digested_data,
    opt_len correlation_value,
    opt init_indicator,
    opt final_indicator,
});

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct SignResponse {
    /// The Unique Identifier of the Managed
    /// Cryptographic Object that was the key
    /// used for the signature operation.
    pub unique_identifier: UniqueIdentifier,
    /// The signature data (as a Byte String).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_data: Option<Vec<u8>>,
    /// Specifies the stream or by-parts value
    /// to be provided in subsequent calls to
    /// this operation for performing
    /// cryptographic operations.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_value: Option<Vec<u8>>,
}

impl_display!(SignResponse, "SignResponse", {
    req unique_identifier,
    opt_len signature_data,
    opt_len correlation_value,
});

/// Signature Verify operation request
#[derive(Default, Clone, Deserialize, PartialEq, Eq, Serialize, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct SignatureVerify {
    /// The Unique Identifier of the Managed Cryptographic Object that is the key to use for the signature verify operation
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_identifier: Option<UniqueIdentifier>,
    /// The Cryptographic Parameters corresponding to the particular signature verification method requested
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cryptographic_parameters: Option<CryptographicParameters>,
    /// The data that was signed
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Vec<u8>>,
    /// The digested data to be verified
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digested_data: Option<Vec<u8>>,
    /// The signature to be verified
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_data: Option<Vec<u8>>,
    /// Specifies the existing stream or by-parts cryptographic operation
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_value: Option<Vec<u8>>,
    /// Initial operation indicator
    #[serde(skip_serializing_if = "Option::is_none")]
    pub init_indicator: Option<bool>,
    /// Final operation indicator
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_indicator: Option<bool>,
}

impl_display!(SignatureVerify, "SignatureVerify", {
    opt unique_identifier,
    opt cryptographic_parameters,
    opt_len data,
    opt_len digested_data,
    opt_len signature_data,
    opt_len correlation_value,
    opt init_indicator,
    opt final_indicator,
});

/// Signature Verify operation response
#[derive(Clone, Deserialize, PartialEq, Eq, Serialize, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct SignatureVerifyResponse {
    /// The Unique Identifier of the Managed Cryptographic Object that is the key used for the verification operation
    pub unique_identifier: UniqueIdentifier,
    /// An Enumeration object indicating whether the signature is valid, invalid, or unknown
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validity_indicator: Option<ValidityIndicator>,
    /// The OPTIONAL recovered data for those signature algorithms where data recovery from the signature is supported
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Vec<u8>>,
    /// Specifies the stream or by-parts value to be provided in subsequent calls to this operation
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_value: Option<Vec<u8>>,
}

impl_display!(SignatureVerifyResponse, "SignatureVerifyResponse", {
    req unique_identifier,
    opt validity_indicator,
    opt_len data,
    opt_len correlation_value,
});

#[cfg(test)]
mod tests {
    use super::{Activate, Encrypt, PKCS11Function};
    use crate::{
        SensitiveBytes,
        kmip_2_1::{
            kmip_data_structures::DerivationParameters,
            kmip_types::{UniqueIdentifier, UniqueIdentifierEnumeration},
        },
    };

    /// Logging `{request}` must never write plaintext, IV, nonce or AAD: only their lengths.
    #[test]
    fn encrypt_display_shows_byte_lengths_not_content() {
        let encrypt = Encrypt {
            data: Some(SensitiveBytes::from(b"top-secret-plaintext".to_vec())),
            i_v_counter_nonce: Some(b"secret-iv-12".to_vec().into()),
            authenticated_encryption_additional_data: Some(b"secret-aad".to_vec().into()),
            ..Encrypt::default()
        };
        let shown = encrypt.to_string();
        assert!(shown.contains("data: <20 bytes>"), "{shown}");
        assert!(shown.contains("i_v_counter_nonce: <12 bytes>"), "{shown}");
        assert!(
            shown.contains("authenticated_encryption_additional_data: <10 bytes>"),
            "{shown}"
        );
        for leaked in ["secret", "plaintext", "dG9w", "c2VjcmV0"] {
            assert!(!shown.contains(leaked), "{leaked} leaked in: {shown}");
        }
    }

    /// The salt, IV and derivation data of a key derivation are secrets of the caller.
    #[test]
    fn derivation_parameters_display_hides_bytes() {
        let shown = DerivationParameters {
            initialization_vector: Some(b"SECRET-IV".to_vec().into()),
            derivation_data: Some(SensitiveBytes::from(b"SECRET-DATA".to_vec())),
            salt: Some(b"SECRET-SALT".to_vec().into()),
            ..DerivationParameters::default()
        }
        .to_string();
        for field in [
            "initialization_vector: <9 bytes>",
            "derivation_data: <11 bytes>",
            "salt: <11 bytes>",
        ] {
            assert!(shown.contains(field), "{shown}");
        }
        assert!(!shown.contains("SECRET"), "{shown}");
    }

    /// No secret-bearing request may leak a secret through `Display` or `Debug`.
    #[test]
    fn secret_bearing_requests_never_leak_through_display_or_debug() {
        use std::fmt::{Debug, Display};

        use num_bigint_dig::BigInt;

        use super::{Decrypt, DeriveKey, Import, PKCS11, PKCS11Response};
        use crate::{
            SafeBigInt,
            kmip_0::kmip_types::{Authentication, Credential, CredentialType, CredentialValue},
            kmip_2_1::{
                kmip_attributes::Attributes,
                kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue},
                kmip_objects::{Object, ObjectType, PrivateKey},
                kmip_types::{DerivationMethod, KeyFormatType},
            },
        };

        const MARKER: &[u8] = b"SECRET-MARKER";
        let marker = || SensitiveBytes::from(MARKER.to_vec());
        // A derived `BigInt` `Debug` prints decimal digits/limbs, never the marker text.
        let decimal = BigInt::from_bytes_be(num_bigint_dig::Sign::Plus, MARKER).to_string();
        // Limb values as printed by a derived `Debug` of the same `BigInt`.
        let limbs: Vec<String> = format!(
            "{:?}",
            BigInt::from_bytes_be(num_bigint_dig::Sign::Plus, MARKER)
        )
        .split(|c: char| !c.is_ascii_digit())
        .filter(|t| t.len() > 6)
        .map(ToOwned::to_owned)
        .collect();
        assert_ne!(limbs.len(), 0);
        let byte_list = format!("{MARKER:?}");
        let check = |what: &str, op: &dyn Debug, display: Option<&dyn Display>| {
            let mut outputs = vec![format!("{op:?}")];
            outputs.extend(display.map(ToString::to_string));
            for out in outputs {
                for leaked in [
                    "SECRET-MARKER",
                    &byte_list[1..byte_list.len() - 1],
                    "U0VDUkVULU1BUktFUg",
                    decimal.as_str(),
                ]
                .into_iter()
                .chain(limbs.iter().map(String::as_str))
                {
                    assert!(!out.contains(leaked), "{what} leaks {leaked}: {out}");
                }
            }
        };

        let encrypt = Encrypt {
            data: Some(marker()),
            i_v_counter_nonce: Some(marker()),
            authenticated_encryption_additional_data: Some(marker()),
            ..Encrypt::default()
        };
        check("Encrypt", &encrypt, Some(&encrypt));

        let decrypt = Decrypt {
            i_v_counter_nonce: Some(marker()),
            authenticated_encryption_additional_data: Some(marker()),
            authenticated_encryption_tag: Some(marker()),
            ..Decrypt::default()
        };
        check("Decrypt", &decrypt, Some(&decrypt));

        let pkcs11 = PKCS11 {
            pkcs11_interface: None,
            pkcs11_function: Some(PKCS11Function::C_Login),
            pkcs11_input_parameters: Some(marker()),
            correlation_value: None,
        };
        check("PKCS11", &pkcs11, Some(&pkcs11));
        let pkcs11_response = PKCS11Response {
            pkcs11_function: Some(PKCS11Function::C_Login),
            pkcs11_output_parameters: Some(marker()),
            pkcs11_return_code: None,
            pkcs11_interface: None,
            correlation_value: None,
        };
        check("PKCS11Response", &pkcs11_response, Some(&pkcs11_response));

        let derive_key = DeriveKey::new_single_base(
            ObjectType::SymmetricKey,
            UniqueIdentifier::TextString("base".to_owned()),
            DerivationMethod::PBKDF2,
            DerivationParameters {
                initialization_vector: Some(marker()),
                derivation_data: Some(marker()),
                salt: Some(marker()),
                ..DerivationParameters::default()
            },
            Attributes::default(),
        );
        check("DeriveKey", &derive_key, Some(&derive_key));

        let private_key = Object::PrivateKey(PrivateKey {
            key_block: KeyBlock {
                key_format_type: KeyFormatType::TransparentRSAPrivateKey,
                key_compression_type: None,
                key_value: Some(KeyValue::Structure {
                    key_material: KeyMaterial::TransparentRSAPrivateKey {
                        modulus: Box::new(BigInt::from(3)),
                        private_exponent: Some(Box::new(SafeBigInt::from_bytes_be(MARKER))),
                        public_exponent: None,
                        p: None,
                        q: None,
                        prime_exponent_p: None,
                        prime_exponent_q: None,
                        c_r_t_coefficient: None,
                    },
                    attributes: None,
                }),
                cryptographic_algorithm: None,
                cryptographic_length: None,
                key_wrapping_data: None,
            },
        });
        let import = Import {
            unique_identifier: UniqueIdentifier::TextString("k".to_owned()),
            object_type: ObjectType::PrivateKey,
            replace_existing: None,
            key_wrap_type: None,
            attributes: Attributes::default(),
            object: private_key,
        };
        check("Import", &import, Some(&import));

        let login = Authentication {
            credential: vec![Credential {
                credential_type: CredentialType::UsernameAndPassword,
                credential_value: CredentialValue::UsernameAndPassword {
                    username: "alice".to_owned(),
                    password: Some("SECRET-MARKER".to_owned()),
                },
            }],
        };
        let login = Authentication {
            credential: vec![
                login.credential[0].clone(),
                Credential {
                    credential_type: CredentialType::OneTimePassword,
                    credential_value: CredentialValue::OneTimePassword {
                        username: "alice".to_owned(),
                        password: Some("SECRET-MARKER".to_owned()),
                        one_time_password: "SECRET-MARKER".to_owned(),
                    },
                },
                Credential {
                    credential_type: CredentialType::HashedPassword,
                    credential_value: CredentialValue::HashedPassword {
                        username: "alice".to_owned(),
                        timestamp: 0,
                        hashing_algorithm: None,
                        hashed_password: MARKER.to_vec(),
                    },
                },
            ],
        };
        check("Authentication", &login, None);
    }

    /// KMIP 2.1 §11.38: codes are the 1-based offsets in `CK_FUNCTION_LIST_3_0`
    /// (`version` excluded): `C_Initialize`, `C_Finalize`, `C_GetInfo`, ...
    #[test]
    fn pkcs11_function_codes_follow_function_list_offsets() {
        for (code, function) in [
            (1, PKCS11Function::C_Initialize),
            (2, PKCS11Function::C_Finalize),
            (3, PKCS11Function::C_GetInfo),
            (13, PKCS11Function::C_OpenSession),
            (30, PKCS11Function::C_EncryptInit),
            (65, PKCS11Function::C_GenerateRandom),
            (92, PKCS11Function::C_MessageVerifyFinal),
        ] {
            assert_eq!(PKCS11Function::from_repr(code), Some(function));
        }
    }

    #[test]
    fn omitted_activate_identifier_uses_id_placeholder() -> Result<(), String> {
        let activate: Activate = serde_json::from_str("{}").map_err(|error| error.to_string())?;
        if activate.unique_identifier
            == UniqueIdentifier::Enumeration(UniqueIdentifierEnumeration::IDPlaceholder)
        {
            Ok(())
        } else {
            Err("omitted Activate identifier did not use ID Placeholder".to_owned())
        }
    }
}
