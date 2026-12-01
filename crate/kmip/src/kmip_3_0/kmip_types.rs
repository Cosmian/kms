// A still incomplete list of the KMIP types:
// see https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.html

// see CryptographicUsageMask
use std::{
    fmt,
    fmt::{Display, Formatter},
};

use kmip_derive::{KmipEnumDeserialize, KmipEnumSerialize, kmip_enum};
use serde::{
    Deserialize, Serialize,
    de::{self, Visitor},
};
use strum::Display;

use crate::{
    kmip_0::kmip_types::{DRBGAlgorithm, FIPS186Variation, HashingAlgorithm, RNGAlgorithm},
    kmip_2_1::extra::tagging::VENDOR_ATTR_TAG, // shared tagging utilities from kmip_2_1
};

pub const VENDOR_ATTR_AAD: &str = "aad";

#[kmip_enum]
pub enum CertificateRequestType {
    CRMF = 0x01,
    PKCS10 = 0x02,
    PEM = 0x03,
}

#[kmip_enum]
pub enum OpaqueDataType {
    Unknown = 0x8000_0001,
    /// Vendor-specific opaque data type used in interoperability test vectors
    Vendor = 0x8012_3456,
}

#[kmip_enum]
pub enum SplitKeyMethod {
    XOR = 0x0000_0001,
    // #[serde(rename = "Polynomial Sharing GF (2^16)")]
    PolynomialSharingGf216 = 0x0000_0002,
    // #[serde(rename = "Polynomial Sharing Prime Field")]
    PolynomialSharingPrimeField = 0x0000_0003,
    // #[serde(rename = "Polynomial Sharing GF (2^8)")]
    PolynomialSharingGf28 = 0x0000_0004,
}

/// Keys have a default Key Format Type that SHALL be produced by KMIP servers.
///
/// The default Key Format Type by object (and algorithm) is listed in the following table:
///
/// | Type | Default Key Format Type |
/// |------|-------------------------|
/// | Certificate | X.509 |
/// | Certificate | PKCS#7 |
/// | Certificate Request | PKCS#10 |
/// | Opaque Object | Opaque |
/// | PGP Key | Raw |
/// | Secret Data | Raw |
/// | Symmetric Key | Raw |
/// | Split Key | Raw |
/// | RSA Private Key | PKCS#1 |
/// | RSA Public Key | PKCS#1 |
/// | EC Private Key | Transparent EC Private Key |
/// | EC Public Key | Transparent EC Public Key |
/// | DSA Private Key | Transparent DSA Private Key |
/// | DSA Public Key | Transparent DSA Public Key |
///
/// Cosmian Note: These default formats are outdated. So, even though default export
/// formats are enforced, storage formats are:
///  - PKCS#8 DER for RSA and EC private Keys (RFC 5208 and 5958)
///  - SPKI DER (RFC 5480) for RSA and EC public keys
///  - X509 DER for certificates (RFC 5280)
///  - PKCS#10 DER for certificate requests (RFC 2986)
///  - `TransparentSymmetricKey` for symmetric keys
///  - Raw for opaque objects and Secret Data
pub use crate::kmip_0::kmip_types::{CryptographicAlgorithm, KeyFormatType};
pub use crate::kmip_0::kmip_types::{
    CryptographicDomainParameters, DerivationMethod, KeyCompressionType, ProtectionStorageMasks,
    RecommendedCurve,
};

#[kmip_enum]
pub enum ObjectGroupMember {
    Group_Member_Fresh = 0x0000_0001,
    Group_Member_Default = 0x0000_0002,
    // Extensions 8XXXXXXX
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[repr(transparent)]
pub struct StorageStatusMask(u32);

bitflags::bitflags! {
    impl StorageStatusMask: u32 {
        const OnlineStorage=0x0000_0001;
        const ArchivalStorage=0x0000_0002;
        const DestroyedStorage=0x0000_0004;
        // Extensions XXXXXXX0
    }
}

impl Display for StorageStatusMask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut parts: Vec<&str> = Vec::new();
        if self.contains(Self::OnlineStorage) {
            parts.push("Online Storage");
        }
        if self.contains(Self::ArchivalStorage) {
            parts.push("Archival Storage");
        }
        if self.contains(Self::DestroyedStorage) {
            parts.push("Destroyed Storage");
        }
        write!(f, "{}", parts.join(" | "))
    }
}

impl Serialize for StorageStatusMask {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_i32(i32::try_from(self.bits()).map_err(serde::ser::Error::custom)?)
    }
}

impl<'de> Deserialize<'de> for StorageStatusMask {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct StorageStatusMaskVisitor;

        impl Visitor<'_> for StorageStatusMaskVisitor {
            type Value = StorageStatusMask;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("struct StorageStatusMask")
            }

            fn visit_u32<E>(self, v: u32) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(StorageStatusMask(v))
            }

            // used by the TTLV representation
            fn visit_i32<E>(self, v: i32) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(StorageStatusMask(
                    u32::try_from(v).map_err(de::Error::custom)?,
                ))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(StorageStatusMask(
                    u32::try_from(v).map_err(de::Error::custom)?,
                ))
            }

            // used by the direct JSON representation
            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(StorageStatusMask(
                    u32::try_from(v).map_err(de::Error::custom)?,
                ))
            }
        }
        deserializer.deserialize_any(StorageStatusMaskVisitor)
    }
}

#[kmip_enum]
pub enum LinkType {
    /// For Certificate objects: the parent certificate for a certificate in a
    /// certificate chain. For Public Key objects: the corresponding
    /// certificate(s), containing the same public key.
    CertificateLink = 0x0000_0101,
    /// For a Private Key object: the public key corresponding to the private
    /// key. For a Certificate object: the public key contained in the
    /// certificate.
    PublicKeyLink = 0x0000_0102,
    /// For a Public Key object: the private key corresponding to the public
    /// key.
    PrivateKeyLink = 0x0000_0103,
    /// For a derived Symmetric Key or Secret Data object: the object(s) from
    /// which the current symmetric key was derived.
    DerivationBaseObjectLink = 0x0000_0104,
    /// The symmetric key(s) or Secret Data object(s) that were derived from
    /// the current object.
    DerivedKeyLink = 0x0000_0105,
    /// For a Symmetric Key, an Asymmetric Private Key, or an Asymmetric
    /// Public Key object: the key that resulted from the re-key of the current
    /// key. For a Certificate object: the certificate that resulted from the
    /// re- certify. Note that there SHALL be only one such replacement
    /// object per Managed Object.
    ReplacementObjectLink = 0x0000_0106,
    /// For a Symmetric Key, an Asymmetric Private Key, or an Asymmetric
    /// Public Key object: the key that was re-keyed to obtain the current key.
    /// For a Certificate object: the certificate that was re-certified to
    /// obtain the current certificate.
    ReplacedObjectLink = 0x0000_0107,
    /// For all object types: the container or other parent object corresponding
    /// to the object.
    ParentLink = 0x0000_0108,
    /// For all object types: the subordinate, derived or other child object
    /// corresponding to the object.
    ChildLink = 0x0000_0109,
    /// For all object types: the previous object to this object.
    PreviousLink = 0x0000_010A,
    /// For all object types: the next object to this object.
    NextLink = 0x0000_010B,
    PKCS12CertificateLink = 0x0000_010C,
    PKCS12PasswordLink = 0x0000_010D,
    /// For wrapped objects: the object that was used to wrap this object.
    WrappingKeyLink = 0x0000_010E,
    // Extensions 8XXXXXXX
}

pub use crate::kmip_0::kmip_types::{
    LinkedObjectIdentifier, UniqueIdentifier, UniqueIdentifierEnumeration,
};

/// The Link attribute is a structure used to create a link from one Managed
/// Cryptographic Object to another, closely related target Managed
/// Cryptographic Object. The link has a type, and the allowed types differ,
/// depending on the Object Type of the Managed Cryptographic Object, as listed
/// below. The Linked Object Identifier identifies the target Managed
/// Cryptographic Object by its Unique Identifier. The link contains information
/// about the association  between the Managed Objects (e.g., the private key
/// corresponding to a public key; the parent certificate for a certificate in a
/// chain; or for a derived symmetric key, the base key from which it was
/// derived).
///
/// The Link attribute SHOULD be present for private keys and public keys
/// for which a certificate chain is stored by the server,
/// and for certificates in a certificate chain.
///
/// Note that it is possible for a Managed Object
/// to have multiple instances of the Link attribute (e.g., a Private Key has
/// links to the associated certificate, as well as the associated public key; a
/// Certificate object has links to both the public key and to the certificate
/// of the certification authority (CA) that signed the certificate).
///
/// It is also possible that a Managed Object does not have links to associated
/// cryptographic objects. This MAY occur in cases where the associated key
/// material is not available to the server or client (e.g., the registration of
/// a CA Signer certificate with a server, where the corresponding private key
/// is held in a different manner).
#[derive(Serialize, Deserialize, Clone, Eq, PartialEq, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Link {
    pub link_type: LinkType,
    pub linked_object_identifier: LinkedObjectIdentifier,
}

impl Display for Link {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Link {{ link_type: {}, linked_object_identifier: {} }}",
            self.link_type, self.linked_object_identifier
        )
    }
}

pub use crate::kmip_0::kmip_types::{CertificateAttributes, VendorAttribute, VendorAttributeValue};

#[derive(Serialize, Deserialize, Clone, Debug, Eq, PartialEq)]
#[serde(rename_all = "PascalCase")]
pub struct VendorAttributeReference {
    pub vendor_identification: String,
    pub attribute_name: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Eq, PartialEq)]
#[serde(untagged)]
pub enum AttributeReference {
    Vendor(VendorAttributeReference),
    Standard(Tag),
}

impl Display for AttributeReference {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vendor(v) => write!(
                f,
                "VendorAttributeReference {{ vendor_identification: {}, attribute_name: {} }}",
                v.vendor_identification, v.attribute_name
            ),
            Self::Standard(t) => write!(f, "Tag::{t}"),
        }
    }
}

impl AttributeReference {
    #[must_use]
    pub fn tags_reference(vendor_id: &str) -> Self {
        Self::Vendor(VendorAttributeReference {
            vendor_identification: vendor_id.to_owned(),
            attribute_name: VENDOR_ATTR_TAG.to_owned(),
        })
    }
}

#[kmip_enum]
pub enum Tag {
    ActivationDate = 0x42_0001,
    ApplicationData = 0x42_0002,
    ApplicationNamespace = 0x42_0003,
    ApplicationSpecificInformation = 0x42_0004,
    ArchiveDate = 0x42_0005,
    AsynchronousCorrelationValue = 0x42_0006,
    AsynchronousIndicator = 0x42_0007,
    Attribute = 0x42_0008,
    AttributeName = 0x42_000A,
    AttributeValue = 0x42_000B,
    Authentication = 0x42_000C,
    BatchCount = 0x42_000D,
    BatchErrorContinuationOption = 0x42_000E,
    BatchItem = 0x42_000F,
    BatchOrderOption = 0x42_0010,
    BlockCipherMode = 0x42_0011,
    CancellationResult = 0x42_0012,
    Certificate = 0x42_0013,
    CertificateRequest = 0x42_0018,
    CertificateRequestType = 0x42_0019,
    CertificateType = 0x42_001D,
    CertificateValue = 0x42_001E,
    CompromiseDate = 0x42_0020,
    CompromiseOccurrenceDate = 0x42_0021,
    ContactInformation = 0x42_0022,
    Credential = 0x42_0023,
    CredentialType = 0x42_0024,
    CredentialValue = 0x42_0025,
    CriticalityIndicator = 0x42_0026,
    CRTCoefficient = 0x42_0027,
    CryptographicAlgorithm = 0x42_0028,
    CryptographicDomainParameters = 0x42_0029,
    CryptographicLength = 0x42_002A,
    CryptographicParameters = 0x42_002B,
    CryptographicUsageMask = 0x42_002C,
    D = 0x42_002E,
    DeactivationDate = 0x42_002F,
    DerivationData = 0x42_0030,
    DerivationMethod = 0x42_0031,
    DerivationParameters = 0x42_0032,
    DestroyDate = 0x42_0033,
    Digest = 0x42_0034,
    DigestValue = 0x42_0035,
    EncryptionKeyInformation = 0x42_0036,
    G = 0x42_0037,
    HashingAlgorithm = 0x42_0038,
    InitialDate = 0x42_0039,
    InitializationVector = 0x42_003A,
    IterationCount = 0x42_003C,
    IVCounterNonce = 0x42_003D,
    J = 0x42_003E,
    Key = 0x42_003F,
    KeyBlock = 0x42_0040,
    KeyCompressionType = 0x42_0041,
    KeyFormatType = 0x42_0042,
    KeyMaterial = 0x42_0043,
    KeyPartIdentifier = 0x42_0044,
    KeyValue = 0x42_0045,
    KeyWrappingData = 0x42_0046,
    KeyWrappingSpecification = 0x42_0047,
    LastChangeDate = 0x42_0048,
    LeaseTime = 0x42_0049,
    Link = 0x42_004A,
    LinkType = 0x42_004B,
    LinkedObjectIdentifier = 0x42_004C,
    MACSignature = 0x42_004D,
    MACSignatureKeyInformation = 0x42_004E,
    MaximumItems = 0x42_004F,
    MaximumResponseSize = 0x42_0050,
    MessageExtension = 0x42_0051,
    Modulus = 0x42_0052,
    Name = 0x42_0053,
    NameType = 0x42_0054,
    NameValue = 0x42_0055,
    ObjectGroup = 0x42_0056,
    ObjectType = 0x42_0057,
    Offset = 0x42_0058,
    OpaqueDataType = 0x42_0059,
    OpaqueDataValue = 0x42_005A,
    OpaqueObject = 0x42_005B,
    Operation = 0x42_005C,
    P = 0x42_005E,
    PaddingMethod = 0x42_005F,
    PrimeExponentP = 0x42_0060,
    PrimeExponentQ = 0x42_0061,
    PrimeFieldSize = 0x42_0062,
    PrivateExponent = 0x42_0063,
    PrivateKey = 0x42_0064,
    PrivateKeyUniqueIdentifier = 0x42_0066,
    ProcessStartDate = 0x42_0067,
    ProtectStopDate = 0x42_0068,
    ProtocolVersion = 0x42_0069,
    ProtocolVersionMajor = 0x42_006A,
    ProtocolVersionMinor = 0x42_006B,
    PublicExponent = 0x42_006C,
    PublicKey = 0x42_006D,
    PublicKeyUniqueIdentifier = 0x42_006F,
    PutFunction = 0x42_0070,
    Q = 0x42_0071,
    QString = 0x42_0072,
    Qlength = 0x42_0073,
    QueryFunction = 0x42_0074,
    RecommendedCurve = 0x42_0075,
    ReplacedUniqueIdentifier = 0x42_0076,
    RequestHeader = 0x42_0077,
    RequestMessage = 0x42_0078,
    RequestPayload = 0x42_0079,
    ResponseHeader = 0x42_007A,
    ResponseMessage = 0x42_007B,
    ResponsePayload = 0x42_007C,
    ResultMessage = 0x42_007D,
    ResultReason = 0x42_007E,
    ResultStatus = 0x42_007F,
    RevocationMessage = 0x42_0080,
    RevocationReason = 0x42_0081,
    RevocationReasonCode = 0x42_0082,
    KeyRoleType = 0x42_0083,
    Salt = 0x42_0084,
    SecretData = 0x42_0085,
    SecretDataType = 0x42_0086,
    ServerInformation = 0x42_0088,
    SplitKey = 0x42_0089,
    SplitKeyMethod = 0x42_008A,
    SplitKeyParts = 0x42_008B,
    SplitKeyThreshold = 0x42_008C,
    State = 0x42_008D,
    StorageStatusMask = 0x42_008E,
    SymmetricKey = 0x42_008F,
    TimeStamp = 0x42_0092,
    UniqueBatchItemID = 0x42_0093,
    UniqueIdentifier = 0x42_0094,
    UsageLimits = 0x42_0095,
    UsageLimitsCount = 0x42_0096,
    UsageLimitsTotal = 0x42_0097,
    UsageLimitsUnit = 0x42_0098,
    Username = 0x42_0099,
    ValidityDate = 0x42_009A,
    ValidityIndicator = 0x42_009B,
    VendorExtension = 0x42_009C,
    VendorIdentification = 0x42_009D,
    WrappingMethod = 0x42_009E,
    X = 0x42_009F,
    Y = 0x42_00A0,
    Password = 0x42_00A1,
    DeviceIdentifier = 0x42_00A2,
    EncodingOption = 0x42_00A3,
    ExtensionInformation = 0x42_00A4,
    ExtensionName = 0x42_00A5,
    ExtensionTag = 0x42_00A6,
    ExtensionType = 0x42_00A7,
    Fresh = 0x42_00A8,
    MachineIdentifier = 0x42_00A9,
    MediaIdentifier = 0x42_00AA,
    NetworkIdentifier = 0x42_00AB,
    ObjectGroupMember = 0x42_00AC,
    CertificateLength = 0x42_00AD,
    DigitalSignatureAlgorithm = 0x42_00AE,
    CertificateSerialNumber = 0x42_00AF,
    DeviceSerialNumber = 0x42_00B0,
    IssuerAlternativeName = 0x42_00B1,
    IssuerDistinguishedName = 0x42_00B2,
    SubjectAlternativeName = 0x42_00B3,
    SubjectDistinguishedName = 0x42_00B4,
    X509CertificateIdentifier = 0x42_00B5,
    X509CertificateIssuer = 0x42_00B6,
    X509CertificateSubject = 0x42_00B7,
    KeyValueLocation = 0x42_00B8,
    KeyValueLocationValue = 0x42_00B9,
    KeyValueLocationType = 0x42_00BA,
    KeyValuePresent = 0x42_00BB,
    OriginalCreationDate = 0x42_00BC,
    PGPKey = 0x42_00BD,
    PGPKeyVersion = 0x42_00BE,
    AlternativeName = 0x42_00BF,
    AlternativeNameValue = 0x42_00C0,
    AlternativeNameType = 0x42_00C1,
    Data = 0x42_00C2,
    SignatureData = 0x42_00C3,
    DataLength = 0x42_00C4,
    RandomIV = 0x42_00C5,
    MACData = 0x42_00C6,
    AttestationType = 0x42_00C7,
    Nonce = 0x42_00C8,
    NonceID = 0x42_00C9,
    NonceValue = 0x42_00CA,
    AttestationMeasurement = 0x42_00CB,
    AttestationAssertion = 0x42_00CC,
    IVLength = 0x42_00CD,
    TagLength = 0x42_00CE,
    FixedFieldLength = 0x42_00CF,
    CounterLength = 0x42_00D0,
    InitialCounterValue = 0x42_00D1,
    InvocationFieldLength = 0x42_00D2,
    AttestationCapableIndicator = 0x42_00D3,
    OffsetItems = 0x42_00D4,
    LocatedItems = 0x42_00D5,
    CorrelationValue = 0x42_00D6,
    InitIndicator = 0x42_00D7,
    FinalIndicator = 0x42_00D8,
    RNGParameters = 0x42_00D9,
    RNGAlgorithm = 0x42_00DA,
    DRBGAlgorithm = 0x42_00DB,
    FIPS186Variation = 0x42_00DC,
    PredictionResistance = 0x42_00DD,
    RandomNumberGenerator = 0x42_00DE,
    ValidationInformation = 0x42_00DF,
    ValidationAuthorityType = 0x42_00E0,
    ValidationAuthorityCountry = 0x42_00E1,
    ValidationAuthorityURI = 0x42_00E2,
    ValidationVersionMajor = 0x42_00E3,
    ValidationVersionMinor = 0x42_00E4,
    ValidationType = 0x42_00E5,
    ValidationLevel = 0x42_00E6,
    ValidationCertificateIdentifier = 0x42_00E7,
    ValidationCertificateURI = 0x42_00E8,
    ValidationVendorURI = 0x42_00E9,
    ValidationProfile = 0x42_00EA,
    ProfileInformation = 0x42_00EB,
    ProfileName = 0x42_00EC,
    ServerURI = 0x42_00ED,
    ServerPort = 0x42_00EE,
    StreamingCapability = 0x42_00EF,
    AsynchronousCapability = 0x42_00F0,
    AttestationCapability = 0x42_00F1,
    UnwrapMode = 0x42_00F2,
    DestroyAction = 0x42_00F3,
    ShreddingAlgorithm = 0x42_00F4,
    RNGMode = 0x42_00F5,
    ClientRegistrationMethod = 0x42_00F6,
    CapabilityInformation = 0x42_00F7,
    KeyWrapType = 0x42_00F8,
    BatchUndoCapability = 0x42_00F9,
    BatchContinueCapability = 0x42_00FA,
    PKCS12FriendlyName = 0x42_00FB,
    Description = 0x42_00FC,
    Comment = 0x42_00FD,
    AuthenticatedEncryptionAdditionalData = 0x42_00FE,
    AuthenticatedEncryptionTag = 0x42_00FF,
    SaltLength = 0x42_0100,
    MaskGenerator = 0x42_0101,
    MaskGeneratorHashingAlgorithm = 0x42_0102,
    PSource = 0x42_0103,
    TrailerField = 0x42_0104,
    ClientCorrelationValue = 0x42_0105,
    ServerCorrelationValue = 0x42_0106,
    DigestedData = 0x42_0107,
    CertificateSubjectCN = 0x42_0108,
    CertificateSubjectO = 0x42_0109,
    CertificateSubjectOU = 0x42_010A,
    CertificateSubjectEmail = 0x42_010B,
    CertificateSubjectC = 0x42_010C,
    CertificateSubjectST = 0x42_010D,
    CertificateSubjectL = 0x42_010E,
    CertificateSubjectUID = 0x42_010F,
    CertificateSubjectSerialNumber = 0x42_0110,
    CertificateSubjectTitle = 0x42_0111,
    CertificateSubjectDC = 0x42_0112,
    CertificateSubjectDNQualifier = 0x42_0113,
    CertificateIssuerCN = 0x42_0114,
    CertificateIssuerO = 0x42_0115,
    CertificateIssuerOU = 0x42_0116,
    CertificateIssuerEmail = 0x42_0117,
    CertificateIssuerC = 0x42_0118,
    CertificateIssuerST = 0x42_0119,
    CertificateIssuerL = 0x42_011A,
    CertificateIssuerUID = 0x42_011B,
    CertificateIssuerSerialNumber = 0x42_011C,
    CertificateIssuerTitle = 0x42_011D,
    CertificateIssuerDC = 0x42_011E,
    CertificateIssuerDNQualifier = 0x42_011F,
    Sensitive = 0x42_0120,
    AlwaysSensitive = 0x42_0121,
    Extractable = 0x42_0122,
    NeverExtractable = 0x42_0123,
    ReplaceExisting = 0x42_0124,
    Attributes = 0x42_0125,
    CommonAttributes = 0x42_0126,
    PrivateKeyAttributes = 0x42_0127,
    PublicKeyAttributes = 0x42_0128,
    ExtensionEnumeration = 0x42_0129,
    ExtensionAttribute = 0x42_012A,
    ExtensionParentStructureTag = 0x42_012B,
    ExtensionDescription = 0x42_012C,
    ServerName = 0x42_012D,
    ServerSerialNumber = 0x42_012E,
    ServerVersion = 0x42_012F,
    ServerLoad = 0x42_0130,
    ProductName = 0x42_0131,
    BuildLevel = 0x42_0132,
    BuildDate = 0x42_0133,
    ClusterInfo = 0x42_0134,
    AlternateFailoverEndpoints = 0x42_0135,
    ShortUniqueIdentifier = 0x42_0136,
    Reserved = 0x42_0137,
    Tag = 0x42_0138,
    CertificateRequestUniqueIdentifier = 0x42_0139,
    NISTKeyType = 0x42_013A,
    AttributeReference = 0x42_013B,
    CurrentAttribute = 0x42_013C,
    NewAttribute = 0x42_013D,
    CertificateRequestValue = 0x42_0140,
    LogMessage = 0x42_0141,
    ProfileVersion = 0x42_0142,
    ProfileVersionMajor = 0x42_0143,
    ProfileVersionMinor = 0x42_0144,
    ProtectionLevel = 0x42_0145,
    ProtectionPeriod = 0x42_0146,
    QuantumSafe = 0x42_0147,
    QuantumSafeCapability = 0x42_0148,
    Ticket = 0x42_0149,
    TicketType = 0x42_014A,
    TicketValue = 0x42_014B,
    RequestCount = 0x42_014C,
    Rights = 0x42_014D,
    Objects = 0x42_014E,
    Operations = 0x42_014F,
    Right = 0x42_0150,
    EndpointRole = 0x42_0151,
    DefaultsInformation = 0x42_0152,
    ObjectDefaults = 0x42_0153,
    Ephemeral = 0x42_0154,
    ServerHashedPassword = 0x42_0155,
    OneTimePassword = 0x42_0156,
    HashedPassword = 0x42_0157,
    AdjustmentType = 0x42_0158,
    PKCS11Interface = 0x42_0159,
    PKCS11Function = 0x42_015A,
    PKCS11InputParameters = 0x42_015B,
    PKCS11OutputParameters = 0x42_015C,
    PKCS11ReturnCode = 0x42_015D,
    ProtectionStorageMask = 0x42_015E,
    ProtectionStorageMasks = 0x42_015F,
    InteropFunction = 0x42_0160,
    InteropIdentifier = 0x42_0161,
    AdjustmentValue = 0x42_0162,
    CommonProtectionStorageMasks = 0x42_0163,
    PrivateProtectionStorageMasks = 0x42_0164,
    PublicProtectionStorageMasks = 0x42_0165,
    // KMIP 3.0 Rotate attribute tags
    ObjectGroups = 0x42_0166,
    ObjectTypes = 0x42_0167,
    Constraints = 0x42_0168,
    Constraint = 0x42_0169,
    RotateInterval = 0x42_016A,
    RotateAutomatic = 0x42_016B,
    RotateOffset = 0x42_016C,
    RotateDate = 0x42_016D,
    RotateGeneration = 0x42_016E,
    RotateName = 0x42_016F,
    // 0x42_0170 and 0x42_0171 are reserved by the 3.0 specification; the 2.1 table (and the
    // Cosmian server) use them for `RotateNameValue` and `RotateNameType`.
    RotateNameValue = 0x42_0170,
    RotateNameType = 0x42_0171,
    RotateLatest = 0x42_0172,
    // KMIP 3.0 link attribute tags (kmip-spec-v3.0-csd01 tag table)
    NextLink = 0x42_0194,
    PreviousLink = 0x42_0198,
    CredentialLink = 0x42_01A0,
    GroupLink = 0x42_01B3,
    // KMIP 3.0 ObjectClass attribute tag
    ObjectClass = 0x42_019E,
    // Asynchronous-operation tags of the KMIP 3.0 table.
    AsynchronousRequest = 0x42_0173,
    SubmissionDate = 0x42_0174,
    ProcessingStage = 0x42_0175,
    AsynchronousCorrelationValues = 0x42_0176,
    /// Cosmian extension (same code as the 2.1 table): `CertificateAttributes` struct.
    CertificateAttributes = 0x54_0001,
    // Extensions 540000 – 54FFFF
}

/// The Object Class attribute (KMIP 3.0) identifies the functional class of a managed object.
#[kmip_enum]
pub enum ObjectClassEnum {
    User = 0x0000_0001,
    System = 0x0000_0002,
}

pub use crate::kmip_0::kmip_types::{
    CryptographicParameters, DigitalSignatureAlgorithm, EncodingOption, EncryptionKeyInformation,
    MacSignatureKeyInformation, WrappingMethod,
};

/// The Digest attribute is a structure that contains the digest value of the key or secret data
/// (i.e., digest of the Key Material), certificate (i.e., digest of the Certificate Value),
/// or opaque object (i.e., digest of the Opaque Data Value).
/// If the Key Material is a Byte String, then the Digest Value SHALL be calculated
/// on this Byte String.
/// If the Key Material is a structure, then the Digest Value SHALL be calculated
/// on the TTLV-encoded Key Material structure.
/// The Key Format Type field in the Digest attribute indicates the format of the Managed Object
/// from which the Digest Value was calculated. Multiple digests MAY be calculated
/// using different algorithms and/or key format types.
/// If this attribute exists, then it SHALL have a mandatory attribute instance computed
/// with the SHA-256 hashing algorithm and the default Key Value Format for this object type and algorithm.
/// Clients may request via supplying a non-default Key Format Value attribute on operations
/// that create a Managed Object, and the server SHALL produce an additional Digest attribute
/// for that Key Value Type.
/// The digest(s) are static and SHALL be set by the server when the object is created or registered,
/// provided that the server has access to the Key Material
/// or the Digest Value (possibly obtained via out-of-band mechanisms).
#[derive(Serialize, Deserialize, Clone, Eq, PartialEq, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Digest {
    pub hashing_algorithm: HashingAlgorithm,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest_value: Option<Vec<u8>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_format_type: Option<KeyFormatType>,
}

impl Display for Digest {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Digest(algorithm: {}, value: {:?}, format: {:?})",
            self.hashing_algorithm,
            self.digest_value.as_deref().map(hex::encode),
            self.key_format_type
        )
    }
}

#[kmip_enum]
pub enum OperationEnumeration {
    Create = 0x0000_0001,
    CreateKeyPair = 0x0000_0002,
    Register = 0x0000_0003,
    ReKey = 0x0000_0004,
    DeriveKey = 0x0000_0005,
    Certify = 0x0000_0006,
    ReCertify = 0x0000_0007,
    Locate = 0x0000_0008,
    Check = 0x0000_0009,
    Get = 0x0000_000A,
    GetAttributes = 0x0000_000B,
    GetAttributeList = 0x0000_000C,
    AddAttribute = 0x0000_000D,
    ModifyAttribute = 0x0000_000E,
    DeleteAttribute = 0x0000_000F,
    ObtainLease = 0x0000_0010,
    GetUsageAllocation = 0x0000_0011,
    Activate = 0x0000_0012,
    Revoke = 0x0000_0013,
    Destroy = 0x0000_0014,
    Archive = 0x0000_0015,
    Recover = 0x0000_0016,
    Validate = 0x0000_0017,
    Query = 0x0000_0018,
    Cancel = 0x0000_0019,
    Poll = 0x0000_001A,
    Notify = 0x0000_001B,
    Put = 0x0000_001C,
    ReKeyKeyPair = 0x0000_001D,
    DiscoverVersions = 0x0000_001E,
    Encrypt = 0x0000_001F,
    Decrypt = 0x0000_0020,
    Sign = 0x0000_0021,
    SignatureVerify = 0x0000_0022,
    MAC = 0x0000_0023,
    MACVerify = 0x0000_0024,
    RNGRetrieve = 0x0000_0025,
    RNGSeed = 0x0000_0026,
    Hash = 0x0000_0027,
    CreateSplitKey = 0x0000_0028,
    JoinSplitKey = 0x0000_0029,
    Import = 0x0000_002A,
    Export = 0x0000_002B,
    Log = 0x0000_002C,
    Login = 0x0000_002D,
    Logout = 0x0000_002E,
    DelegatedLogin = 0x0000_002F,
    AdjustAttribute = 0x0000_0030,
    SetAttribute = 0x0000_0031,
    SetEndpointRole = 0x0000_0032,
    PKCS11 = 0x0000_0033,
    Interop = 0x0000_0034,
    ReProvision = 0x0000_0035,
    SetDefaults = 0x0000_0036,
    SetConstraints = 0x0000_0037,
    GetConstraints = 0x0000_0038,
    QueryAsynchronousRequests = 0x0000_0039,
    Process = 0x0000_003A,
    Ping = 0x0000_003B,
    // KMIP 3.0 new operations
    CreateGroup = 0x0000_003C,
    Obliterate = 0x0000_003D,
    CreateUser = 0x0000_003E,
    CreateCredential = 0x0000_003F,
    Deactivate = 0x0000_0040,
}

pub use crate::kmip_0::kmip_types::{NistKeyType, ProtectionLevel, ValidityIndicator};

/// `RandomNumberGenerator` structure contains details of the random number generation
#[derive(Serialize, Deserialize, Clone, Debug, Eq, PartialEq)]
#[serde(rename_all = "PascalCase")]
pub struct RandomNumberGenerator {
    // Ensure KMIP-compliant field name RNGAlgorithm instead of the default RngAlgorithm
    // produced by rename_all = "PascalCase" so that tag mapping remains consistent and
    // avoids Unknown Tag errors when round-tripping through XML/TTLV.
    #[serde(rename = "RNGAlgorithm", alias = "RngAlgorithm")]
    pub rng_algorithm: RNGAlgorithm,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cryptographic_algorithm: Option<CryptographicAlgorithm>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cryptographic_length: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hashing_algorithm: Option<HashingAlgorithm>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "DRBGAlgorithm", alias = "DrbgAlgorithm")]
    pub drbg_algorithm: Option<DRBGAlgorithm>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommended_curve: Option<RecommendedCurve>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "FIPS186Variation", alias = "Fips186Variation")]
    pub fips186_variation: Option<FIPS186Variation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prediction_resistance: Option<bool>,
}

impl Display for RandomNumberGenerator {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut parts: Vec<String> = Vec::new();
        parts.push(format!("RNGAlgorithm: {}", self.rng_algorithm));
        if let Some(v) = &self.cryptographic_algorithm {
            parts.push(format!("CryptographicAlgorithm: {v}"));
        }
        if let Some(v) = &self.cryptographic_length {
            parts.push(format!("CryptographicLength: {v}"));
        }
        if let Some(v) = &self.hashing_algorithm {
            parts.push(format!("HashingAlgorithm: {v}"));
        }
        if let Some(v) = &self.drbg_algorithm {
            parts.push(format!("DRBGAlgorithm: {v}"));
        }
        if let Some(v) = &self.recommended_curve {
            parts.push(format!("RecommendedCurve: {v}"));
        }
        if let Some(v) = &self.fips186_variation {
            parts.push(format!("FIPS186Variation: {v}"));
        }
        if let Some(v) = &self.prediction_resistance {
            parts.push(format!("PredictionResistance: {v}"));
        }
        write!(f, "RandomNumberGenerator({})", parts.join(", "))
    }
}

/// Name structure for identifying Managed Objects
#[derive(Serialize, Deserialize, Clone, Eq, PartialEq, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Name {
    /// The Name Value
    pub name_value: String,
    /// The Name Type
    pub name_type: NameType,
}

impl Display for Name {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Name(value: {}, type: {})",
            self.name_value, self.name_type
        )
    }
}

pub use crate::kmip_0::kmip_types::NameType;

/// The `QueryFunction` is used to indicate what server information is being requested.
#[kmip_enum]
pub enum QueryFunction {
    QueryOperations = 0x000_0001,
    QueryObjects = 0x000_0002,
    QueryServerInformation = 0x000_0003,
    QueryApplicationNamespaces = 0x000_0004,
    QueryExtensionList = 0x000_0005,
    QueryExtensionMap = 0x000_0006,
    QueryAttestationTypes = 0x000_0007,
    QueryRNGs = 0x000_0008,
    QueryValidations = 0x000_0009,
    QueryProfiles = 0x000_000A,
    QueryCapabilities = 0x000_000B,
    QueryClientRegistrationMethods = 0x000_000C,
    QueryDefaultsInformation = 0x000_000D,
    QueryStorageProtectionMasks = 0x000_000E,
}

/// Random Number Generation Mode enumeration
#[kmip_enum]
pub enum RNGMode {
    Unspecified = 0x01,
    SharedInstantiation = 0x02,
    NonSharedInstantiation = 0x03,
}

/// Methods by which clients can register with a KMIP server.
#[kmip_enum]
pub enum ClientRegistrationMethod {
    /// The client is not required to register.
    Unspecified = 0x0000_0001,
    /// The client must register using server-defined method.
    ServerPreRegistered = 0x0000_0002,
    /// The client registers by providing a password to the server.
    ServerPreregisteredPadding = 0x0000_0003,
    /// The server accepts clients with specific platform configurations.
    ServerTrustedPlatformModule = 0x0000_0004,
    /// The server validates the client based on attestation data.
    ServerClientAttestation = 0x0000_0005,
    /// Server-specific registration method.
    ServerCustom = 0x0000_0006,
}

/// Supported profile identifiers in the KMIP specification.
#[kmip_enum]
pub enum ProfileName {
    CompleteServerBasic = 0x0000_0104,
    CompleteServerTLSv12 = 0x0000_0105,
    TapeLibraryClient = 0x0000_0106,
    TapeLibraryServer = 0x0000_0107,
    SymmetricKeyLifecycleClient = 0x0000_0108,
    SymmetricKeyLifecycleServer = 0x0000_0109,
    AsymmetricKeyLifecycleClient = 0x0000_010A,
    AsymmetricKeyLifecycleServer = 0x0000_010B,
    BasicCryptographicClient = 0x0000_010C,
    BasicCryptographicServer = 0x0000_010D,
    AdvancedCryptographicClient = 0x0000_010E,
    AdvancedCryptographicServer = 0x0000_010F,
    RNGCryptographicClient = 0x0000_0110,
    RNGCryptographicServer = 0x0000_0111,
    BasicSymmetricKeyFoundryClient = 0x0000_0112,
    IntermediateSymmetricKeyFoundryClient = 0x0000_0113,
    AdvancedSymmetricKeyFoundryClient = 0x0000_0114,
    SymmetricKeyFoundryServer = 0x0000_0115,
    #[strum(
        to_string = "OpaqueManagedObjectStoreClient",
        serialize = "OpaqueMangedObjectStoreClient"
    )]
    OpaqueManagedObjectStoreClient = 0x0000_0116,
    #[strum(
        to_string = "OpaqueManagedObjectStoreServer",
        serialize = "OpaqueMangedObjectStoreServer"
    )]
    OpaqueManagedObjectStoreServer = 0x0000_0117,
    Reserved118 = 0x0000_0118,
    Reserved119 = 0x0000_0119,
    Reserved11A = 0x0000_011A,
    Reserved11B = 0x0000_011B,
    StorageArrayWithSelfEncryptingDriveClient = 0x0000_011C,
    StorageArrayWithSelfEncryptingDriveServer = 0x0000_011D,
    HTTPSClient = 0x0000_011E,
    HTTPSServer = 0x0000_011F,
    JSONClient = 0x0000_0120,
    JSONServer = 0x0000_0121,
    XMLClient = 0x0000_0122,
    XMLServer = 0x0000_0123,
    AESXTSClient = 0x0000_0124,
    AESXTSServer = 0x0000_0125,
    QuantumSafeClient = 0x0000_0126,
    QuantumSafeServer = 0x0000_0127,
    PKCS11Client = 0x0000_0128,
    PKCS11Server = 0x0000_0129,
    BaselineClient = 0x0000_012A,
    BaselineServer = 0x0000_012B,
    CompleteServer = 0x0000_012C,
}

pub use crate::kmip_0::kmip_types::ItemType;

// --------------------------
// Usage Limits (KMIP 2.1)
// --------------------------

/// `UsageLimitsUnit` for KMIP 2.x extends the 1.x set with Block and Operation.
/// Spec text (2.1) indicates units can be Byte, Block, Object, Operation.
#[kmip_enum]
pub enum UsageLimitsUnit {
    Byte = 0x1,
    Block = 0x2,
    Object = 0x3,
    Operation = 0x4,
}

/// KMIP 2.1 `UsageLimits` structure. Count MAY be omitted in requests (e.g. Locate test vectors
/// provide only Total + Unit). Total is kept mandatory to preserve semantics (adjust if future
/// vectors show it can be absent too).
#[derive(Serialize, Deserialize, Clone, Debug, Eq, PartialEq)]
#[serde(rename_all = "PascalCase")]
pub struct UsageLimits {
    pub usage_limits_unit: UsageLimitsUnit,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage_limits_count: Option<i64>,
    pub usage_limits_total: i64,
}

impl Display for UsageLimits {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "UsageLimits(unit: {}, count: {:?}, total: {})",
            self.usage_limits_unit, self.usage_limits_count, self.usage_limits_total
        )
    }
}

// Conversions with KMIP 1.x structure (which requires count & only supports Byte/Object units)
impl From<crate::kmip_0::kmip_types::UsageLimits> for UsageLimits {
    fn from(v: crate::kmip_0::kmip_types::UsageLimits) -> Self {
        // Map 1.x units (Byte=0x1, Object=0x2) to 2.x (Byte=0x1, Object=0x3)
        let unit = match v.usage_limits_unit {
            crate::kmip_0::kmip_types::UsageLimitsUnit::Byte => UsageLimitsUnit::Byte,
            crate::kmip_0::kmip_types::UsageLimitsUnit::Object => UsageLimitsUnit::Object,
        };
        Self {
            usage_limits_unit: unit,
            usage_limits_count: v.usage_limits_count,
            usage_limits_total: v.usage_limits_total,
        }
    }
}

impl From<UsageLimits> for crate::kmip_0::kmip_types::UsageLimits {
    fn from(v: UsageLimits) -> Self {
        // Collapse unsupported units for 1.x to Object when not Byte/Object
        let unit = match v.usage_limits_unit {
            UsageLimitsUnit::Byte => crate::kmip_0::kmip_types::UsageLimitsUnit::Byte,
            UsageLimitsUnit::Object => crate::kmip_0::kmip_types::UsageLimitsUnit::Object,
            UsageLimitsUnit::Block | UsageLimitsUnit::Operation => {
                crate::kmip_0::kmip_types::UsageLimitsUnit::Object
            }
        };
        Self {
            usage_limits_unit: unit,
            usage_limits_count: v.usage_limits_count,
            usage_limits_total: v.usage_limits_total,
        }
    }
}
