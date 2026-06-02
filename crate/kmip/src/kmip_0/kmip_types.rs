use std::fmt::{self, Formatter};

use kmip_derive::{KmipEnumDeserialize, KmipEnumSerialize, kmip_enum};
use serde::{
    Deserialize, Serialize, de,
    de::{MapAccess, Visitor},
    ser::SerializeStruct,
};
use strum::Display;

use crate::{error::KmipError, len_display::LenDisplay};

#[kmip_enum]
pub enum TicketType {
    Login = 0x0000_0001,
}

/// This field contains the version number of the protocol, ensuring that
/// the protocol is fully understood by both communicating parties.
///
/// The version number SHALL be specified in two parts, major and minor.
///
/// Servers and clients SHALL support backward compatibility with versions
/// of the protocol with the same major version.
///
/// Support for backward compatibility with different major versions is OPTIONAL.
#[derive(Serialize, Deserialize, Copy, Clone, Debug, Eq, PartialEq, PartialOrd)]
#[serde(rename_all = "PascalCase")]
pub struct ProtocolVersion {
    pub protocol_version_major: i32,
    pub protocol_version_minor: i32,
}

impl fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "{}.{}",
            self.protocol_version_major, self.protocol_version_minor
        )
    }
}

/// This Enumeration indicates whether the client is able to accept
/// an asynchronous response.
///
/// If not present in a request, then Prohibited is assumed.
///
/// If the value is Prohibited, the server SHALL process the request synchronously.
#[kmip_enum]
pub enum AsynchronousIndicator {
    /// The server SHALL process all batch items in the request asynchronously
    /// (returning an Asynchronous Correlation Value for each batch item).
    Mandatory = 0x0000_0001,
    /// The server MAY process each batch item in the request either asynchronously
    /// (returning an Asynchronous Correlation Value for a batch item) or synchronously.
    /// The method or policy by which the server determines whether or not to process
    /// an individual batch item asynchronously is a decision of the server and
    /// is outside the scope of this protocol.
    Optional = 0x0000_0002,
    /// The server SHALL NOT process any batch item asynchronously.
    /// All batch items SHALL be processed synchronously.
    Prohibited = 0x0000_0003,
}

/// Types of attestation supported by the server
#[kmip_enum]
pub enum AttestationType {
    TPM_Quote = 0x0000_0001,
    TCG_Integrity_Report = 0x0000_0002,
    SAML_Assertion = 0x0000_0003,
}

#[kmip_enum]
pub enum HashingAlgorithm {
    MD2 = 0x0000_0001,
    MD4 = 0x0000_0002,
    MD5 = 0x0000_0003,
    SHA1 = 0x0000_0004,
    SHA224 = 0x0000_0005,
    SHA256 = 0x0000_0006,
    SHA384 = 0x0000_0007,
    SHA512 = 0x0000_0008,
    // #[serde(rename = "RIPEMD-160")]
    RIPEMD160 = 0x0000_0009,
    Tiger = 0x0000_000A,
    Whirlpool = 0x0000_000B,
    // #[serde(rename = "SHA-512/224")]
    SHA512224 = 0x0000_000C,
    // #[serde(rename = "SHA-512/256")]
    SHA512256 = 0x0000_000D,
    // #[serde(rename = "SHA-3-224")]
    SHA3224 = 0x0000_000E,
    // #[serde(rename = "SHA-3-256")]
    SHA3256 = 0x0000_000F,
    // #[serde(rename = "SHA-3-384")]
    SHA3384 = 0x0000_0010,
    // #[serde(rename = "SHA-3-512")]
    SHA3512 = 0x0000_0011,
}

/// The ticket structure used to specify a Ticket
/// KMIP 2.1 Only. Used in Authentication
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct Ticket {
    pub ticket_type: TicketType,
    pub ticket_value: Vec<u8>,
}

/// The Ticket Value is a bearer secret: `Debug` never prints it.
impl std::fmt::Debug for Ticket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ticket")
            .field("ticket_type", &self.ticket_type)
            .field(
                "ticket_value",
                &format_args!("{}", self.ticket_value.len_display()),
            )
            .finish()
    }
}

/// A Credential is a structure used to convey information used to authenticate a client
/// or server to the other party in a KMIP message. It contains a credential type and
/// credential value fields.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct Credential {
    pub credential_type: CredentialType,
    pub credential_value: CredentialValue,
}

/// The Authentication structure wraps one or more Credential structures.
///
/// In KMIP 1.0 the Authentication structure SHALL contain exactly one Credential.
/// In KMIP 1.4 and later, it MAY contain one or more Credentials.
/// This wrapper struct ensures correct TTLV nesting:
///   `Authentication { Credential { CredentialType, CredentialValue } }`
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct Authentication {
    pub credential: Vec<Credential>,
}

/// Credential Type Enumeration
/// Only `UsernameAndPassword`, `Device`, and `Attestation` are supported in KMIP 1.x
/// (this library does not enforce this)
#[kmip_enum]
pub enum CredentialType {
    UsernameAndPassword = 0x1,
    Device = 0x2,
    Attestation = 0x3,
    OneTimePassword = 0x4,
    HashedPassword = 0x5,
    Ticket = 0x6,
    // KMIP 3.0 additions
    Password = 0x7,
    Certificate = 0x8,
}

/// A Credential is a structure used for client identification purposes
/// and is not managed by the key management system
/// (e.g., user id/password pairs, Kerberos tokens, etc.).
/// Only `UsernameAndPassword`, `Device`, and `Attestation` are supported in KMIP 1.x
/// (this library does not enforce this)
#[derive(Clone, Eq, PartialEq)]
pub enum CredentialValue {
    UsernameAndPassword {
        username: String,
        password: Option<String>,
    },
    Device {
        device_serial_number: Option<String>,
        password: Option<String>,
        device_identifier: Option<String>,
        network_identifier: Option<String>,
        machine_identifier: Option<String>,
        media_identifier: Option<String>,
    },
    Attestation {
        nonce: Nonce,
        attestation_type: AttestationType,
        attestation_measurement: Option<Vec<u8>>,
        attestation_assertion: Option<Vec<u8>>,
    },
    OneTimePassword {
        username: String,
        password: Option<String>,
        one_time_password: String,
    },
    HashedPassword {
        username: String,
        /// Date Time Extended: microseconds since the Unix epoch (KMIP 2.1 Table 415)
        timestamp: i128,
        hashing_algorithm: Option<HashingAlgorithm>,
        hashed_password: Vec<u8>,
    },
    Ticket {
        ticket: Ticket,
    },
}

/// `Debug` redacts every secret (passwords, one-time and hashed passwords, tickets).
impl fmt::Debug for CredentialValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const R: &str = "<redacted>";
        match self {
            Self::UsernameAndPassword { username, password } => f
                .debug_struct("UsernameAndPassword")
                .field("username", username)
                .field("password", &password.as_ref().map(|_| R))
                .finish(),
            Self::Device {
                device_serial_number,
                password,
                device_identifier,
                network_identifier,
                machine_identifier,
                media_identifier,
            } => f
                .debug_struct("Device")
                .field("device_serial_number", device_serial_number)
                .field("password", &password.as_ref().map(|_| R))
                .field("device_identifier", device_identifier)
                .field("network_identifier", network_identifier)
                .field("machine_identifier", machine_identifier)
                .field("media_identifier", media_identifier)
                .finish(),
            Self::Attestation {
                nonce,
                attestation_type,
                attestation_measurement,
                attestation_assertion,
            } => f
                .debug_struct("Attestation")
                .field("nonce", nonce)
                .field("attestation_type", attestation_type)
                .field(
                    "attestation_measurement",
                    &attestation_measurement.as_ref().map(|_| R),
                )
                .field(
                    "attestation_assertion",
                    &attestation_assertion.as_ref().map(|_| R),
                )
                .finish(),
            Self::OneTimePassword {
                username,
                password,
                one_time_password: _,
            } => f
                .debug_struct("OneTimePassword")
                .field("username", username)
                .field("password", &password.as_ref().map(|_| R))
                .field("one_time_password", &R)
                .finish(),
            Self::HashedPassword {
                username,
                timestamp,
                hashing_algorithm,
                hashed_password: _,
            } => f
                .debug_struct("HashedPassword")
                .field("username", username)
                .field("timestamp", timestamp)
                .field("hashing_algorithm", hashing_algorithm)
                .field("hashed_password", &R)
                .finish(),
            Self::Ticket { ticket } => f.debug_struct("Ticket").field("ticket", ticket).finish(),
        }
    }
}

impl CredentialValue {
    /// The [`CredentialType`] that identifies this credential value structure.
    ///
    /// KMIP defines the layout of the Credential Value from the Credential Type
    /// (KMIP 1.4 section 2.1.2, KMIP 2.1 section 2.1.2); this is the inverse mapping.
    #[must_use]
    pub const fn credential_type(&self) -> CredentialType {
        match self {
            Self::UsernameAndPassword { .. } => CredentialType::UsernameAndPassword,
            Self::Device { .. } => CredentialType::Device,
            Self::Attestation { .. } => CredentialType::Attestation,
            Self::OneTimePassword { .. } => CredentialType::OneTimePassword,
            Self::HashedPassword { .. } => CredentialType::HashedPassword,
            Self::Ticket { .. } => CredentialType::Ticket,
        }
    }
}

impl Serialize for CredentialValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            Self::UsernameAndPassword { username, password } => {
                let mut st = serializer.serialize_struct("UsernameAndPassword", 2)?;
                st.serialize_field("Username", username)?;
                if let Some(password) = password {
                    st.serialize_field("Password", password)?;
                }
                st.end()
            }
            Self::Device {
                device_serial_number,
                password,
                device_identifier,
                network_identifier,
                machine_identifier,
                media_identifier,
            } => {
                let mut st = serializer.serialize_struct("Device", 6)?;
                if let Some(device_serial_number) = device_serial_number {
                    st.serialize_field("DeviceSerialNumber", device_serial_number)?;
                }
                if let Some(password) = password {
                    st.serialize_field("Password", password)?;
                }
                if let Some(device_identifier) = device_identifier {
                    st.serialize_field("DeviceIdentifier", device_identifier)?;
                }
                if let Some(network_identifier) = network_identifier {
                    st.serialize_field("NetworkIdentifier", network_identifier)?;
                }
                if let Some(machine_identifier) = machine_identifier {
                    st.serialize_field("MachineIdentifier", machine_identifier)?;
                }
                if let Some(media_identifier) = media_identifier {
                    st.serialize_field("MediaIdentifier", media_identifier)?;
                }
                st.end()
            }
            Self::Attestation {
                nonce,
                attestation_type,
                attestation_measurement,
                attestation_assertion,
            } => {
                let mut st = serializer.serialize_struct("Attestation", 4)?;
                st.serialize_field("Nonce", nonce)?;
                st.serialize_field("AttestationType", attestation_type)?;
                if let Some(attestation_measurement) = attestation_measurement {
                    st.serialize_field("AttestationMeasurement", attestation_measurement)?;
                }
                if let Some(attestation_assertion) = attestation_assertion {
                    st.serialize_field("AttestationAssertion", attestation_assertion)?;
                }
                st.end()
            }
            Self::OneTimePassword {
                username,
                password,
                one_time_password,
            } => {
                let mut st = serializer.serialize_struct("OneTimePassword", 3)?;
                st.serialize_field("Username", username)?;
                if let Some(password) = password {
                    st.serialize_field("Password", password)?;
                }
                st.serialize_field("OneTimePassword", one_time_password)?;
                st.end()
            }
            Self::HashedPassword {
                username,
                timestamp,
                hashing_algorithm,
                hashed_password,
            } => {
                let mut st = serializer.serialize_struct("HashedPassword", 4)?;
                st.serialize_field("Username", username)?;
                // KMIP defines no `Timestamp` tag: the field uses Time Stamp (0x420092).
                st.serialize_field("TimeStamp", timestamp)?;
                if let Some(hashing_algorithm) = hashing_algorithm {
                    st.serialize_field("HashingAlgorithm", hashing_algorithm)?;
                }
                st.serialize_field("HashedPassword", hashed_password)?;
                st.end()
            }
            Self::Ticket { ticket } => {
                let mut st = serializer.serialize_struct("Ticket", 1)?;
                st.serialize_field("Ticket", ticket)?;
                st.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for CredentialValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(field_identifier)]
        enum Field {
            Username,
            Password,
            DeviceSerialNumber,
            DeviceIdentifier,
            NetworkIdentifier,
            MachineIdentifier,
            MediaIdentifier,
            Nonce,
            AttestationType,
            AttestationMeasurement,
            AttestationAssertion,
            OneTimePassword,
            #[serde(rename = "TimeStamp", alias = "Timestamp")]
            Timestamp,
            HashingAlgorithm,
            HashedPassword,
            Ticket,
        }

        struct CredentialVisitor;

        impl<'de> Visitor<'de> for CredentialVisitor {
            type Value = CredentialValue;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("struct Credential")
            }

            fn visit_map<V>(self, mut map: V) -> Result<Self::Value, V::Error>
            where
                V: MapAccess<'de>,
            {
                let mut username: Option<String> = None;
                let mut password: Option<String> = None;
                let mut device_serial_number: Option<String> = None;
                let mut device_identifier: Option<String> = None;
                let mut network_identifier: Option<String> = None;
                let mut machine_identifier: Option<String> = None;
                let mut media_identifier: Option<String> = None;
                let mut nonce: Option<Nonce> = None;
                let mut attestation_type: Option<AttestationType> = None;
                let mut attestation_measurement: Option<Vec<u8>> = None;
                let mut attestation_assertion: Option<Vec<u8>> = None;
                let mut one_time_password: Option<String> = None;
                let mut timestamp: Option<i128> = None;
                let mut hashing_algorithm: Option<HashingAlgorithm> = None;
                let mut hashed_password: Option<Vec<u8>> = None;
                let mut ticket: Option<Ticket> = None;

                while let Some(key) = map.next_key()? {
                    match key {
                        Field::Username => {
                            if username.is_some() {
                                return Err(de::Error::duplicate_field("username"));
                            }
                            username = Some(map.next_value()?);
                        }
                        Field::Password => {
                            if password.is_some() {
                                return Err(de::Error::duplicate_field("password"));
                            }
                            password = Some(map.next_value()?);
                        }
                        Field::DeviceSerialNumber => {
                            if device_serial_number.is_some() {
                                return Err(de::Error::duplicate_field("device_serial_number"));
                            }
                            device_serial_number = Some(map.next_value()?);
                        }
                        Field::DeviceIdentifier => {
                            if device_identifier.is_some() {
                                return Err(de::Error::duplicate_field("device_identifier"));
                            }
                            device_identifier = Some(map.next_value()?);
                        }
                        Field::NetworkIdentifier => {
                            if network_identifier.is_some() {
                                return Err(de::Error::duplicate_field("network_identifier"));
                            }
                            network_identifier = Some(map.next_value()?);
                        }
                        Field::MachineIdentifier => {
                            if machine_identifier.is_some() {
                                return Err(de::Error::duplicate_field("machine_identifier"));
                            }
                            machine_identifier = Some(map.next_value()?);
                        }
                        Field::MediaIdentifier => {
                            if media_identifier.is_some() {
                                return Err(de::Error::duplicate_field("media_identifier"));
                            }
                            media_identifier = Some(map.next_value()?);
                        }
                        Field::Nonce => {
                            if nonce.is_some() {
                                return Err(de::Error::duplicate_field("nonce"));
                            }
                            nonce = Some(map.next_value()?);
                        }
                        Field::AttestationType => {
                            if attestation_type.is_some() {
                                return Err(de::Error::duplicate_field("attestation_type"));
                            }
                            attestation_type = Some(map.next_value()?);
                        }
                        Field::AttestationMeasurement => {
                            if attestation_measurement.is_some() {
                                return Err(de::Error::duplicate_field(
                                    "attestation_measurement_type",
                                ));
                            }
                            attestation_measurement = Some(map.next_value()?);
                        }
                        Field::AttestationAssertion => {
                            if attestation_assertion.is_some() {
                                return Err(de::Error::duplicate_field("attestation_assertion"));
                            }
                            attestation_assertion = Some(map.next_value()?);
                        }
                        Field::OneTimePassword => {
                            if one_time_password.is_some() {
                                return Err(de::Error::duplicate_field("one_time_password"));
                            }
                            one_time_password = Some(map.next_value()?);
                        }
                        Field::Timestamp => {
                            if timestamp.is_some() {
                                return Err(de::Error::duplicate_field("timestamp"));
                            }
                            timestamp = Some(map.next_value()?);
                        }
                        Field::HashingAlgorithm => {
                            if hashing_algorithm.is_some() {
                                return Err(de::Error::duplicate_field("hashing_algorithm"));
                            }
                            hashing_algorithm = Some(map.next_value()?);
                        }
                        Field::HashedPassword => {
                            if hashed_password.is_some() {
                                return Err(de::Error::duplicate_field("hashed_password"));
                            }
                            hashed_password = Some(map.next_value()?);
                        }
                        Field::Ticket => {
                            if ticket.is_some() {
                                return Err(de::Error::duplicate_field("ticket"));
                            }
                            ticket = Some(map.next_value()?);
                        }
                    }
                }

                if let (Some(nonce), Some(attestation_type)) = (nonce, attestation_type) {
                    return Ok(CredentialValue::Attestation {
                        nonce,
                        attestation_type,
                        attestation_measurement,
                        attestation_assertion,
                    });
                } else if let Some(ticket) = ticket {
                    return Ok(CredentialValue::Ticket { ticket });
                } else if let Some(username) = username {
                    if let (Some(timestamp), Some(hashed_password)) = (timestamp, hashed_password) {
                        return Ok(CredentialValue::HashedPassword {
                            username,
                            timestamp,
                            hashing_algorithm,
                            hashed_password,
                        });
                    } else if let Some(one_time_password) = one_time_password {
                        return Ok(CredentialValue::OneTimePassword {
                            username,
                            password,
                            one_time_password,
                        });
                    }

                    return Ok(CredentialValue::UsernameAndPassword { username, password });
                }

                Ok(CredentialValue::Device {
                    device_serial_number,
                    password,
                    device_identifier,
                    network_identifier,
                    machine_identifier,
                    media_identifier,
                })
            }
        }

        const FIELDS: &[&str] = &[
            "username",
            "password",
            "device_serial_number",
            "device_identifier",
            "network_identifier",
            "machine_identifier",
            "media_identifier",
            "nonce",
            "attestation_type",
            "attestation_measurement",
            "attestation_assertion",
            "one_time_password",
            "timestamp",
            "hashing_algorithm",
            "hashed_password",
            "ticket",
        ];
        deserializer.deserialize_struct("Credential", FIELDS, CredentialVisitor)
    }
}

/// A Nonce object is a structure used by the server to send a random value to the client.
///
/// The Nonce Identifier is assigned by the server and used to identify the Nonce object.
/// The Nonce Value consists of the random data created by the server.
#[derive(Serialize, Deserialize, Clone, Debug, Eq, PartialEq)]
#[serde(rename_all = "PascalCase")]
pub struct Nonce {
    #[serde(rename = "NonceID", alias = "NonceId")]
    pub nonce_id: Vec<u8>,
    pub nonce_value: Vec<u8>,
}

#[kmip_enum]
#[derive(Default)]
pub enum ErrorReason {
    Item_Not_Found = 0x0000_0001,
    Response_Too_Large = 0x0000_0002,
    Authentication_Not_Successful = 0x0000_0003,
    Invalid_Message = 0x0000_0004,
    Operation_Not_Supported = 0x0000_0005,
    Missing_Data = 0x0000_0006,
    Invalid_Field = 0x0000_0007,
    Feature_Not_Supported = 0x0000_0008,
    Operation_Canceled_By_Requester = 0x0000_0009,
    Cryptographic_Failure = 0x0000_000A,
    Permission_Denied = 0x0000_000C,
    Object_Archived = 0x0000_000D,
    Application_Namespace_Not_Supported = 0x0000_000F,
    Key_Format_Type_Not_Supported = 0x0000_0010,
    Key_Compression_Type_Not_Supported = 0x0000_0011,
    Encoding_Option_Error = 0x0000_0012,
    Key_Value_Not_Present = 0x0000_0013,
    Attestation_Required = 0x0000_0014,
    Attestation_Failed = 0x0000_0015,
    Sensitive = 0x0000_0016,
    Not_Extractable = 0x0000_0017,
    Object_Already_Exists = 0x0000_0018,
    Invalid_Ticket = 0x0000_0019,
    Usage_Limit_Exceeded = 0x0000_001A,
    Numeric_Range = 0x0000_001B,
    Invalid_Data_Type = 0x0000_001C,
    Read_Only_Attribute = 0x0000_001D,
    Multi_Valued_Attribute = 0x0000_001E,
    Unsupported_Attribute = 0x0000_001F,
    Attribute_Instance_Not_Found = 0x0000_0020,
    Attribute_Not_Found = 0x0000_0021,
    Attribute_Read_Only = 0x0000_0022,
    Attribute_Single_Valued = 0x0000_0023,
    Bad_Cryptographic_Parameters = 0x0000_0024,
    Bad_Password = 0x0000_0025,
    Codec_Error = 0x0000_0026,
    Illegal_Object_Type = 0x0000_0028,
    Incompatible_Cryptographic_Usage_Mask = 0x0000_0029,
    Internal_Server_Error = 0x0000_002A,
    Invalid_Asynchronous_Correlation_Value = 0x0000_002B,
    Invalid_Attribute = 0x0000_002C,
    Invalid_Attribute_Value = 0x0000_002D,
    Invalid_Correlation_Value = 0x0000_002E,
    Invalid_CSR = 0x0000_002F,
    Invalid_Object_Type = 0x0000_0030,
    Key_Wrap_Type_Not_Supported = 0x0000_0032,
    Missing_Initialization_Vector = 0x0000_0034,
    Non_Unique_Name_Attribute = 0x0000_0035,
    Object_Destroyed = 0x0000_0036,
    Object_Not_Found = 0x0000_0037,
    Not_Authorised = 0x0000_0039,
    Server_Limit_Exceeded = 0x0000_003A,
    Unknown_Enumeration = 0x0000_003B,
    Unknown_Message_Extension = 0x0000_003C,
    Unknown_Tag = 0x0000_003D,
    Unsupported_Cryptographic_Parameters = 0x0000_003E,
    Unsupported_Protocol_Version = 0x0000_003F,
    Wrapping_Object_Archived = 0x0000_0040,
    Wrapping_Object_Destroyed = 0x0000_0041,
    Wrapping_Object_Not_Found = 0x0000_0042,
    Wrong_Key_Lifecycle_State = 0x0000_0043,
    Protection_Storage_Unavailable = 0x0000_0044,
    PKCS_11_Codec_Error = 0x0000_0045,
    PKCS_11_Invalid_Function = 0x0000_0046,
    PKCS_11_Invalid_Interface = 0x0000_0047,
    Private_Protection_Storage_Unavailable = 0x0000_0048,
    Public_Protection_Storage_Unavailable = 0x0000_0049,
    Unknown_Object_Group = 0x0000_004A,
    Constraint_Violation = 0x0000_004B,
    Duplicate_Process_Request = 0x0000_004C,
    #[default]
    General_Failure = 0x0000_0100,
}

/// The Message Extension is an OPTIONAL structure that MAY be appended to any Batch Item.
///
/// It is used to extend protocol messages for the purpose of adding vendor-specified extensions.
/// The Message Extension is a structure that SHALL contain the Vendor Identification,
/// Criticality Indicator, and Vendor Extension fields.
///
/// The Vendor Identification SHALL be a text string that uniquely identifies the vendor,
/// allowing a client to determine if it is able to parse and understand the extension.
///
/// If a client or server receives a protocol message containing a message extension
/// that it does not understand, then its actions depend on the Criticality Indicator.
///
/// If the indicator is True (i.e., Critical), and the receiver does not understand the extension,
/// then the receiver SHALL reject the entire message.
/// If the indicator is False (i.e., Non-Critical), and the receiver does not
/// understand the extension, then the receiver MAY process the rest of the message as
/// if the extension were not present.
///
/// The Vendor Extension structure SHALL contain vendor-specific extensions.
#[derive(Serialize, Deserialize, Debug, Clone, Eq, PartialEq)]
#[serde(rename_all = "PascalCase")]
pub struct MessageExtension {
    /// Text String (with usage limited to alphanumeric, underscore and period –
    /// i.e. [A-Za-z0-9_.])
    pub vendor_identification: String,
    pub criticality_indicator: bool,
    /// Vendor-specific Structure (KMIP 2.1 Table 418). Its content is vendor-defined
    /// and not interpreted by this library: it decodes from any Structure.
    pub vendor_extension: VendorExtension,
}

/// The Vendor Extension Structure of a Message Extension.
///
/// Its children are vendor-defined (typically extension tags `0x54xxxx`); this library
/// understands no vendor extension, so they are skipped on decoding and none are encoded.
#[derive(Serialize, Deserialize, Debug, Clone, Default, Eq, PartialEq)]
pub struct VendorExtension;

impl std::fmt::Display for MessageExtension {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "MessageExtension {{ vendor_identification: {}, criticality_indicator: {} }}",
            self.vendor_identification, self.criticality_indicator,
        )
    }
}

/// This option SHALL only be present if the Batch Count is greater than 1.
/// This option SHALL have one of three values (Undo, Stop or Continue).
/// If not specified, then Stop is assumed.
#[kmip_enum]
pub enum BatchErrorContinuationOption {
    /// If any operation in the request fails, then the server SHALL undo all the previous operations.
    ///
    /// Batch item fails and the Result Status is set to Operation Failed.
    /// Responses to batch items that have already been processed are returned normally.
    /// Responses to batch items that have not been processed are not returned.
    Continue = 0x01,
    Stop = 0x02,
    Undo = 0x03,
}

#[kmip_enum]
pub enum ResultStatusEnumeration {
    Success = 0x0000_0000,
    OperationFailed = 0x0000_0001,
    OperationPending = 0x0000_0002,
    OperationUndone = 0x0000_0003,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Direction {
    Request,
    Response,
}

#[kmip_enum]
pub enum KeyWrapType {
    NotWrapped = 0x0000_0001,
    AsRegistered = 0x0000_0002,
}

/// KMIP 1.4 FIPS186 Variation Enumeration
#[kmip_enum]
pub enum FIPS186Variation {
    Unspecified = 0x1,
    // #[serde(rename = "GP x-Original")]
    GPXOriginal = 0x2,
    // #[serde(rename = "GP x-Change Notice")]
    GPXChangeNotice = 0x3,
    // #[serde(rename = "x-Original")]
    XOriginal = 0x4,
    // #[serde(rename = "x-Change Notice")]
    XChangeNotice = 0x5,
    // #[serde(rename = "k-Original")]
    KOriginal = 0x6,
    // #[serde(rename = "k-Change Notice")]
    KChangeNotice = 0x7,
}

/// DRBG Algorithm Enumeration
#[kmip_enum]
pub enum DRBGAlgorithm {
    Unspecified = 0x1,
    // #[serde(rename = "Dual-EC")]
    DualEC = 0x2,
    Hash = 0x3,
    HMAC = 0x4,
    CTR = 0x5,
}

/// RNG Algorithm Enumeration
#[kmip_enum]
pub enum RNGAlgorithm {
    Unspecified = 0x1,
    FIPS186_2 = 0x2,
    DRBG = 0x3,
    NRBG = 0x4,
    ANSI_X931 = 0x5,
    ANSI_X962 = 0x6,
}

/// Validation Authority Type enumeration (KMIP 2.1 §11.62, KMIP 1.4 §9.1.3.2.36).
#[kmip_enum]
pub enum ValidationAuthorityType {
    Unspecified = 0x0000_0001,
    NISTCMVP = 0x0000_0002,
    CommonCriteria = 0x0000_0003,
}

#[kmip_enum]
pub enum ValidationType {
    Unspecified = 0x1,
    Hardware = 0x2,
    Software = 0x3,
    Firmware = 0x4,
    Hybrid = 0x5,
}

#[kmip_enum]
pub enum UnwrapMode {
    Unspecified = 0x1,
    #[strum(to_string = "Processed", serialize = "UsingWrappingKey")]
    Processed = 0x2,
    #[strum(to_string = "NotProcessed", serialize = "UsingTransportKey")]
    NotProcessed = 0x3,
}

/// KMIP 1.4 Destroy Action Enumeration
#[kmip_enum]
pub enum DestroyAction {
    Unspecified = 0x1,
    KeyMaterialDeleted = 0x2,
    KeyMaterialShredded = 0x3,
    MetaDataDeleted = 0x4,
    MetaDataShredded = 0x5,
    Deleted = 0x6,
    Shredded = 0x7,
}

#[kmip_enum]
pub enum ShreddingAlgorithm {
    Unspecified = 0x1,
    Cryptographic = 0x2,
    #[strum(to_string = "Unsupported", serialize = "Unsupervised")]
    Unsupported = 0x3,
}

#[kmip_enum]
pub enum BlockCipherMode {
    CBC = 0x0000_0001,
    ECB = 0x0000_0002,
    PCBC = 0x0000_0003,
    CFB = 0x0000_0004,
    OFB = 0x0000_0005,
    CTR = 0x0000_0006,
    CMAC = 0x0000_0007,
    CCM = 0x0000_0008,
    GCM = 0x0000_0009,
    CBCMAC = 0x0000_000A,
    XTS = 0x0000_000B,
    AESKeyWrapPadding = 0x0000_000C, // RFC 5649
    NISTKeyWrap = 0x0000_000D,       // RFC 3394
    X9102AESKW = 0x0000_000E,
    X9102TDKW = 0x0000_000F,
    X9102AKW1 = 0x0000_0010,
    X9102AKW2 = 0x0000_0011,
    AEAD = 0x0000_0012,
    // Extensions - 8XXXXXXX
    // AES GCM SIV
    GCMSIV = 0x8000_0002,
    // This variant was introduced to support backward compatibility with versions prior to 5.15
    // In the database layer, right after deserialization, objects that have a saved BlockCipherMode (via their `KeyWrappingData`) are tested for this mode and
    // converted to AESKeyWrapPadding if found.
    LegacyNISTKeyWrap = 0x8000_000D,
}

/// Padding Method Enumeration
#[kmip_enum]
pub enum PaddingMethod {
    None = 0x1,
    OAEP = 0x2,
    PKCS5 = 0x3,
    SSL3 = 0x4,
    Zeros = 0x5,
    // #[serde(rename = "ANSI X9.23")]
    ANSI_X923 = 0x6,
    // #[serde(rename = "ISO 10126")]
    ISO10126 = 0x7,
    // #[serde(rename = "PKCS1 v1.5")]
    PKCS1v15 = 0x8,
    // #[serde(rename = "X9.31")]
    X931 = 0x9,
    PSS = 0xA,
}

/// Key Role Type Enumeration
#[kmip_enum]
pub enum KeyRoleType {
    BDK = 0x1,
    CVK = 0x2,
    DEK = 0x3,
    MKAC = 0x4,
    MKSMC = 0x5,
    MKSMI = 0x6,
    MKDAC = 0x7,
    MKDN = 0x8,
    MKCP = 0x9,
    MKOTH = 0xA,
    KEK = 0xB,
    MAC16609 = 0xC,
    MAC97971 = 0xD,
    MAC97972 = 0xE,
    MAC97973 = 0xF,
    MAC97974 = 0x10,
    MAC97975 = 0x11,
    ZPK = 0x12,
    PVKIBM = 0x13,
    PVKPVV = 0x14,
    PVKOTH = 0x15,
    DUKPT = 0x16,
    IV = 0x17,
    TRKBK = 0x18,
}

#[kmip_enum]
pub enum MaskGenerator {
    // The Rust name keeps the historical misspelling; the wire name is the spec's `MGF1`.
    #[strum(to_string = "MGF1", serialize = "MFG1")]
    MFG1 = 0x0000_0001,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct CryptographicUsageMask(pub(crate) u32);

bitflags::bitflags! {
    impl CryptographicUsageMask: u32 {
        /// Allow for signing. Applies to Sign operation. Valid for PGP Key, Private Key
        const Sign=0x0000_0001;
        /// Allow for signature verification. Applies to Signature Verify and Validate
        /// operations. Valid for PGP Key, Certificate and Public Key.
        const Verify=0x0000_0002;
        /// Allow for encryption. Applies to Encrypt operation. Valid for PGP Key,
        /// Private Key, Public Key and Symmetric Key. Encryption for the purpose of
        /// wrapping is separate Wrap Key value.
        const Encrypt=0x0000_0004;
        /// Allow for decryption. Applies to Decrypt operation. Valid for PGP Key,
        /// Private Key, Public Key and Symmetric Key. Decryption for the purpose of
        /// unwrapping is separate Unwrap Key value.
        const Decrypt=0x0000_0008;
        /// Allow for key wrapping. Applies to Get operation when wrapping is
        /// required by Wrapping Specification is provided on the object used to
        /// Wrap. Valid for PGP Key, Private Key and Symmetric Key. Note: even if
        /// the underlying wrapping mechanism is encryption, this value is logically
        /// separate.
        const WrapKey=0x0000_0010;
        /// Allow for key unwrapping. Applies to Get operation when unwrapping is
        /// required on the object used to Unwrap. Valid for PGP Key, Private Key,
        /// Public Key and Symmetric Key. Not interchangeable with Decrypt. Note:
        /// even if the underlying unwrapping mechanism is decryption, this value is
        /// logically separate.
        const UnwrapKey=0x0000_0020;
        /// Allow for MAC generation. Applies to MAC operation. Valid for Symmetric
        /// Keys
        const MACGenerate=0x0000_0080;
        /// Allow for MAC verification. Applies to MAC Verify operation. Valid for
        /// Symmetric Keys
        const MACVerify=0x0000_0100;
        /// Allow for key derivation. Applied to Derive Key operation. Valid for PGP
        /// Keys, Private Keys, Public Keys, Secret Data and Symmetric Keys.
        const DeriveKey=0x0000_0200;
        /// Allow for Key Agreement. Valid for PGP Keys, Private Keys, Public Keys,
        /// Secret Data and Symmetric Keys
        const KeyAgreement=0x0000_0800;
        /// Allow for Certificate Signing. Applies to Certify operation on a private key.
        /// Valid for Private Keys.
        const CertificateSign=0x0000_1000;
        /// Allow for CRL Sign. Valid for Private Keys
        const CRLSign=0x0000_2000;
        /// Allow for Authentication. Valid for Secret Data.
        const Authenticate=0x0010_0000;
        /// Cryptographic Usage Mask contains no Usage Restrictions.
        const Unrestricted=0x0020_0000;
        // Extensions XXX00000
    }
}

impl std::fmt::Display for CryptographicUsageMask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        for (name, flag) in [
            ("Sign", Self::Sign),
            ("Verify", Self::Verify),
            ("Encrypt", Self::Encrypt),
            ("Decrypt", Self::Decrypt),
            ("WrapKey", Self::WrapKey),
            ("UnwrapKey", Self::UnwrapKey),
            ("MACGenerate", Self::MACGenerate),
            ("MACVerify", Self::MACVerify),
            ("DeriveKey", Self::DeriveKey),
            ("KeyAgreement", Self::KeyAgreement),
            ("CertificateSign", Self::CertificateSign),
            ("CRLSign", Self::CRLSign),
            ("Authenticate", Self::Authenticate),
            ("Unrestricted", Self::Unrestricted),
        ] {
            if self.contains(flag) {
                if !first {
                    write!(f, " | ")?;
                }
                write!(f, "{name}")?;
                first = false;
            }
        }
        Ok(())
    }
}

impl Serialize for CryptographicUsageMask {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_i32(i32::try_from(self.bits()).map_err(serde::ser::Error::custom)?)
    }
}
impl<'de> Deserialize<'de> for CryptographicUsageMask {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct CryptographicUsageMaskVisitor;

        impl Visitor<'_> for CryptographicUsageMaskVisitor {
            type Value = CryptographicUsageMask;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("struct CryptographicUsageMask")
            }

            fn visit_u32<E>(self, v: u32) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(CryptographicUsageMask(v))
            }

            // used by the TTLV representation
            fn visit_i32<E>(self, v: i32) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(CryptographicUsageMask(
                    u32::try_from(v).map_err(de::Error::custom)?,
                ))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(CryptographicUsageMask(
                    u32::try_from(v).map_err(de::Error::custom)?,
                ))
            }

            // used by the direct JSON representation
            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(CryptographicUsageMask(
                    u32::try_from(v).map_err(de::Error::custom)?,
                ))
            }
        }
        deserializer.deserialize_any(CryptographicUsageMaskVisitor)
    }
}

/// The Certificate Type attribute is a type of certificate (e.g., X.509).
///
/// The Certificate Type value SHALL be set by the server when the certificate
/// is created or registered and then SHALL NOT be changed or deleted before the
/// object is destroyed.
/// The PKCS7 format is a Cosmian extension from KMIP.
#[kmip_enum]
pub enum CertificateType {
    X509 = 0x01,
    PGP = 0x02,
    // Cosmian extension used to export a X509 certificate in PKCS#7 format
    PKCS7 = 0x8000_0001,
}

/// Secret Data Type Enumeration
#[kmip_enum]
pub enum SecretDataType {
    Password = 0x1,
    Seed = 0x2,
}

/// `UsageLimits` structure for limiting the usage of a managed cryptographic object
#[derive(Serialize, Deserialize, Clone, Debug, Eq, PartialEq)]
#[serde(rename_all = "PascalCase")]
pub struct UsageLimits {
    /// The usage limits unit
    pub usage_limits_unit: UsageLimitsUnit,
    /// The usage limits count
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage_limits_count: Option<i64>,
    /// The usage limits total
    pub usage_limits_total: i64,
}

/// `UsageLimitsUnit` enumeration defines the unit for usage limits
#[kmip_enum]
pub enum UsageLimitsUnit {
    Byte = 0x1,
    Object = 0x2,
}

#[kmip_enum]
pub enum RevocationReasonCode {
    Unspecified = 0x0000_0001,
    KeyCompromise = 0x0000_0002,
    CACompromise = 0x0000_0003,
    AffiliationChanged = 0x0000_0004,
    Superseded = 0x0000_0005,
    CessationOfOperation = 0x0000_0006,
    PrivilegeWithdrawn = 0x0000_0007,
    // KMIP vendor extensions (8XXXXXXX range per KMIP 2.1 §11.48).
    // These correspond to RFC 5280 §5.3.1 reason codes that are not
    // part of the KMIP standard set but are needed for full CRL support.
    CertificateHold = 0x8000_0001,
    RemoveFromCRL = 0x8000_0002,
    AaCompromise = 0x8000_0003,
}

/// The Revocation Reason attribute is a structure used to indicate why the
/// Managed Cryptographic Object was revoked (e.g., "compromised", "expired",
/// "no longer used", etc.). This attribute is only set by the server as a part
/// of the Revoke Operation.
/// The Revocation Message is an OPTIONAL field that is used exclusively for
/// audit trail/logging purposes and MAY contain additional information about
/// why the object was revoked (e.g., "Laptop stolen", or "Machine
/// decommissioned").
#[derive(Serialize, Deserialize, Clone, Debug, Eq, PartialEq)]
#[serde(rename_all = "PascalCase")]
pub struct RevocationReason {
    pub revocation_reason_code: RevocationReasonCode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revocation_message: Option<String>,
}

impl std::fmt::Display for RevocationReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(message) = &self.revocation_message {
            write!(f, "{}: {}", self.revocation_reason_code, message)
        } else {
            write!(f, "{}", self.revocation_reason_code)
        }
    }
}

/// `ApplicationSpecificInformation` structure for storing application-specific data
#[derive(Serialize, Deserialize, Clone, Debug, Eq, PartialEq)]
#[serde(rename_all = "PascalCase")]
pub struct ApplicationSpecificInformation {
    /// The application namespace
    pub application_namespace: String,
    /// The application data
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application_data: Option<String>,
}

impl std::fmt::Display for ApplicationSpecificInformation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(data) = &self.application_data {
            write!(f, "{}: {}", self.application_namespace, data)
        } else {
            write!(f, "{}", self.application_namespace)
        }
    }
}

/// `AlternativeName` structure for compact identification of objects using various name types
#[derive(Serialize, Deserialize, Clone, Debug, Eq, PartialEq)]
#[serde(rename_all = "PascalCase")]
pub struct AlternativeName {
    /// Type of the alternative name
    pub alternative_name_type: AlternativeNameType,
    /// Value of the alternative name
    pub alternative_name_value: String,
}

impl std::fmt::Display for AlternativeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {}",
            self.alternative_name_type, self.alternative_name_value
        )
    }
}

/// `AlternativeNameType` enumeration
#[kmip_enum]
pub enum AlternativeNameType {
    UninterpretedTextString = 0x1,
    URI = 0x2,
    ObjectSerialNumber = 0x3,
    EmailAddress = 0x4,
    DNSName = 0x5,
    #[strum(to_string = "X500DistinguishedName", serialize = "X500DirectoryName")]
    X500DistinguishedName = 0x6,
    IPAddress = 0x7,
}

/// `KeyValueLocationType` enumeration (KMIP 2.1 §11.31): how the Key Value Location is expressed
///
/// Earlier releases persisted the non-spec names `Unspecified`, `OnPremise`, `OffPremise` and
/// `OnPremiseOffPremise`; they still deserialize: `OnPremise` (code 2) as `URI`, the others,
/// which have no spec equivalent, as `UninterpretedTextString`.
#[kmip_enum]
pub enum KeyValueLocationType {
    #[strum(
        to_string = "UninterpretedTextString",
        serialize = "Unspecified",
        serialize = "OffPremise",
        serialize = "OnPremiseOffPremise"
    )]
    UninterpretedTextString = 0x1,
    #[strum(to_string = "URI", serialize = "OnPremise")]
    URI = 0x2,
}

/// Key Value Location attribute (KMIP 2.1 §4.27 Table 82, KMIP 1.4 §3.42): where the Key Value
/// omitted from the Key Block of a registered object is held.
///
/// Earlier releases modelled (and persisted) the attribute as its Key Value Location Type only;
/// such a stored value still deserializes, with an empty Key Value Location Value.
#[derive(Serialize, Deserialize, Clone, Debug, Eq, PartialEq)]
#[serde(rename_all = "PascalCase", from = "KeyValueLocationRepr")]
pub struct KeyValueLocation {
    /// The location of the Key Value.
    pub key_value_location_value: String,
    /// How the location is expressed.
    pub key_value_location_type: KeyValueLocationType,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum KeyValueLocationRepr {
    #[serde(rename_all = "PascalCase")]
    Structure {
        key_value_location_value: String,
        key_value_location_type: KeyValueLocationType,
    },
    Legacy(KeyValueLocationType),
}

impl From<KeyValueLocationRepr> for KeyValueLocation {
    fn from(repr: KeyValueLocationRepr) -> Self {
        match repr {
            KeyValueLocationRepr::Structure {
                key_value_location_value,
                key_value_location_type,
            } => Self {
                key_value_location_value,
                key_value_location_type,
            },
            KeyValueLocationRepr::Legacy(key_value_location_type) => Self {
                key_value_location_value: String::new(),
                key_value_location_type,
            },
        }
    }
}

impl fmt::Display for KeyValueLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} ({})",
            self.key_value_location_value, self.key_value_location_type
        )
    }
}

/// `X509CertificateIdentifier` structure for identifying X.509 certificates
#[derive(Serialize, Deserialize, Clone, Debug, Eq, PartialEq)]
#[serde(rename_all = "PascalCase")]
pub struct X509CertificateIdentifier {
    /// The Certificate Issuer
    pub issuer_distinguished_name: Vec<u8>,
    /// The Certificate Serial Number
    pub certificate_serial_number: Vec<u8>,
}

impl std::fmt::Display for X509CertificateIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Issuer: {}, Serial Number: {}",
            String::from_utf8_lossy(&self.issuer_distinguished_name),
            hex::encode(&self.certificate_serial_number)
        )
    }
}

/// This attribute is an indication of the State of an object as known to the
/// key management server. The State SHALL NOT be changed by using the Modify
/// Attribute operation on this attribute. The State SHALL only be changed by
/// the server as a part of other operations or other server processes. An
/// object SHALL be in one of the following states at any given time.
///
/// Note: The states correspond to those described in [SP800-57-1].
#[kmip_enum]
pub enum State {
    /// Pre-Active: The object exists and SHALL NOT be used for any cryptographic purpose.
    PreActive = 0x0000_0001,
    /// Active: The object SHALL be transitioned to the Active state prior to being used for any
    /// cryptographic purpose. The object SHALL only be used for all cryptographic purposes that
    /// are allowed by its Cryptographic Usage Mask attribute. If a Process Start Date attribute is
    /// set, then the object SHALL NOT be used for cryptographic purposes prior to the Process
    /// Start Date. If a Protect Stop attribute is set, then the object SHALL NOT be used for
    /// cryptographic purposes after the Process Stop Date.
    Active = 0x0000_0002,
    /// Deactivated: The object SHALL NOT be used for applying cryptographic protection (e.g.,
    /// encryption, signing, wrapping, `MACing`, deriving) . The object SHALL only be used for
    /// cryptographic purposes permitted by the Cryptographic Usage Mask attribute. The object
    /// SHOULD only be used to process cryptographically-protected information (e.g., decryption,
    /// signature verification, unwrapping, MAC verification under extraordinary circumstances and
    /// when special permission is granted.
    Deactivated = 0x0000_0003,
    /// Compromised: The object SHALL NOT be used for applying cryptographic protection (e.g.,
    /// encryption, signing, wrapping, `MACing`, deriving). The object SHOULD only be used to process
    /// cryptographically-protected information (e.g., decryption, signature verification,
    /// unwrapping, MAC verification in a client that is trusted to use managed objects that have
    /// been compromised. The object SHALL only be used for cryptographic purposes permitted by the
    /// Cryptographic Usage Mask attribute.
    Compromised = 0x0000_0004,
    /// Destroyed: The object SHALL NOT be used for any cryptographic purpose.
    Destroyed = 0x0000_0005,
    /// Destroyed Compromised: The object SHALL NOT be used for any cryptographic purpose; however
    /// its compromised status SHOULD be retained for audit or security purposes.
    Destroyed_Compromised = 0x0000_0006,
}

// ── Types shared across KMIP 2.1 and 3.0 ────────────────────────────────────

#[kmip_enum]
pub enum KeyFormatType {
    Raw = 0x01,
    Opaque = 0x02,
    PKCS1 = 0x03,
    PKCS8 = 0x04,
    X509 = 0x05,
    ECPrivateKey = 0x06,
    TransparentSymmetricKey = 0x07,
    TransparentDSAPrivateKey = 0x08,
    TransparentDSAPublicKey = 0x09,
    TransparentRSAPrivateKey = 0x0A,
    TransparentRSAPublicKey = 0x0B,
    TransparentDHPrivateKey = 0x0C,
    TransparentDHPublicKey = 0x0D,
    TransparentECPrivateKey = 0x14,
    TransparentECPublicKey = 0x15,
    PKCS12 = 0x16,
    PKCS10 = 0x17,
    /// This mode is to support legacy, but common, PKCS#12 formats that use
    /// `PBE_WITHSHA1AND40BITRC2_CBC` for the encryption algorithm of certificate,
    /// `PBE_WITHSHA1AND3_KEY_TRIPLEDES_CBC` for the encryption algorithm of the key
    /// and SHA-1 for the `MAC`.
    /// This is not a standard PKCS#12 format but is used by some software
    /// such as Java `KeyStores`, Mac OS X Keychains, and some versions of OpenSSL (1x).
    /// Use PKCS12 instead for standard (newer) PKCS#12 format.
    #[cfg(feature = "non-fips")]
    Pkcs12Legacy = 0x8880_0001,
    PKCS7 = 0x8880_0002,
    ConfigurableKEMSecretKey = 0x8880_0003,
    ConfigurableKEMPublicKey = 0x8880_0004,
    EnclaveECKeyPair = 0x8880_0005,
    EnclaveECSharedKey = 0x8880_0006,
    // Available slot 0x8880_0007,
    // Available slot 0x8880_0008,
    // Available slot 0x8880_0009,
    // Available slot 0x8880_000A,
    // Available slot 0x8880_000B,
    CoverCryptSecretKey = 0x8880_000C,
    CoverCryptPublicKey = 0x8880_000D,
}

#[kmip_enum]
pub enum CryptographicAlgorithm {
    DES = 0x0000_0001,
    THREE_DES = 0x0000_0002,
    AES = 0x0000_0003,
    /// This is `CKM_RSA_PKCS_OAEP` from PKCS#11
    /// see <https://docs.oasis-open.org/pkcs11/pkcs11-curr/v2.40/cos01/pkcs11-curr-v2.40-cos01.html>#_Toc408226895
    /// To use  `CKM_RSA_AES_KEY_WRAP` from PKCS#11, use and RSA key with AES as the algorithm
    /// See <https://docs.oasis-open.org/pkcs11/pkcs11-curr/v2.40/cos01/pkcs11-curr-v2.40-cos01.html>#_Toc408226908
    RSA = 0x0000_0004,
    DSA = 0x0000_0005,
    ECDSA = 0x0000_0006,
    HMACSHA1 = 0x0000_0007,
    HMACSHA224 = 0x0000_0008,
    HMACSHA256 = 0x0000_0009,
    HMACSHA384 = 0x0000_000A,
    HMACSHA512 = 0x0000_000B,
    HMACMD5 = 0x0000_000C,
    DH = 0x0000_000D,
    ECDH = 0x0000_000E,
    ECMQV = 0x0000_000F,
    Blowfish = 0x0000_0010,
    Camellia = 0x0000_0011,
    CAST5 = 0x0000_0012,
    IDEA = 0x0000_0013,
    MARS = 0x0000_0014,
    RC2 = 0x0000_0015,
    RC4 = 0x0000_0016,
    RC5 = 0x0000_0017,
    SKIPJACK = 0x0000_0018,
    Twofish = 0x0000_0019,
    EC = 0x0000_001A,
    OneTimePad = 0x0000_001B,
    ChaCha20 = 0x0000_001C,
    Poly1305 = 0x0000_001D,
    ChaCha20Poly1305 = 0x0000_001E,
    SHA3224 = 0x0000_001F,
    SHA3256 = 0x0000_0020,
    SHA3384 = 0x0000_0021,
    SHA3512 = 0x0000_0022,
    HMACSHA3224 = 0x0000_0023,
    HMACSHA3256 = 0x0000_0024,
    HMACSHA3384 = 0x0000_0025,
    HMACSHA3512 = 0x0000_0026,
    SHAKE128 = 0x0000_0027,
    SHAKE256 = 0x0000_0028,
    ARIA = 0x0000_0029,
    SEED = 0x0000_002A,
    SM2 = 0x0000_002B,
    SM3 = 0x0000_002C,
    SM4 = 0x0000_002D,
    GOSTR34102012 = 0x0000_002E,
    GOSTR34112012 = 0x0000_002F,
    GOSTR34132015 = 0x0000_0030,
    GOST2814789 = 0x0000_0031,
    XMSS = 0x0000_0032,
    SPHINCS_256 = 0x0000_0033,
    McEliece = 0x0000_0034,
    McEliece6960119 = 0x0000_0035,
    McEliece8192128 = 0x0000_0036,
    Ed25519 = 0x0000_0037,
    Ed448 = 0x0000_0038,
    MLKEM_512 = 0x0000_0039,
    MLKEM_768 = 0x0000_003A,
    MLKEM_1024 = 0x0000_003B,
    MLDSA_44 = 0x0000_003C,
    MLDSA_65 = 0x0000_003D,
    MLDSA_87 = 0x0000_003E,
    SLHDSA_SHA2_128s = 0x0000_003F,
    SLHDSA_SHA2_128f = 0x0000_0040,
    SLHDSA_SHA2_192s = 0x0000_0041,
    SLHDSA_SHA2_192f = 0x0000_0042,
    SLHDSA_SHA2_256s = 0x0000_0043,
    SLHDSA_SHA2_256f = 0x0000_0044,
    SLHDSA_SHAKE_128s = 0x0000_0045,
    SLHDSA_SHAKE_128f = 0x0000_0046,
    SLHDSA_SHAKE_192s = 0x0000_0047,
    SLHDSA_SHAKE_192f = 0x0000_0048,
    SLHDSA_SHAKE_256s = 0x0000_0049,
    SLHDSA_SHAKE_256f = 0x0000_004A,
    FPE_FF1 = 0x8880_0001,
    // Available slot 0x8880_0002,
    ConfigurableKEM = 0x8880_0003,
    CoverCrypt = 0x8880_0004,
    CoverCryptBulk = 0x8880_0005,
    X25519MLKEM768 = 0x8880_0006,
    X448MLKEM1024 = 0x8880_0007,
    // SecP256r1MLKEM768 (0x8880_0008) and SecP384r1MLKEM1024 (0x8880_0009)
    // are not supported: OpenSSL 3.6.0 cannot serialize/deserialize their private keys.
}

#[kmip_enum]
pub enum DerivationMethod {
    PBKDF2 = 0x0000_0001,
    HASH = 0x0000_0002,
    HMAC = 0x0000_0003,
    ENCRYPT = 0x0000_0004,
    NIST800_108C = 0x0000_0005,
    NIST800_108F = 0x0000_0006,
    NIST800_108DPI = 0x0000_0007,
    Asymmetric_Key = 0x0000_0008,
    AWS_Signature_Version_4 = 0x0000_0009,
    HKDF = 0x0000_000A,
    // Extensions items available at values 8XXX_XXXX.
}

#[kmip_enum]
pub enum RecommendedCurve {
    P192 = 0x0000_0001,
    K163 = 0x0000_0002,
    B163 = 0x0000_0003,
    P224 = 0x0000_0004,
    K233 = 0x0000_0005,
    B233 = 0x0000_0006,
    P256 = 0x0000_0007,
    K283 = 0x0000_0008,
    B283 = 0x0000_0009,
    P384 = 0x0000_000A,
    K409 = 0x0000_000B,
    B409 = 0x0000_000C,
    P521 = 0x0000_000D,
    K571 = 0x0000_000E,
    B571 = 0x0000_000F,
    SECP112R1 = 0x0000_0010,
    SECP112R2 = 0x0000_0011,
    SECP128R1 = 0x0000_0012,
    SECP128R2 = 0x0000_0013,
    SECP160K1 = 0x0000_0014,
    SECP160R1 = 0x0000_0015,
    SECP160R2 = 0x0000_0016,
    SECP192K1 = 0x0000_0017,
    SECP224K1 = 0x0000_0018,
    SECP256K1 = 0x0000_0019,
    SECT113R1 = 0x0000_001A,
    SECT113R2 = 0x0000_001B,
    SECT131R1 = 0x0000_001C,
    SECT131R2 = 0x0000_001D,
    SECT163R1 = 0x0000_001E,
    SECT193R1 = 0x0000_001F,
    SECT193R2 = 0x0000_0020,
    SECT239K1 = 0x0000_0021,
    ANSIX9P192V2 = 0x0000_0022,
    ANSIX9P192V3 = 0x0000_0023,
    ANSIX9P239V1 = 0x0000_0024,
    ANSIX9P239V2 = 0x0000_0025,
    ANSIX9P239V3 = 0x0000_0026,
    ANSIX9C2PNB163V1 = 0x0000_0027,
    ANSIX9C2PNB163V2 = 0x0000_0028,
    ANSIX9C2PNB163V3 = 0x0000_0029,
    ANSIX9C2PNB176V1 = 0x0000_002A,
    ANSIX9C2TNB191V1 = 0x0000_002B,
    ANSIX9C2TNB191V2 = 0x0000_002C,
    ANSIX9C2TNB191V3 = 0x0000_002D,
    ANSIX9C2PNB208W1 = 0x0000_002E,
    ANSIX9C2TNB239V1 = 0x0000_002F,
    ANSIX9C2TNB239V2 = 0x0000_0030,
    ANSIX9C2TNB239V3 = 0x0000_0031,
    ANSIX9C2PNB272W1 = 0x0000_0032,
    ANSIX9C2PNB304W1 = 0x0000_0033,
    ANSIX9C2TNB359V1 = 0x0000_0034,
    ANSIX9C2PNB368W1 = 0x0000_0035,
    ANSIX9C2TNB431R1 = 0x0000_0036,
    BRAINPOOLP160R1 = 0x0000_0037,
    BRAINPOOLP160T1 = 0x0000_0038,
    BRAINPOOLP192R1 = 0x0000_0039,
    BRAINPOOLP192T1 = 0x0000_003A,
    BRAINPOOLP224R1 = 0x0000_003B,
    BRAINPOOLP224T1 = 0x0000_003C,
    BRAINPOOLP256R1 = 0x0000_003D,
    BRAINPOOLP256T1 = 0x0000_003E,
    BRAINPOOLP320R1 = 0x0000_003F,
    BRAINPOOLP320T1 = 0x0000_0040,
    BRAINPOOLP384R1 = 0x0000_0041,
    BRAINPOOLP384T1 = 0x0000_0042,
    BRAINPOOLP512R1 = 0x0000_0043,
    BRAINPOOLP512T1 = 0x0000_0044,
    CURVE25519 = 0x0000_0045,
    CURVE448 = 0x0000_0046,
    CURVEED25519 = 0x8000_0001,
    CURVEED448 = 0x8000_0002,
    // Extensions 8XXXXXXX
}

impl Default for RecommendedCurve {
    /// Defaulting to highest security FIPS compliant curve.
    #[cfg(not(feature = "non-fips"))]
    fn default() -> Self {
        Self::P521
    }

    #[cfg(feature = "non-fips")]
    fn default() -> Self {
        Self::CURVE25519
    }
}

#[kmip_enum]
pub enum KeyCompressionType {
    ECPublicKeyTypeUncompressed = 0x0000_0001,
    ECPublicKeyTypeX962CompressedPrime = 0x0000_0002,
    ECPublicKeyTypeX962CompressedChar2 = 0x0000_0003,
    ECPublicKeyTypeX962Hybrid = 0x0000_0004,
    // Extensions 8XXXXXXX
}

#[kmip_enum]
pub enum DigitalSignatureAlgorithm {
    MD2WithRSAEncryption = 0x0000_0001,
    MD5WithRSAEncryption = 0x0000_0002,
    SHA1WithRSAEncryption = 0x0000_0003,
    SHA224WithRSAEncryption = 0x0000_0004,
    SHA256WithRSAEncryption = 0x0000_0005,
    SHA384WithRSAEncryption = 0x0000_0006,
    SHA512WithRSAEncryption = 0x0000_0007,
    RSASSAPSS = 0x0000_0008,
    DSAWithSHA1 = 0x0000_0009,
    DSAWithSHA224 = 0x0000_000A,
    DSAWithSHA256 = 0x0000_000B,
    ECDSAWithSHA1 = 0x0000_000C,
    ECDSAWithSHA224 = 0x0000_000D,
    ECDSAWithSHA256 = 0x0000_000E,
    ECDSAWithSHA384 = 0x0000_000F,
    ECDSAWithSHA512 = 0x0000_0010,
    SHA3256WithRSAEncryption = 0x0000_0011,
    SHA3384WithRSAEncryption = 0x0000_0012,
    SHA3512WithRSAEncryption = 0x0000_0013,
}

/// The Cryptographic Domain Parameters attribute (4.14) is a structure that
/// contains fields that MAY need to be specified in the Create Key Pair Request
/// Payload. Specific fields MAY only pertain to certain types of Managed
/// Cryptographic Objects. The domain parameter `q_length` corresponds to the bit
/// length of parameter Q (refer to RFC7778, SEC2 and SP800-56A).
///
/// - `q_length` applies to algorithms such as DSA and DH. The bit length of
///   parameter P (refer to RFC7778, SEC2 and SP800-56A) is specified separately
///   by setting the Cryptographic Length attribute.
///
/// - Recommended Curve is applicable to elliptic curve algorithms such as
///   ECDSA, ECDH, and ECMQV
#[derive(Serialize, Deserialize, Copy, Clone, Debug, Eq, PartialEq)]
#[serde(rename_all = "PascalCase")]
pub struct CryptographicDomainParameters {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qlength: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommended_curve: Option<RecommendedCurve>,
}

impl Default for CryptographicDomainParameters {
    fn default() -> Self {
        Self {
            qlength: Some(256),
            recommended_curve: Some(RecommendedCurve::default()),
        }
    }
}

impl fmt::Display for CryptographicDomainParameters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(qlen) = &self.qlength {
            writeln!(f, "    Q Length: {qlen}")?;
        }
        if let Some(curve) = &self.recommended_curve {
            writeln!(f, "    Recommended Curve: {curve}")?;
        }
        Ok(())
    }
}

/// The Cryptographic Parameters attribute is a structure that contains a set of
/// OPTIONAL fields that describe certain cryptographic parameters to be used
/// when performing cryptographic operations using the object. Specific fields
/// MAY pertain only to certain types of Managed Objects. The Cryptographic
/// Parameters attribute of a Certificate object identifies the cryptographic
/// parameters of the public key contained within the Certificate.
///
/// The Cryptographic Algorithm is also used to specify the parameters for
/// cryptographic operations. For operations involving digital signatures,
/// either the Digital Signature Algorithm can be specified or the Cryptographic
/// Algorithm and Hashing Algorithm combination can be specified. Random IV can
/// be used to request that the KMIP server generate an appropriate IV for a
/// cryptographic operation that uses an IV. The generated Random IV is returned
/// in the response to the cryptographic operation.
///
/// IV Length is the length of the Initialization Vector in bits. This parameter
/// SHALL be provided when the specified Block Cipher Mode supports variable IV
/// lengths such as CTR or GCM. Tag Length is the length of the authenticator
/// tag in bytes. This parameter SHALL be provided when the Block Cipher Mode is
/// GCM.
///
/// The IV used with counter modes of operation (e.g., CTR and GCM) cannot
/// repeat for a given cryptographic key. To prevent an IV/key reuse, the IV is
/// often constructed of three parts: a fixed field, an invocation field, and a
/// counter as described in SP800-38A and SP800-38D. The Fixed Field Length
/// is the length of the fixed field portion of the IV in bits. The Invocation
/// Field Length is the length of the invocation field portion of the IV in
/// bits. The Counter Length is the length of the counter portion of the IV in
/// bits.
///
/// Initial Counter Value is the starting counter value for CTR mode (for
/// RFC3686 it is 1).
#[derive(Serialize, Deserialize, Clone, Eq, PartialEq, Default, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct CryptographicParameters {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_cipher_mode: Option<BlockCipherMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub padding_method: Option<PaddingMethod>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hashing_algorithm: Option<HashingAlgorithm>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_role_type: Option<KeyRoleType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digital_signature_algorithm: Option<DigitalSignatureAlgorithm>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cryptographic_algorithm: Option<CryptographicAlgorithm>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "RandomIV", alias = "RandomIv")]
    pub random_iv: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "IVLength", alias = "IvLength")]
    pub iv_length: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag_length: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed_field_length: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invocation_field_length: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub counter_length: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initial_counter_value: Option<i32>,
    /// if omitted, defaults to the block size of the Mask Generator Hashing
    /// Algorithm Cosmian extension: In AES: used as the number of
    /// additional data at the end of the submitted data that become part of
    /// the MAC calculation. These additional data are removed
    /// from the encrypted data
    #[serde(skip_serializing_if = "Option::is_none")]
    pub salt_length: Option<i32>,
    /// if omitted defaults to MGF1
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mask_generator: Option<MaskGenerator>,
    /// if omitted defaults to SHA-1
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mask_generator_hashing_algorithm: Option<HashingAlgorithm>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p_source: Option<Vec<u8>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trailer_field: Option<i32>,
}

impl fmt::Display for CryptographicParameters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts: Vec<String> = Vec::new();
        if let Some(v) = &self.block_cipher_mode {
            parts.push(format!("BlockCipherMode: {v}"));
        }
        if let Some(v) = &self.padding_method {
            parts.push(format!("PaddingMethod: {v}"));
        }
        if let Some(v) = &self.hashing_algorithm {
            parts.push(format!("HashingAlgorithm: {v}"));
        }
        if let Some(v) = &self.key_role_type {
            parts.push(format!("KeyRoleType: {v}"));
        }
        if let Some(v) = &self.digital_signature_algorithm {
            parts.push(format!("DigitalSignatureAlgorithm: {v}"));
        }
        if let Some(v) = &self.cryptographic_algorithm {
            parts.push(format!("CryptographicAlgorithm: {v}"));
        }
        if let Some(v) = &self.random_iv {
            parts.push(format!("RandomIV: {v}"));
        }
        if let Some(v) = &self.iv_length {
            parts.push(format!("IVLength: {v}"));
        }
        if let Some(v) = &self.tag_length {
            parts.push(format!("TagLength: {v}"));
        }
        if let Some(v) = &self.fixed_field_length {
            parts.push(format!("FixedFieldLength: {v}"));
        }
        if let Some(v) = &self.invocation_field_length {
            parts.push(format!("InvocationFieldLength: {v}"));
        }
        if let Some(v) = &self.counter_length {
            parts.push(format!("CounterLength: {v}"));
        }
        if let Some(v) = &self.initial_counter_value {
            parts.push(format!("InitialCounterValue: {v}"));
        }
        if let Some(v) = &self.salt_length {
            parts.push(format!("SaltLength: {v}"));
        }
        if let Some(v) = &self.mask_generator {
            parts.push(format!("MaskGenerator: {v}"));
        }
        if let Some(v) = &self.mask_generator_hashing_algorithm {
            parts.push(format!("MaskGeneratorHashingAlgorithm: {v}"));
        }
        if let Some(p_source) = &self.p_source {
            parts.push(format!("PSource: {}", hex::encode(p_source)));
        }
        if let Some(v) = &self.trailer_field {
            parts.push(format!("TrailerField: {v}"));
        }
        write!(f, "CryptographicParameters({})", parts.join(", "))
    }
}

// ============================================================
// Types shared between KMIP 2.1 and KMIP 3.0
// ============================================================

/// `NistKeyType` enumeration used with NIST SP 800-56 and SP 800-108 operations
#[kmip_enum]
pub enum NistKeyType {
    AESP1 = 0x1,
    AESP2 = 0x2,
    AESP3 = 0x3,
    AESP4 = 0x4,
    AESP5 = 0x5,
    TDES2 = 0x6,
    TDES3 = 0x7,
    DESRW128 = 0x8,
    DESRW192 = 0x9,
    DESRW256 = 0xA,
    HMACSHA1 = 0xB,
    HMACSHA224 = 0xC,
    HMACSHA256 = 0xD,
    HMACSHA384 = 0xE,
    HMACSHA512 = 0xF,
}

/// `ProtectionLevel` enumeration indicates the level of protection required for an object
#[kmip_enum]
pub enum ProtectionLevel {
    High = 0x1,
    Low = 0x2,
}

/// Types of items that can be used in TTLV encoding.
#[kmip_enum]
pub enum ItemType {
    Structure = 0x0000_0001,
    Integer = 0x0000_0002,
    LongInteger = 0x0000_0003,
    BigInteger = 0x0000_0004,
    Enumeration = 0x0000_0005,
    Boolean = 0x0000_0006,
    TextString = 0x0000_0007,
    ByteString = 0x0000_0008,
    DateTime = 0x0000_0009,
    Interval = 0x0000_000A,
    DateTimeExtended = 0x0000_000B,
}

impl TryFrom<ItemType> for i32 {
    type Error = KmipError;

    fn try_from(value: ItemType) -> Result<Self, Self::Error> {
        Self::try_from(u32::from(value)).map_err(|e| {
            KmipError::ConversionError(format!("Failed to convert ItemType to i32: {e}"))
        })
    }
}

/// `ProtectionStorageMasks` is a bitfield indicating storage protection requirements.
#[derive(Debug, Clone, PartialEq, Eq)]
#[repr(transparent)]
pub struct ProtectionStorageMasks(u32);

bitflags::bitflags! {
    impl ProtectionStorageMasks: u32 {
        const Software=0x0000_0001;
        const Hardware=0x0000_0002;
        const OnProcessor=0x0000_0004;
        const OnSystem=0x0000_0008;
        const OffSystem=0x0000_0010;
        const Hypervisor=0x0000_0020;
        const OperatingSystem=0x0000_0040;
        const Container=0x0000_0080;
        const OnPremises=0x0000_0100;
        const OffPremises=0x0000_0200;
        const SelfManaged=0x0000_0400;
        const Outsourced=0x0000_0800;
        const Validated=0x0000_1000;
        const SameJurisdiction=0x0000_2000;
        // Extensions XXX00000
    }
}

impl fmt::Display for ProtectionStorageMasks {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut parts: Vec<&str> = Vec::new();
        if self.contains(Self::Software) {
            parts.push("Software");
        }
        if self.contains(Self::Hardware) {
            parts.push("Hardware");
        }
        if self.contains(Self::OnProcessor) {
            parts.push("On Processor");
        }
        if self.contains(Self::OnSystem) {
            parts.push("On System");
        }
        if self.contains(Self::OffSystem) {
            parts.push("Off System");
        }
        if self.contains(Self::Hypervisor) {
            parts.push("Hypervisor");
        }
        if self.contains(Self::OperatingSystem) {
            parts.push("Operating System");
        }
        if self.contains(Self::Container) {
            parts.push("Container");
        }
        if self.contains(Self::OnPremises) {
            parts.push("On Premises");
        }
        if self.contains(Self::OffPremises) {
            parts.push("Off Premises");
        }
        if self.contains(Self::SelfManaged) {
            parts.push("Self Managed");
        }
        if self.contains(Self::Outsourced) {
            parts.push("Outsourced");
        }
        if self.contains(Self::Validated) {
            parts.push("Validated");
        }
        if self.contains(Self::SameJurisdiction) {
            parts.push("Same Jurisdiction");
        }
        write!(f, "{}", parts.join(" | "))
    }
}

impl Serialize for ProtectionStorageMasks {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_i32(i32::try_from(self.bits()).map_err(serde::ser::Error::custom)?)
    }
}

impl<'de> Deserialize<'de> for ProtectionStorageMasks {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ProtectionStorageMasksVisitor;

        impl Visitor<'_> for ProtectionStorageMasksVisitor {
            type Value = ProtectionStorageMasks;

            fn expecting(&self, formatter: &mut Formatter) -> fmt::Result {
                formatter.write_str("struct ProtectionStorageMasks")
            }

            fn visit_u32<E>(self, v: u32) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(ProtectionStorageMasks(v))
            }

            // used by the TTLV representation
            fn visit_i32<E>(self, v: i32) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(ProtectionStorageMasks(
                    u32::try_from(v).map_err(de::Error::custom)?,
                ))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(ProtectionStorageMasks(
                    u32::try_from(v).map_err(de::Error::custom)?,
                ))
            }

            // used by the direct JSON representation
            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(ProtectionStorageMasks(
                    u32::try_from(v).map_err(de::Error::custom)?,
                ))
            }
        }
        deserializer.deserialize_any(ProtectionStorageMasksVisitor)
    }
}

/// `UniqueIdentifierEnumeration` lists special identifier reference values.
#[kmip_enum]
pub enum UniqueIdentifierEnumeration {
    IDPlaceholder = 0x0000_0001,
    Certify = 0x0000_0002,
    Create = 0x0000_0003,
    CreateKeyPair = 0x0000_0004,
    CreateKeyPairPrivateKey = 0x0000_0005,
    CreateKeyPairPublicKey = 0x0000_0006,
    CreateSplitKey = 0x0000_0007,
    DeriveKey = 0x0000_0008,
    Import = 0x0000_0009,
    JoinSplitKey = 0x0000_000A,
    Locate = 0x0000_000B,
    Register = 0x0000_000C,
    Rekey = 0x0000_000D,
    Recertify = 0x0000_000E,
    RekeyKeyPair = 0x0000_000F,
    RekeyKeyPairPrivateKey = 0x0000_0010,
    RekeyKeyPairPublicKey = 0x0000_0011,
    // Extensions 8XXXXXXX
}

/// A vendor specific Attribute is a structure used for sending and receiving
/// a Managed Object attribute. The Vendor Identification
/// and Attribute Name are text-strings that are used to identify the attribute.
/// The Attribute Value is either a primitive data type or structured object,
/// depending on the attribute.
/// Vendor identification values "x" and "y" are reserved for KMIP v2.0 and
/// later implementations referencing KMIP v1.x Custom Attributes.
///
/// Vendor Attributes created by the client with Vendor Identification "x"
/// are not created (provided during object creation), set, added, adjusted,
/// modified or deleted by the server.
///
/// Vendor Attributes created by the server with Vendor Identification "y"
/// are not created (provided during object creation), set, added, adjusted,
/// modified or deleted by the client.
#[derive(Serialize, Deserialize, Clone, Eq, PartialEq, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct VendorAttribute {
    /// Text String (with usage limited to alphanumeric, underscore and period –
    /// i.e. [A-Za-z0-9_.])
    pub vendor_identification: String,
    pub attribute_name: String,
    pub attribute_value: VendorAttributeValue,
}

impl fmt::Display for VendorAttribute {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "VendorAttribute {{ vendor_identification: {}, attribute_name: {}, attribute_value: \
             {} }}",
            self.vendor_identification, self.attribute_name, self.attribute_value
        )
    }
}

/// The value of a Vendor Attribute
/// Any data type or structure.
/// If a structure, only TTLV is supported.
///
/// The reason to use adjacently tagged enum is to allow for JSON serialization
/// without losing the type information for `ByteString`, `DateTime` and `BigInteger`
/// which all serialize to arrays in JSON, making deserialization impossible without
/// type indication.
/// The same is true for `Integer` and `LongInteger` which serialize to numbers in JSON.
///
/// The serialization and deserialization to TTLV of this adjacently tagged enum
/// involves special treatment in the KMIP serializer and deserializer.
/// In particular, the name of the variants must match the `TTLValue` variant names EXACTLY.
#[derive(Serialize, Deserialize, Clone, Eq, PartialEq, Debug)]
#[serde(tag = "_t", content = "_c")]
pub enum VendorAttributeValue {
    TextString(String),
    Integer(i32),
    LongInteger(i64),
    BigInteger(num_bigint_dig::BigInt),
    ByteString(Vec<u8>),
    Boolean(bool),
    DateTime(time::OffsetDateTime),
    Interval(u32),
    DateTimeExtended(i128),
    // no support for structure which is complex and does not bring much
}

impl fmt::Display for VendorAttributeValue {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::TextString(s) => write!(f, "{s}"),
            Self::Integer(i) => write!(f, "{i}"),
            Self::LongInteger(i) => write!(f, "{i}"),
            Self::BigInteger(i) => write!(f, "{i}"),
            Self::ByteString(b) => write!(f, "{}", hex::encode(b)),
            Self::Boolean(b) => write!(f, "{b}"),
            Self::DateTime(dt) => write!(f, "{dt}"),
            Self::Interval(i) => write!(f, "{i}"),
            Self::DateTimeExtended(dt) => write!(f, "{dt}"),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Eq, PartialEq, Debug)]
#[serde(untagged)]
pub enum LinkedObjectIdentifier {
    /// Unique Identifier of a Managed Object.
    TextString(String),
    /// Unique Identifier Enumeration
    Enumeration(UniqueIdentifierEnumeration),
    /// Zero based nth Unique Identifier in the response. If
    /// negative the count is backwards from the beginning
    /// of the current operation's batch item.
    Index(i64),
}

impl fmt::Display for LinkedObjectIdentifier {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::TextString(s) => write!(f, "{s}"),
            Self::Enumeration(e) => write!(f, "{e}"),
            Self::Index(i) => write!(f, "{i}"),
        }
    }
}

impl From<UniqueIdentifier> for LinkedObjectIdentifier {
    fn from(value: UniqueIdentifier) -> Self {
        match value {
            UniqueIdentifier::TextString(s) => Self::TextString(s),
            UniqueIdentifier::Enumeration(e) => Self::Enumeration(e),
            UniqueIdentifier::Integer(i) => Self::Index(i64::from(i)),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Eq, PartialEq, Hash, Debug)]
#[serde(untagged)]
pub enum UniqueIdentifier {
    TextString(String),
    Enumeration(UniqueIdentifierEnumeration),
    Integer(i32),
}

impl fmt::Display for UniqueIdentifier {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::TextString(s) => write!(f, "{s}"),
            Self::Enumeration(e) => write!(f, "{e}"),
            Self::Integer(i) => write!(f, "{i}"),
        }
    }
}

impl Default for UniqueIdentifier {
    fn default() -> Self {
        Self::TextString(uuid::Uuid::new_v4().to_string())
    }
}

impl From<&UniqueIdentifier> for String {
    fn from(value: &UniqueIdentifier) -> Self {
        value.to_string()
    }
}

impl From<&str> for UniqueIdentifier {
    fn from(value: &str) -> Self {
        Self::TextString(value.to_owned())
    }
}

impl UniqueIdentifier {
    /// Returns the value as a string if it is a `TextString`
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::TextString(s) => Some(s),
            _ => None,
        }
    }
}

impl TryFrom<LinkedObjectIdentifier> for UniqueIdentifier {
    type Error = KmipError;

    fn try_from(value: LinkedObjectIdentifier) -> Result<Self, Self::Error> {
        Ok(match value {
            LinkedObjectIdentifier::TextString(s) => Self::TextString(s),
            LinkedObjectIdentifier::Enumeration(e) => Self::Enumeration(e),
            LinkedObjectIdentifier::Index(i) => {
                let v = i32::try_from(i).map_err(|_e| {
                    KmipError::Default("linked object index out of i32 range".into())
                })?;
                Self::Integer(v)
            }
        })
    }
}

#[derive(Serialize, Deserialize, Clone, Eq, PartialEq, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct MacSignatureKeyInformation {
    pub unique_identifier: UniqueIdentifier,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cryptographic_parameters: Option<CryptographicParameters>,
}

impl fmt::Display for MacSignatureKeyInformation {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MacSignatureKeyInformation(id: {}, params: {})",
            self.unique_identifier,
            self.cryptographic_parameters
                .as_ref()
                .map_or_else(|| "None".to_owned(), ToString::to_string)
        )
    }
}

/// The Certificate Attributes are the various items included in a certificate.
/// The following list is based on RFC2253.
#[derive(Serialize, Deserialize, Clone, Eq, PartialEq, Default, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct CertificateAttributes {
    #[serde(rename = "CertificateSubjectCn", alias = "CertificateSubjectCN")]
    pub certificate_subject_cn: String,
    pub certificate_subject_o: String,
    #[serde(rename = "CertificateSubjectOu", alias = "CertificateSubjectOU")]
    pub certificate_subject_ou: String,
    pub certificate_subject_email: String,
    pub certificate_subject_c: String,
    #[serde(rename = "CertificateSubjectSt", alias = "CertificateSubjectST")]
    pub certificate_subject_st: String,
    pub certificate_subject_l: String,
    #[serde(rename = "CertificateSubjectUid", alias = "CertificateSubjectUID")]
    pub certificate_subject_uid: String,
    pub certificate_subject_serial_number: String,
    pub certificate_subject_title: String,
    #[serde(rename = "CertificateSubjectDc", alias = "CertificateSubjectDC")]
    pub certificate_subject_dc: String,
    #[serde(
        rename = "CertificateSubjectDnQualifier",
        alias = "CertificateSubjectDNQualifier"
    )]
    pub certificate_subject_dn_qualifier: String,
    #[serde(rename = "CertificateIssuerCn", alias = "CertificateIssuerCN")]
    pub certificate_issuer_cn: String,
    pub certificate_issuer_o: String,
    #[serde(rename = "CertificateIssuerOu", alias = "CertificateIssuerOU")]
    pub certificate_issuer_ou: String,
    pub certificate_issuer_email: String,
    pub certificate_issuer_c: String,
    #[serde(rename = "CertificateIssuerSt", alias = "CertificateIssuerST")]
    pub certificate_issuer_st: String,
    pub certificate_issuer_l: String,
    #[serde(rename = "CertificateIssuerUid", alias = "CertificateIssuerUID")]
    pub certificate_issuer_uid: String,
    pub certificate_issuer_serial_number: String,
    pub certificate_issuer_title: String,
    #[serde(rename = "CertificateIssuerDc", alias = "CertificateIssuerDC")]
    pub certificate_issuer_dc: String,
    #[serde(
        rename = "CertificateIssuerDnQualifier",
        alias = "CertificateIssuerDNQualifier"
    )]
    pub certificate_issuer_dn_qualifier: String,
}

impl fmt::Display for CertificateAttributes {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CertificateAttributes {{ CN: {}, O: {}, OU: {}, Email: {}, C: {}, ST: {}, L: {}, \
             UID: {}, Serial Number: {}, Title: {}, DC: {}, DN Qualifier: {} }}",
            self.certificate_subject_cn,
            self.certificate_subject_o,
            self.certificate_subject_ou,
            self.certificate_subject_email,
            self.certificate_subject_c,
            self.certificate_subject_st,
            self.certificate_subject_l,
            self.certificate_subject_uid,
            self.certificate_subject_serial_number,
            self.certificate_subject_title,
            self.certificate_subject_dc,
            self.certificate_subject_dn_qualifier
        )
    }
}

impl CertificateAttributes {
    pub fn parse_subject_line(subject_line: &str) -> Result<Self, KmipError> {
        let mut certificate_attributes = Self::default();

        for component in subject_line.split(',') {
            let mut parts = component.splitn(2, '=');
            let key = parts
                .next()
                .ok_or_else(|| {
                    KmipError::Default(
                        "Missing x509 certificate `subject name` identifier".to_owned(),
                    )
                })?
                .trim();
            let value = parts
                .next()
                .ok_or_else(|| {
                    KmipError::Default(format!(
                        "Missing or invalid x509 certificate `subject name` value for identifier \
                         {key}"
                    ))
                })?
                .trim();
            match key {
                "CN" => value.clone_into(&mut certificate_attributes.certificate_subject_cn),
                "O" => value.clone_into(&mut certificate_attributes.certificate_subject_o),
                "OU" => value.clone_into(&mut certificate_attributes.certificate_subject_ou),
                "emailAddress" => {
                    value.clone_into(&mut certificate_attributes.certificate_subject_email);
                }
                "C" => value.clone_into(&mut certificate_attributes.certificate_subject_c),
                "ST" => value.clone_into(&mut certificate_attributes.certificate_subject_st),
                "L" => value.clone_into(&mut certificate_attributes.certificate_subject_l),
                "UID" => value.clone_into(&mut certificate_attributes.certificate_subject_uid),
                "Serial Number" => {
                    value.clone_into(&mut certificate_attributes.certificate_subject_serial_number);
                }
                "Title" => value.clone_into(&mut certificate_attributes.certificate_subject_title),
                "DC" => value.clone_into(&mut certificate_attributes.certificate_subject_dc),
                "DN Qualifier" => {
                    value.clone_into(&mut certificate_attributes.certificate_subject_dn_qualifier);
                }
                _ => {
                    return Err(KmipError::Default(format!(
                        "Invalid subject line identifier: {key}"
                    )));
                }
            }
        }
        Ok(certificate_attributes)
    }
}

/// Indicates the method used to wrap the Key Value.
#[kmip_enum]
#[derive(Default)]
pub enum WrappingMethod {
    #[default]
    Encrypt = 0x0000_0001,
    MACSign = 0x0000_0002,
    EncryptThenMACSign = 0x0000_0003,
    MACSignThenEncrypt = 0x0000_0004,
    TR31 = 0x0000_0005,
}

/// Contains the Unique Identifier value of the encryption key and
/// associated cryptographic parameters.
#[derive(Serialize, Deserialize, Clone, Eq, PartialEq, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct EncryptionKeyInformation {
    pub unique_identifier: UniqueIdentifier,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cryptographic_parameters: Option<CryptographicParameters>,
}

impl fmt::Display for EncryptionKeyInformation {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "EncryptionKeyInformation(id: {}, params: {})",
            self.unique_identifier,
            self.cryptographic_parameters
                .as_ref()
                .map_or_else(|| "None".to_owned(), ToString::to_string)
        )
    }
}

#[kmip_enum]
pub enum EncodingOption {
    /// the wrapped-encoded value of the Byte String Key Material field in
    /// the Key Value structure
    NoEncoding = 0x0000_0001,
    /// the wrapped TTLV-encoded Key Value structure
    TTLVEncoding = 0x0000_0002,
}

/// Indicates whether validation was successful, failed indicating the
/// Managed Cryptographic Object is
/// invalid, or unknown.
#[kmip_enum]
pub enum ValidityIndicator {
    Valid = 0x0000_0001,
    Invalid = 0x0000_0002,
    Unknown = 0x0000_0003,
}

impl ValidityIndicator {
    #[must_use]
    pub const fn and(&self, vi: Self) -> Self {
        match (self, vi) {
            (Self::Valid, Self::Valid) => Self::Valid,
            (Self::Invalid, _) | (_, Self::Invalid) => Self::Invalid,
            _ => Self::Unknown,
        }
    }

    #[must_use]
    pub const fn from_bool(b: bool) -> Self {
        if b { Self::Valid } else { Self::Invalid }
    }
}

/// `NameType` enumeration defines the type of name used to identify managed objects
#[kmip_enum]
pub enum NameType {
    UninterpretedTextString = 0x1,
    URI = 0x2,
}

#[cfg(test)]
mod tests {
    #[test]
    fn ticket_debug_hides_the_value() {
        let ticket = Ticket {
            ticket_type: TicketType::Login,
            ticket_value: vec![0xAB, 0xCD, 0xEF],
        };
        let shown = format!("{ticket:?}");
        assert!(shown.contains("<3 bytes>"));
        assert!(!shown.to_lowercase().contains("ab") && !shown.contains("171"));
    }

    use super::{
        AttestationType, Credential, CredentialType, CredentialValue, HashingAlgorithm, Nonce,
        Ticket, TicketType,
    };

    fn one_of_each() -> Vec<(CredentialValue, CredentialType, u32)> {
        vec![
            (
                CredentialValue::UsernameAndPassword {
                    username: "u".to_owned(),
                    password: Some("p".to_owned()),
                },
                CredentialType::UsernameAndPassword,
                0x1,
            ),
            (
                CredentialValue::Device {
                    device_serial_number: Some("sn".to_owned()),
                    password: None,
                    device_identifier: None,
                    network_identifier: None,
                    machine_identifier: None,
                    media_identifier: None,
                },
                CredentialType::Device,
                0x2,
            ),
            (
                CredentialValue::Attestation {
                    nonce: Nonce {
                        nonce_id: vec![1],
                        nonce_value: vec![2],
                    },
                    attestation_type: AttestationType::TPM_Quote,
                    attestation_measurement: None,
                    attestation_assertion: None,
                },
                CredentialType::Attestation,
                0x3,
            ),
            (
                CredentialValue::OneTimePassword {
                    username: "u".to_owned(),
                    password: None,
                    one_time_password: "123456".to_owned(),
                },
                CredentialType::OneTimePassword,
                0x4,
            ),
            (
                CredentialValue::HashedPassword {
                    username: "u".to_owned(),
                    timestamp: 1,
                    hashing_algorithm: Some(HashingAlgorithm::SHA256),
                    hashed_password: vec![0xab],
                },
                CredentialType::HashedPassword,
                0x5,
            ),
            (
                CredentialValue::Ticket {
                    ticket: Ticket {
                        ticket_type: TicketType::Login,
                        ticket_value: vec![9],
                    },
                },
                CredentialType::Ticket,
                0x6,
            ),
        ]
    }

    /// Every credential value maps to the `CredentialType` of the same KMIP
    /// enumeration value (0x1..=0x6), as mandated by the KMIP Credential structure.
    #[test]
    fn credential_type_matches_kmip_enumeration_values() {
        for (value, expected, numeric) in one_of_each() {
            assert_eq!(value.credential_type(), expected);
            assert_eq!(CredentialType::from_repr(numeric), Some(expected));
        }
    }

    /// A `Credential` serialized to JSON and read back keeps the type implied by
    /// its value, i.e. `credential_type()` stays consistent across a round trip.
    #[test]
    fn credential_type_survives_serde_roundtrip() {
        for (value, expected, _) in one_of_each() {
            let credential = Credential {
                credential_type: expected,
                credential_value: value,
            };
            let json = serde_json::to_string(&credential).unwrap_or_default();
            let back: Option<Credential> = serde_json::from_str(&json).ok();
            assert_eq!(
                back.as_ref().map(|c| c.credential_value.credential_type()),
                Some(expected),
                "round trip failed for {expected:?}: {json}"
            );
            assert_eq!(back, Some(credential));
        }
    }

    /// The Hashed Password Timestamp is a Date Time Extended (KMIP 2.1 Table 415), and the
    /// Vendor Extension of a Message Extension is a Structure (Table 418) whose vendor tags
    /// (`0x54xxxx`) decode from the binary wire.
    #[test]
    fn hashed_password_and_vendor_extension_wire_types() {
        use crate::{
            kmip_0::kmip_types::{MessageExtension, VendorExtension},
            ttlv::{KmipFlavor, TTLV, TTLValue, from_ttlv, to_ttlv},
        };

        fn find<'a>(ttlv: &'a TTLV, tag: &str) -> Option<&'a TTLV> {
            if ttlv.tag == tag {
                return Some(ttlv);
            }
            match &ttlv.value {
                TTLValue::Structure(children) => children.iter().find_map(|c| find(c, tag)),
                _ => None,
            }
        }

        let credential = Credential {
            credential_type: CredentialType::HashedPassword,
            credential_value: CredentialValue::HashedPassword {
                username: "u".to_owned(),
                timestamp: 1_700_000_000_000_000,
                hashing_algorithm: None,
                hashed_password: vec![1],
            },
        };
        let ttlv = to_ttlv(&credential).ok();
        assert_eq!(
            ttlv.as_ref()
                .and_then(|t| find(t, "TimeStamp"))
                .map(|t| &t.value),
            Some(&TTLValue::DateTimeExtended(1_700_000_000_000_000))
        );
        let decoded: Option<Credential> = ttlv
            .and_then(|t| t.to_bytes(KmipFlavor::Kmip2).ok())
            .and_then(|b| TTLV::from_bytes(&b, KmipFlavor::Kmip2).ok())
            .and_then(|t| from_ttlv(&t).ok());
        assert_eq!(decoded, Some(credential));

        let extension = TTLV {
            tag: "MessageExtension".into(),
            value: TTLValue::Structure(vec![
                TTLV {
                    tag: "VendorIdentification".into(),
                    value: TTLValue::TextString("acme".to_owned()),
                },
                TTLV {
                    tag: "CriticalityIndicator".into(),
                    value: TTLValue::Boolean(true),
                },
                TTLV {
                    tag: "VendorExtension".into(),
                    value: TTLValue::Structure(vec![TTLV {
                        tag: "0x540A0B".into(),
                        value: TTLValue::Integer(7),
                    }]),
                },
            ]),
        };
        let decoded = extension
            .to_bytes(KmipFlavor::Kmip2)
            .ok()
            .and_then(|b| TTLV::from_bytes(&b, KmipFlavor::Kmip2).ok());
        assert_eq!(decoded.as_ref(), Some(&extension));
        let extension: Option<MessageExtension> = decoded.and_then(|t| from_ttlv(&t).ok());
        assert_eq!(
            extension,
            Some(MessageExtension {
                vendor_identification: "acme".to_owned(),
                criticality_indicator: true,
                vendor_extension: VendorExtension {},
            })
        );
    }

    /// An undefined enumeration value fails with the `UNKNOWN_ENUMERATION` text that servers
    /// map to the `Unknown Enumeration` result reason.
    #[test]
    fn unknown_enumeration_value_error_is_marked() {
        use crate::{
            kmip_0::kmip_types::State,
            ttlv::{KmipEnumerationVariant, TTLV, TTLValue, UNKNOWN_ENUMERATION, from_ttlv},
        };
        let ttlv = TTLV {
            tag: "State".into(),
            value: TTLValue::Enumeration(KmipEnumerationVariant {
                value: 0x99,
                name: "".into(),
            }),
        };
        assert!(matches!(
            from_ttlv::<State>(&ttlv),
            Err(e) if e.to_string().contains(UNKNOWN_ENUMERATION)
        ));
    }
}
