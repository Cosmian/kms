use std::fmt::{self, Display, Formatter};

use cosmian_logger::trace;
use serde::{Deserialize, Serialize};
use strum::Display;
use time::{Duration, OffsetDateTime};

use super::kmip_types::{Digest, UsageLimits, VendorAttributeValue};
use crate::{
    KmipError,
    kmip_0::kmip_types::{
        AlternativeName, ApplicationSpecificInformation, CertificateType, CryptographicUsageMask,
        ErrorReason, KeyValueLocation, RevocationReason, State, X509CertificateIdentifier,
    },
    kmip_2_1::{
        kmip_objects::ObjectType,
        kmip_types::{
            CertificateAttributes, CryptographicAlgorithm, CryptographicDomainParameters,
            CryptographicParameters, DigitalSignatureAlgorithm, KeyFormatType, Link, LinkType,
            LinkedObjectIdentifier, Name, NistKeyType, ObjectGroupMember, OpaqueDataType,
            ProtectionLevel, ProtectionStorageMasks, RandomNumberGenerator, RotateName, Tag,
            UniqueIdentifier, VENDOR_ATTR_AAD, VendorAttribute, X509CertificateIssuer,
            X509CertificateSubject,
        },
    },
    time_utils::{creation_time, time_normalize},
    ttlv::Interval,
};

/// The following subsections describe the attributes that are associated with
/// Managed Objects. Attributes that an object MAY have multiple instances of
/// are referred to as multi-instance attributes. All instances of an attribute
/// SHOULD have a different value. Similarly, attributes which an object SHALL
/// only have at most one instance of are referred to as single-instance
/// attributes. Attributes are able to be obtained by a client from the server
/// using the Get Attribute operation. Some attributes are able to be set by the
/// Add Attribute operation or updated by the Modify Attribute operation, and
/// some are able to be deleted by the Delete Attribute operation if they no
/// longer apply to the Managed Object. Read-only attributes are attributes that
/// SHALL NOT be modified by either server or client, and that SHALL NOT be
/// deleted by a client.
/// When attributes are returned by the server (e.g., via a Get Attributes
/// operation), the attribute value returned SHALL NOT differ for different
/// clients unless specifically noted against each attribute. The first table in
/// each subsection contains the attribute name in the first row. This name is
/// the canonical name used when managing attributes using the Get Attributes,
/// Get Attribute List, Add Attribute, Modify Attribute, and Delete Attribute
/// operations. A server SHALL NOT delete attributes without receiving a request
/// from a client until the object is destroyed. After an object is destroyed,
/// the server MAY retain all, some or none of the object attributes,
/// depending on the object type and server policy.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Default, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct Attributes {
    /// The Activation Date attribute contains the date and time when the
    /// Managed Object MAY begin to be used. This time corresponds to state
    /// transition. The object SHALL NOT be used for any cryptographic
    /// purpose before the Activation Date has been reached. Once the state
    /// transition from Pre-Active has occurred, then this attribute SHALL
    /// NOT be changed or deleted before the object is destroyed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub activation_date: Option<OffsetDateTime>, // epoch millis

    /// The Alternative Name attribute is a variable length text string that is associated
    /// with the unique identifier of the object. It may be used as an alternative name to
    /// identify the object, instead of using its unique identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alternative_name: Option<AlternativeName>,

    /// The Always Sensitive attribute is a Boolean that indicates whether the key material
    /// of a Symmetric Key, Private Key, or Secret Data object has always been considered
    /// sensitive. This attribute SHOULD only be used for Managed Objects with the Sensitive
    /// attribute set to True.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub always_sensitive: Option<bool>,

    /// The Application Specific Information attribute is a structure used to store data specific
    /// to the application(s) using the Managed Object. It consists of the following fields:
    /// - Application Namespace - Text String
    /// - Application Data - Text String
    ///
    /// Multiple instances are permitted (KMIP 2.1 §4.4). JSON keeps a single instance as an
    /// object, as earlier releases stored it, and writes an array only for several instances.
    #[serde(
        skip_serializing_if = "is_none_or_empty",
        default,
        deserialize_with = "deserialize_one_or_many",
        serialize_with = "serialize_one_or_many"
    )]
    pub application_specific_information: Option<Vec<ApplicationSpecificInformation>>,

    /// The Archive Date attribute contains the date and time when the Managed Object was
    /// transferred to the Archive state in the Object States table.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archive_date: Option<OffsetDateTime>,

    /// The Attribute Index attribute is used to identify distinct instances of multi-instance attributes.
    /// The combination of the attribute name and the Attribute Index SHALL be unique
    /// within an instance of a managed object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attribute_index: Option<i32>,

    /// The Certificate Attributes are the various items included in a certificate.
    /// The following list is based on RFC2253.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_attributes: Option<Box<CertificateAttributes>>,

    /// The Certificate Type attribute is a type of certificate (e.g., X.509).
    /// The Certificate Type value SHALL be set by the server when the certificate
    /// is created or registered and then SHALL NOT be changed or deleted
    /// before the object is destroyed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_type: Option<CertificateType>,

    /// The Certificate Length attribute is the length in bytes of the Certificate object.
    /// The Certificate Length SHALL be set by the server when the object is created or registered,
    /// and then SHALL NOT be changed or deleted before the object is destroyed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_length: Option<i32>,

    /// Certificate Subject CN (KMIP 2.1 §4.6), set from the certificate.
    #[serde(
        rename = "CertificateSubjectCN",
        skip_serializing_if = "Option::is_none"
    )]
    pub certificate_subject_cn: Option<String>,

    /// Certificate Subject O (KMIP 2.1 §4.6), set from the certificate.
    #[serde(
        rename = "CertificateSubjectO",
        skip_serializing_if = "Option::is_none"
    )]
    pub certificate_subject_o: Option<String>,

    /// Certificate Subject OU (KMIP 2.1 §4.6), set from the certificate.
    #[serde(
        rename = "CertificateSubjectOU",
        skip_serializing_if = "Option::is_none"
    )]
    pub certificate_subject_ou: Option<String>,

    /// Certificate Subject Email (KMIP 2.1 §4.6), set from the certificate.
    #[serde(
        rename = "CertificateSubjectEmail",
        skip_serializing_if = "Option::is_none"
    )]
    pub certificate_subject_email: Option<String>,

    /// Certificate Subject C (KMIP 2.1 §4.6), set from the certificate.
    #[serde(
        rename = "CertificateSubjectC",
        skip_serializing_if = "Option::is_none"
    )]
    pub certificate_subject_c: Option<String>,

    /// Certificate Subject ST (KMIP 2.1 §4.6), set from the certificate.
    #[serde(
        rename = "CertificateSubjectST",
        skip_serializing_if = "Option::is_none"
    )]
    pub certificate_subject_st: Option<String>,

    /// Certificate Subject L (KMIP 2.1 §4.6), set from the certificate.
    #[serde(
        rename = "CertificateSubjectL",
        skip_serializing_if = "Option::is_none"
    )]
    pub certificate_subject_l: Option<String>,

    /// Certificate Subject UID (KMIP 2.1 §4.6), set from the certificate.
    #[serde(
        rename = "CertificateSubjectUID",
        skip_serializing_if = "Option::is_none"
    )]
    pub certificate_subject_uid: Option<String>,

    /// Certificate Subject Serial Number (KMIP 2.1 §4.6), set from the certificate.
    #[serde(
        rename = "CertificateSubjectSerialNumber",
        skip_serializing_if = "Option::is_none"
    )]
    pub certificate_subject_serial_number: Option<String>,

    /// Certificate Subject Title (KMIP 2.1 §4.6), set from the certificate.
    #[serde(
        rename = "CertificateSubjectTitle",
        skip_serializing_if = "Option::is_none"
    )]
    pub certificate_subject_title: Option<String>,

    /// Certificate Subject DC (KMIP 2.1 §4.6), set from the certificate.
    #[serde(
        rename = "CertificateSubjectDC",
        skip_serializing_if = "Option::is_none"
    )]
    pub certificate_subject_dc: Option<String>,

    /// Certificate Subject DN Qualifier (KMIP 2.1 §4.6), set from the certificate.
    #[serde(
        rename = "CertificateSubjectDNQualifier",
        skip_serializing_if = "Option::is_none"
    )]
    pub certificate_subject_dn_qualifier: Option<String>,

    /// Certificate Issuer CN (KMIP 2.1 §4.6), set from the certificate.
    #[serde(
        rename = "CertificateIssuerCN",
        skip_serializing_if = "Option::is_none"
    )]
    pub certificate_issuer_cn: Option<String>,

    /// Certificate Issuer O (KMIP 2.1 §4.6), set from the certificate.
    #[serde(rename = "CertificateIssuerO", skip_serializing_if = "Option::is_none")]
    pub certificate_issuer_o: Option<String>,

    /// Certificate Issuer OU (KMIP 2.1 §4.6), set from the certificate.
    #[serde(
        rename = "CertificateIssuerOU",
        skip_serializing_if = "Option::is_none"
    )]
    pub certificate_issuer_ou: Option<String>,

    /// Certificate Issuer Email (KMIP 2.1 §4.6), set from the certificate.
    #[serde(
        rename = "CertificateIssuerEmail",
        skip_serializing_if = "Option::is_none"
    )]
    pub certificate_issuer_email: Option<String>,

    /// Certificate Issuer C (KMIP 2.1 §4.6), set from the certificate.
    #[serde(rename = "CertificateIssuerC", skip_serializing_if = "Option::is_none")]
    pub certificate_issuer_c: Option<String>,

    /// Certificate Issuer ST (KMIP 2.1 §4.6), set from the certificate.
    #[serde(
        rename = "CertificateIssuerST",
        skip_serializing_if = "Option::is_none"
    )]
    pub certificate_issuer_st: Option<String>,

    /// Certificate Issuer L (KMIP 2.1 §4.6), set from the certificate.
    #[serde(rename = "CertificateIssuerL", skip_serializing_if = "Option::is_none")]
    pub certificate_issuer_l: Option<String>,

    /// Certificate Issuer UID (KMIP 2.1 §4.6), set from the certificate.
    #[serde(
        rename = "CertificateIssuerUID",
        skip_serializing_if = "Option::is_none"
    )]
    pub certificate_issuer_uid: Option<String>,

    /// Certificate Issuer Serial Number (KMIP 2.1 §4.6), set from the certificate.
    #[serde(
        rename = "CertificateIssuerSerialNumber",
        skip_serializing_if = "Option::is_none"
    )]
    pub certificate_issuer_serial_number: Option<String>,

    /// Certificate Issuer Title (KMIP 2.1 §4.6), set from the certificate.
    #[serde(
        rename = "CertificateIssuerTitle",
        skip_serializing_if = "Option::is_none"
    )]
    pub certificate_issuer_title: Option<String>,

    /// Certificate Issuer DC (KMIP 2.1 §4.6), set from the certificate.
    #[serde(
        rename = "CertificateIssuerDC",
        skip_serializing_if = "Option::is_none"
    )]
    pub certificate_issuer_dc: Option<String>,

    /// Certificate Issuer DN Qualifier (KMIP 2.1 §4.6), set from the certificate.
    #[serde(
        rename = "CertificateIssuerDNQualifier",
        skip_serializing_if = "Option::is_none"
    )]
    pub certificate_issuer_dn_qualifier: Option<String>,

    /// The Comment attribute is a text string that MAY be used to provide additional
    /// information about the object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,

    /// The Compromise Date attribute contains the date and time when the Managed Object
    /// entered the Compromised state in the Object States table.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compromise_date: Option<OffsetDateTime>,

    /// The Compromise Occurrence Date attribute contains the date and time when the
    /// Managed Object was first believed to be compromised.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compromise_occurrence_date: Option<OffsetDateTime>,

    /// The Contact Information attribute is a text string that MAY be used to identify
    /// or provide information about the Contact for the Managed Object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contact_information: Option<String>,

    /// The Critical attribute is a Boolean value that indicates whether the Cryptographic
    /// Usage Mask attribute should be always provided for the object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub critical: Option<bool>,

    /// The Cryptographic Algorithm of an object. The Cryptographic Algorithm of
    /// a Certificate object identifies the algorithm for the public key
    /// contained within the Certificate. The digital signature algorithm used
    /// to sign the Certificate is identified in the Digital Signature
    /// Algorithm attribute. This attribute SHALL be set by the server when
    /// the object is created or registered and then SHALL NOT be changed or
    /// deleted before the object is destroyed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cryptographic_algorithm: Option<CryptographicAlgorithm>,

    /// The Cryptographic Domain Parameters attribute is a structure that
    /// contains fields that MAY need to be specified in the Create Key Pair
    /// Request Payload. Specific fields MAY only pertain to certain types
    /// of Managed Cryptographic Objects. The domain parameter Q-length
    /// corresponds to the bit length of parameter Q (refer to
    /// [RFC7778](https://www.rfc-editor.org/rfc/rfc7778.txt),
    /// [SEC2](https://www.secg.org/sec2-v2.pdf) and
    /// [SP800-56A](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-56Ar3.pdf)).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cryptographic_domain_parameters: Option<CryptographicDomainParameters>,

    /// For keys, Cryptographic Length is the length in bits of the clear-text
    /// cryptographic key material of the Managed Cryptographic Object. For
    /// certificates, Cryptographic Length is the length in bits of the public
    /// key contained within the Certificate. This attribute SHALL be set by the
    /// server when the object is created or registered, and then SHALL NOT
    /// be changed or deleted before the object is destroyed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cryptographic_length: Option<i32>,

    /// See `CryptographicParameters`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cryptographic_parameters: Option<CryptographicParameters>,

    /// The Cryptographic Usage Mask attribute defines the cryptographic usage
    /// of a key. This is a bit mask that indicates to the client which
    /// cryptographic functions MAY be performed using the key, and which ones
    /// SHALL NOT be performed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cryptographic_usage_mask: Option<CryptographicUsageMask>,

    /// The Deactivation Date attribute contains the date and time when the
    /// Managed Object SHALL NOT be used for any purpose, except for deletion,
    /// destruction, or re-activation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deactivation_date: Option<OffsetDateTime>,

    /// The Description attribute is a string containing a description of the object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,

    /// The Destroy Date attribute contains the date and time when the Managed Object
    /// was destroyed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destroy_date: Option<OffsetDateTime>,

    /// The Digest attribute is a structure that contains the digest value of the key
    /// or secret data (i.e., digest of the Key Material),
    /// certificate (i.e., digest of the Certificate Value),
    /// or opaque object (i.e., digest of the Opaque Data Value)
    /// Multiple instances are permitted (one per hashing algorithm / key format type).
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "deserialize_one_or_many"
    )]
    pub digest: Option<Vec<Digest>>,

    /// The Digital Signature Algorithm attribute specifies the digital signature algorithm
    /// that is used with the signing key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digital_signature_algorithm: Option<DigitalSignatureAlgorithm>,

    /// The Extractable attribute is a Boolean that indicates whether the Managed Object
    /// may be extracted from the cryptographic device on which it is stored.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extractable: Option<bool>,

    /// The Fresh attribute indicates if the key value has remained unchanged
    /// since its initial generation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fresh: Option<bool>,

    /// The Initial Date attribute contains the date and time when the Managed Object
    /// was first created or registered at the server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initial_date: Option<OffsetDateTime>,

    /// 4.26 The Key Format Type attribute is a required attribute of a
    /// Cryptographic Object. It is set by the server, but a particular Key
    /// Format Type MAY be requested by the client if the cryptographic material
    /// is produced by the server (i.e., Create, Create Key Pair, Create
    /// Split Key, Re-key, Re-key Key Pair, Derive Key) on the
    /// client's behalf. The server SHALL comply with the client's requested
    /// format or SHALL fail the request. When the server calculates a
    /// Digest for the object, it SHALL compute the digest on the data in the
    /// assigned Key Format Type, as well as a digest in the default KMIP Key
    /// Format Type for that type of key and the algorithm requested (if a
    /// non-default value is specified).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_format_type: Option<KeyFormatType>,

    /// The Key Value Location attribute indicates where the Key Value absent from the
    /// Key Block of a registered object is held.
    // shortcut: one instance kept although the spec permits several; upgrade to a Vec when a
    // client needs more than one location.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_value_location: Option<KeyValueLocation>,

    /// The Key Value Present attribute is a Boolean that indicates whether a key value
    /// is present in the key block.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_value_present: Option<bool>,

    /// The Last Change Date attribute contains the date and time of the last change
    /// to the Managed Object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_change_date: Option<OffsetDateTime>,

    /// The Lease Time attribute is the length of time in seconds that the object MAY
    /// be retained by the client. Encoded as the TTLV `Interval` primitive
    /// (KMIP 2.1 §4.29 Table 88), not as `Integer`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_time: Option<Interval>,

    /// The Link attribute is a structure used to create a link from one Managed
    /// Cryptographic Object to another, closely related target Managed
    /// Cryptographic Object. The link has a type, and the allowed types differ,
    /// depending on the Object Type of the Managed Cryptographic Object, as
    /// listed below. The Linked Object Identifier identifies the target
    /// Managed Cryptographic Object by its Unique Identifier. The link contains
    /// information about the association between the Managed Objects (e.g., the
    /// private key corresponding to a public key; the parent certificate
    /// for a certificate in a chain; or for a derived symmetric key, the base
    /// key from which it was derived).
    /// The Link attribute SHOULD be present for private keys and public keys
    /// for which a certificate chain is stored by the server, and for
    /// certificates in a certificate chain. Note that it is possible for a
    /// Managed Object to have multiple instances of the Link attribute (e.g., a
    /// Private Key has links to the associated certificate, as well as the
    /// associated public key; a Certificate object has links to both the
    /// public key and to the certificate of the certification authority (CA)
    /// that signed the certificate).
    /// It is also possible that a Managed Object does not have links to
    /// associated cryptographic objects. This MAY occur in cases where the
    /// associated key material is not available to the server or client (e.g.,
    /// the registration of a CA Signer certificate with a server, where the
    /// corresponding private key is held in a different manner)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link: Option<Vec<Link>>,

    /// The Name attribute is a structure used to identify and locate the object.
    /// The Name attribute MUST contain the Name Value. The Name Value member is
    /// either a Text String or Enumeration.
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<Vec<Name>>,

    /// The Never Extractable attribute is a Boolean that indicates whether the key material
    /// of a Symmetric Key, Private Key, or Secret Data object has never been extractable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub never_extractable: Option<bool>,

    /// The NIST Key Type attribute is used to identify the key type used with the
    /// NIST SP 800-56 and SP 800-108 operations.
    #[serde(rename = "NISTKeyType", alias = "NistKeyType")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nist_key_type: Option<NistKeyType>,

    /// The Object Group attribute is a Text String that MAY be used to identify a group
    /// of objects.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_group: Option<String>,

    /// The Object Group Member attribute is an enumeration that indicates how the
    /// object is a member of an object group.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_group_member: Option<ObjectGroupMember>,

    /// The Object Typeof a Managed Object (e.g., public key, private key,
    /// symmetric key, etc.) SHALL be set by the server when the object is
    /// created or registered and then SHALL NOT be changed or deleted before
    /// the object is destroyed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_type: Option<ObjectType>,

    /// The Opaque Data Type attribute is an enumeration that indicates the type of opaque
    /// data contained in the value of the opaque data attribute.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opaque_data_type: Option<OpaqueDataType>,

    /// The Original Creation Date attribute contains the date and time the object
    /// was created by the client that first created it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_creation_date: Option<OffsetDateTime>,

    /// The PKCS#12 Friendly Name attribute is a string used to identify the key
    /// material stored within a PKCS#12 object.
    #[serde(rename = "PKCS12FriendlyName", alias = "Pkcs12FriendlyName")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pkcs_12_friendly_name: Option<String>,

    /// The Process Start Date attribute is the date and time that a managed object
    /// is considered to enter the processing state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_start_date: Option<OffsetDateTime>,

    /// The Protect Stop Date attribute is the date and time that a managed object
    /// is considered to enter the protected state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protect_stop_date: Option<OffsetDateTime>,

    /// The Protection Level attribute indicates the level of protection required for a object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protection_level: Option<ProtectionLevel>,

    /// The Protection Period attribute is the length of time in seconds that the
    /// object MAY be protected.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::ttlv::interval::serialize_option_secs_lenient"
    )]
    pub protection_period: Option<i64>,

    /// The Protection Storage Mask attribute identifies a required storage protection.
    #[serde(rename = "ProtectionStorageMask", alias = "ProtectionStorageMasks")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protection_storage_masks: Option<ProtectionStorageMasks>,

    /// The Quantum Safe attribute is a Boolean that indicates whether the key is
    /// quantum safe or not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quantum_safe: Option<bool>,

    /// The Random Number Generator attribute is a structure that contains the details
    /// of the random number generation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub random_number_generator: Option<RandomNumberGenerator>,

    /// The Revocation Reason attribute is a structure used to indicate why the
    /// Managed Object was revoked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revocation_reason: Option<RevocationReason>,

    /// If set to True, specifies the Managed Object will be automatically rotated by the server
    /// using the Rotate Interval via the equivalent of the `ReKey`, `ReKeyKeyPair` or `ReCertify`
    /// operation performed by the server (KMIP 2.1 §4.48).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rotate_automatic: Option<bool>,

    /// The Rotate Date attribute specifies the date and time for the last rotation
    /// of a Managed Cryptographic Object. The Rotate Date attribute SHALL be set by
    /// the server when the Rotate operation successfully completes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rotate_date: Option<OffsetDateTime>,

    /// The Rotate Generation attribute specifies the generation of the last rotation
    /// of a Managed Cryptographic Object. The Rotate Generation attribute SHALL be set
    /// by the server when the Rotate operation successfully completes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rotate_generation: Option<i32>,

    /// The Rotate Interval attribute specifies the interval between rotations of a
    /// Managed Cryptographic Object, measured in seconds.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::ttlv::interval::serialize_option_secs_lenient"
    )]
    pub rotate_interval: Option<i64>,

    /// If set to True, specifies the Managed Object is the most recent object of the set of
    /// rotated Managed Objects. Set by the server when the object is rotated (KMIP 2.1 §4.52).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rotate_latest: Option<bool>,

    /// The Rotate Name attribute identifies a set of managed objects that have been
    /// rotated ([KMIP 2.1], Section 4.53, "Rotate Name").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rotate_name: Option<RotateName>,

    /// The Rotate Offset attribute specifies the time offset between the Creation
    /// Date and the Rotation Date of a Managed Cryptographic Object, measured in
    /// seconds.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::ttlv::interval::serialize_option_secs_lenient"
    )]
    pub rotate_offset: Option<i64>,

    /// If True then the server SHALL prevent the object value being retrieved
    /// (via the Get operation) unless it is wrapped by another key. The server
    /// SHALL set the value to False if the value is not provided by the client.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sensitive: Option<bool>,

    /// The Short Unique Identifier attribute is used for compact identification of objects.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::ttlv::short_uid::serialize_option_hex_as_bytes"
    )]
    pub short_unique_identifier: Option<String>,

    /// The State attribute indicates the current state of a Managed Object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<State>,

    /// The Unique Identifier is generated by the key management system
    /// to uniquely identify a Managed Object. It is only REQUIRED to be unique
    /// within the identifier space managed by a single key management system,
    /// however this identifier SHOULD be globally unique in order to allow
    /// for a key management server export of such objects.
    /// This attribute SHALL be assigned by the key management system at creation
    /// or registration time, and then SHALL NOT be changed or deleted
    /// before the object is destroyed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_identifier: Option<UniqueIdentifier>,

    /// The Usage Limits attribute is a mechanism for limiting the usage of a
    /// Managed Cryptographic Object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage_limits: Option<UsageLimits>,

    /// A vendor specific Attribute is a structure used for sending and
    /// receiving a Managed Object attribute. The Vendor Identification and
    /// Attribute Name are text-strings that are used to identify the attribute.
    /// The Attribute Value is either a primitive data type or structured
    /// object, depending on the attribute. Vendor identification values "x"
    /// and "y" are reserved for KMIP v2.0 and later implementations referencing
    /// KMIP v1.x Custom Attributes.
    /// Vendor Attributes created by the client with Vendor Identification "x"
    /// are not created (provided during object creation), set, added,
    /// adjusted, modified or deleted by the server. Vendor Attributes
    /// created by the server with Vendor Identification "y" are not created
    /// (provided during object creation), set, added, adjusted, modified or
    /// deleted by the client.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "Attribute")]
    pub vendor_attributes: Option<Vec<VendorAttribute>>,

    /// The X.509 Certificate Identifier attribute is the X.509 certificate identifier
    /// stored in the Issuer and Serial Number attributes from the X.509 Certificate
    /// Issuer and the X.509 Certificate Serial Number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x_509_certificate_identifier: Option<X509CertificateIdentifier>,

    /// The X.509 Certificate Issuer attribute is the Distinguished Name of the
    /// Certificate Authority that issued the certificate.
    ///
    /// Historical stored Text String form. A response carries the KMIP 2.1 §4.62 Structure in
    /// `x_509_certificate_issuer_structure` under the same tag, which decodes to `None` here.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_text_or_skip_structure"
    )]
    pub x_509_certificate_issuer: Option<String>,

    /// The X.509 Certificate Subject attribute is the Distinguished Name of the
    /// entity associated with the public key contained in the certificate.
    ///
    /// Historical stored Text String form, see `x_509_certificate_issuer`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_text_or_skip_structure"
    )]
    pub x_509_certificate_subject: Option<String>,

    /// X.509 Certificate Issuer Structure (KMIP 2.1 §4.62), derived from the certificate when it
    /// is read. Serialized only: one tag cannot decode to two types, so stored attributes and
    /// requests never carry it, and a server never stores it.
    #[serde(
        rename = "X509CertificateIssuer",
        skip_serializing_if = "Option::is_none",
        skip_deserializing
    )]
    pub x_509_certificate_issuer_structure: Option<X509CertificateIssuer>,

    /// X.509 Certificate Subject Structure (KMIP 2.1 §4.63), like
    /// `x_509_certificate_issuer_structure`.
    #[serde(
        rename = "X509CertificateSubject",
        skip_serializing_if = "Option::is_none",
        skip_deserializing
    )]
    pub x_509_certificate_subject_structure: Option<X509CertificateSubject>,
}

/// The historical Text String X.509 Certificate Issuer/Subject, or `None` for the KMIP 2.1
/// Structure a server returns under the same tag (kept by the `*_structure` fields instead).
fn deserialize_text_or_skip_structure<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct TextOrStructure;
    impl<'de> serde::de::Visitor<'de> for TextOrStructure {
        type Value = Option<String>;

        fn expecting(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
            formatter.write_str("a Text String or an X.509 name Structure")
        }

        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(Some(v.to_owned()))
        }

        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            while map
                .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                .is_some()
            {}
            Ok(None)
        }
    }
    deserializer.deserialize_any(TextOrStructure)
}

impl Attributes {
    /// The names the derived `Deserialize` maps to an `Attributes` field, aliases included. Read
    /// from serde itself, so a new field is known without a hand-written list; any other name is
    /// silently ignored when decoding.
    #[must_use]
    pub fn field_names() -> &'static [&'static str] {
        use serde::de::{self, Visitor, value::Error};

        /// A `Deserializer` that only records the field list a struct asks for.
        struct FieldNames(&'static [&'static str]);
        impl<'de> serde::Deserializer<'de> for &mut FieldNames {
            type Error = Error;

            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes
                byte_buf option unit unit_struct newtype_struct seq tuple tuple_struct map enum
                identifier ignored_any
            }

            fn deserialize_any<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value, Error> {
                Err(de::Error::custom("field names only"))
            }

            fn deserialize_struct<V: Visitor<'de>>(
                self,
                _name: &'static str,
                fields: &'static [&'static str],
                _visitor: V,
            ) -> Result<V::Value, Error> {
                self.0 = fields;
                Err(de::Error::custom("field names only"))
            }
        }

        static NAMES: std::sync::LazyLock<&'static [&'static str]> =
            std::sync::LazyLock::new(|| {
                let mut names = FieldNames(&[]);
                // The error is expected: only the recorded field list is wanted.
                drop(Attributes::deserialize(&mut names));
                names.0
            });
        &NAMES
    }

    /// Initialize the server-managed `AlwaysSensitive` attribute at object
    /// creation or registration time (KMIP 2.1 §4.3, Table 34).
    ///
    /// The server SHALL create this attribute and set it to `True` if the
    /// `Sensitive` attribute is `True` at creation, otherwise `False`. It
    /// SHALL always have a value.
    pub fn initialize_always_sensitive(&mut self) -> &mut Self {
        self.always_sensitive = Some(self.sensitive == Some(true));
        self
    }

    /// The server sets the Usage Limits Count to the Total when the attribute is created
    /// (KMIP 2.1 §4.59: a client Count is ignored on object creation).
    pub const fn reset_usage_limits_count(&mut self) -> &mut Self {
        if let Some(limits) = self.usage_limits.as_mut() {
            limits.reset_count();
        }
        self
    }

    /// Initialize the `NeverExtractable` attribute at object creation time
    /// (KMIP 2.1 §4.33 / KMIP 1.4 §3.51).
    ///
    /// It is server-managed and set to `True` iff `Extractable` is `False` at
    /// creation. When `Extractable` is `True` (the default), the value is left
    /// unset (`None`) rather than `Some(false)`: `GetAttributes` reports `False`
    /// for an unset value (see `get.rs`), but leaving it unset means the latch
    /// established by [`Self::apply_extractable`] has not yet been engaged, so
    /// the very first `ModifyAttribute`/`SetAttribute(Extractable=false)` call
    /// after creation correctly flips `NeverExtractable` to `True`.
    pub fn initialize_never_extractable(&mut self) -> &mut Self {
        self.never_extractable = (self.extractable == Some(false)).then_some(true);
        self
    }

    /// Apply a change to the client-modifiable `Sensitive` attribute and
    /// recompute the server-managed `AlwaysSensitive` attribute accordingly
    /// (KMIP 2.1 §4.3).
    ///
    /// `AlwaysSensitive` is `True` only if `Sensitive` has *always* been
    /// `True`; it is permanently set to `False` once `Sensitive` has *ever*
    /// been set to `False`. Consequently, once `AlwaysSensitive` is `False`
    /// it can never return to `True`, even if `Sensitive` is set back to
    /// `True`.
    pub fn apply_sensitive(&mut self, sensitive: bool) -> &mut Self {
        // Previous AlwaysSensitive value; if absent, seed it from the incoming
        // Sensitive value so a first assignment behaves like initialization.
        let previous_always_sensitive = self.always_sensitive.unwrap_or(sensitive);
        self.sensitive = Some(sensitive);
        self.always_sensitive = Some(previous_always_sensitive && sensitive);
        self
    }

    /// Apply a new `Extractable` value and update `NeverExtractable` accordingly.
    ///
    /// `NeverExtractable` is the logical complement of `Extractable` the first time
    /// this method is invoked, but with latch semantics thereafter: once `Extractable`
    /// is explicitly set to `True` (via `ModifyAttribute`/`SetAttribute`), `NeverExtractable`
    /// latches to `False` and stays `False` even if `Extractable` is later set back to
    /// `False`. The initial creation-time value (see
    /// [`Self::initialize_never_extractable`]) does not itself engage the latch.
    ///
    /// This mirrors the KMIP 2.1 §4.33 / KMIP 1.4 §3.51 specification for the
    /// Never Extractable attribute.
    pub fn apply_extractable(&mut self, extractable: bool) -> &mut Self {
        // Already latched to False by a prior explicit Extractable=True call.
        let already_latched = self.never_extractable == Some(false);
        self.extractable = Some(extractable);
        self.never_extractable = Some(if extractable {
            // Explicitly setting Extractable to True (re)establishes the latch.
            false
        } else {
            // Extractable is being set to False: mirror the complement, unless
            // the latch was already engaged by a previous Extractable=True call.
            !already_latched
        });
        self
    }

    /// Add a vendor attribute to the list of vendor attributes.
    pub fn add_vendor_attribute(&mut self, vendor_attribute: VendorAttribute) -> &mut Self {
        if let Some(vas) = &mut self.vendor_attributes {
            vas.push(vendor_attribute);
        } else {
            self.vendor_attributes = Some(vec![vendor_attribute]);
        }
        self
    }

    /// Set a vendor attribute to the list of vendor attributes replacing one with an existing value
    /// if any
    ///
    /// This function will remove the vendor attribute if it exists and add the new vendor attribute.
    ///
    /// # Arguments
    ///     * `vendor_identification` - The vendor identification string.
    ///     * `attribute_name` - The name of the attribute.
    ///     * `attribute_value` - The value of the attribute.
    ///
    /// # Returns
    ///     * `Option<VendorAttributeValue>` - The old value of the attribute if it existed.
    pub fn set_vendor_attribute(
        &mut self,
        vendor_identification: &str,
        attribute_name: &str,
        attribute_value: VendorAttributeValue,
    ) -> Option<VendorAttributeValue> {
        // Remove the vendor attribute if it exists
        let old = self.remove_vendor_attribute(vendor_identification, attribute_name);
        // Add the new vendor attribute
        self.add_vendor_attribute(VendorAttribute {
            vendor_identification: vendor_identification.to_owned(),
            attribute_name: attribute_name.to_owned(),
            attribute_value,
        });
        old
    }

    /// Return the vendor attribute with the given vendor identification and
    /// attribute name.
    #[must_use]
    pub fn get_vendor_attribute_value(
        &self,
        vendor_identification: &str,
        attribute_name: &str,
    ) -> Option<&VendorAttributeValue> {
        let vas = self.vendor_attributes.as_ref()?;
        vas.iter()
            .find(|&va| {
                va.vendor_identification == vendor_identification
                    && va.attribute_name == attribute_name
            })
            .map(|va| &va.attribute_value)
    }

    /// Remove the vendor attribute with the given vendor identification and attribute name.
    /// Returns the value of the removed attribute if it existed.
    pub fn remove_vendor_attribute(
        &mut self,
        vendor_identification: &str,
        attribute_name: &str,
    ) -> Option<VendorAttributeValue> {
        if let Some(vas) = &mut self.vendor_attributes {
            // Find the index of the vendor attribute
            let index = vas.iter().position(|va| {
                va.vendor_identification == vendor_identification
                    && va.attribute_name == attribute_name
            });

            // Remove the vendor attribute if found
            if let Some(idx) = index {
                let va = vas.remove(idx);
                // If there are no more vendor attributes, set to None
                if vas.is_empty() {
                    self.vendor_attributes = None;
                }
                return Some(va.attribute_value);
            }
        }
        None
    }

    /// Get the link to the object.
    #[must_use]
    pub fn get_link(&self, link_type: LinkType) -> Option<LinkedObjectIdentifier> {
        let links = self.link.as_ref()?;
        links
            .iter()
            .find(|&l| l.link_type == link_type)
            .map(|l| l.linked_object_identifier.clone())
    }

    /// Get all links of a given type.
    #[must_use]
    pub fn get_links(&self, link_type: LinkType) -> Vec<LinkedObjectIdentifier> {
        self.link
            .as_ref()
            .map(|links| {
                links
                    .iter()
                    .filter(|link| link.link_type == link_type)
                    .map(|link| link.linked_object_identifier.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Remove the link from the attributes
    pub fn remove_link(&mut self, link_type: LinkType) {
        if let Some(links) = self.link.as_mut() {
            links.retain(|l| l.link_type != link_type);
            if links.is_empty() {
                self.link = None;
            }
        }
    }

    /// Get the parent id of the object.
    #[must_use]
    pub fn get_parent_id(&self) -> Option<LinkedObjectIdentifier> {
        self.get_link(LinkType::ParentLink)
    }

    /// Set a link to an object.
    /// If a link of the same type already exists, it is removed.
    /// There can only be one link of a given type.
    pub fn set_link(
        &mut self,
        link_type: LinkType,
        linked_object_identifier: LinkedObjectIdentifier,
    ) {
        self.remove_link(link_type);
        let links = self.link.get_or_insert_with(Vec::new);
        links.push(Link {
            link_type,
            linked_object_identifier,
        });
    }

    /// Add a link to an object without removing existing links of the same type.
    pub fn add_link(
        &mut self,
        link_type: LinkType,
        linked_object_identifier: LinkedObjectIdentifier,
    ) {
        let links = self.link.get_or_insert_with(Vec::new);
        links.push(Link {
            link_type,
            linked_object_identifier,
        });
    }

    /// Set the attributes's object type.
    pub const fn set_object_type(&mut self, object_type: ObjectType) {
        self.object_type = Some(object_type);
    }

    /// Set the attributes's `CryptographicUsageMask`.
    pub const fn set_cryptographic_usage_mask(&mut self, mask: Option<CryptographicUsageMask>) {
        self.cryptographic_usage_mask = mask;
    }

    /// Set the bits in `mask` to the attributes's `CryptographicUsageMask` bits.
    pub fn set_cryptographic_usage_mask_bits(&mut self, mask: CryptographicUsageMask) {
        let mask = self
            .cryptographic_usage_mask
            .map_or(mask, |attr_mask| attr_mask | mask);

        self.cryptographic_usage_mask = Some(mask);
    }

    /// Check that `flag` bit is set in object's `CryptographicUsageMask`.
    /// If FIPS mode is disabled, check if the Unrestricted bit is set too.
    ///
    /// Return `true` if `flag` has at least one bit set in self's attributes,
    /// return `false` otherwise.
    /// Raise error if object's `CryptographicUsageMask` is None.
    pub fn is_usage_authorized_for(&self, flag: CryptographicUsageMask) -> Result<bool, KmipError> {
        trace!(
            "Checking usage mask authorization {:?} for flag: {:?}",
            self.cryptographic_usage_mask, flag
        );
        let usage_mask = self.cryptographic_usage_mask.ok_or_else(|| {
            KmipError::InvalidKmip21Value(
                ErrorReason::Incompatible_Cryptographic_Usage_Mask,
                "CryptographicUsageMask is None".to_owned(),
            )
        })?;

        // In non-FIPS mode, Unrestricted can be allowed.
        let flag = allow_unrestricted(flag);

        Ok((usage_mask & flag).bits() != 0)
    }

    /// Remove the authenticated additional data from the attributes and return it - for AESGCM unwrapping
    #[must_use]
    pub fn remove_aad(&mut self, vendor_id: &str) -> Option<Vec<u8>> {
        let val = self.remove_vendor_attribute(vendor_id, VENDOR_ATTR_AAD)?;
        if let VendorAttributeValue::ByteString(value) = val {
            Some(value)
        } else {
            None
        }
    }

    /// Add the authenticated additional data to the attributes - for AESGCM unwrapping
    pub fn add_aad(&mut self, vendor_id: &str, value: &[u8]) {
        let va = VendorAttribute {
            vendor_identification: vendor_id.to_owned(),
            attribute_name: VENDOR_ATTR_AAD.to_owned(),
            attribute_value: VendorAttributeValue::ByteString(value.to_vec()),
        };
        self.add_vendor_attribute(va);
    }

    /// Get the cryptographic length as `usize`.
    ///
    /// Returns `None` if cryptographic length is not set.
    /// Returns `Some(0)` should the cryptographic length be negative.
    pub fn get_cryptographic_length(&mut self) -> Option<usize> {
        self.cryptographic_length
            .map(|cryptographic_length| usize::try_from(cryptographic_length).unwrap_or(0))
    }

    /// The standard Certificate Subject and Issuer attributes (KMIP 2.1 §4.6), with their tags:
    /// the 12 subject items, then the 12 issuer items, in the specification order.
    #[must_use]
    pub const fn certificate_names(&self) -> [(Tag, &Option<String>); 24] {
        [
            (Tag::CertificateSubjectCN, &self.certificate_subject_cn),
            (Tag::CertificateSubjectO, &self.certificate_subject_o),
            (Tag::CertificateSubjectOU, &self.certificate_subject_ou),
            (
                Tag::CertificateSubjectEmail,
                &self.certificate_subject_email,
            ),
            (Tag::CertificateSubjectC, &self.certificate_subject_c),
            (Tag::CertificateSubjectST, &self.certificate_subject_st),
            (Tag::CertificateSubjectL, &self.certificate_subject_l),
            (Tag::CertificateSubjectUID, &self.certificate_subject_uid),
            (
                Tag::CertificateSubjectSerialNumber,
                &self.certificate_subject_serial_number,
            ),
            (
                Tag::CertificateSubjectTitle,
                &self.certificate_subject_title,
            ),
            (Tag::CertificateSubjectDC, &self.certificate_subject_dc),
            (
                Tag::CertificateSubjectDNQualifier,
                &self.certificate_subject_dn_qualifier,
            ),
            (Tag::CertificateIssuerCN, &self.certificate_issuer_cn),
            (Tag::CertificateIssuerO, &self.certificate_issuer_o),
            (Tag::CertificateIssuerOU, &self.certificate_issuer_ou),
            (Tag::CertificateIssuerEmail, &self.certificate_issuer_email),
            (Tag::CertificateIssuerC, &self.certificate_issuer_c),
            (Tag::CertificateIssuerST, &self.certificate_issuer_st),
            (Tag::CertificateIssuerL, &self.certificate_issuer_l),
            (Tag::CertificateIssuerUID, &self.certificate_issuer_uid),
            (
                Tag::CertificateIssuerSerialNumber,
                &self.certificate_issuer_serial_number,
            ),
            (Tag::CertificateIssuerTitle, &self.certificate_issuer_title),
            (Tag::CertificateIssuerDC, &self.certificate_issuer_dc),
            (
                Tag::CertificateIssuerDNQualifier,
                &self.certificate_issuer_dn_qualifier,
            ),
        ]
    }

    /// Mutable [`Self::certificate_names`].
    pub const fn certificate_names_mut(&mut self) -> [(Tag, &mut Option<String>); 24] {
        [
            (Tag::CertificateSubjectCN, &mut self.certificate_subject_cn),
            (Tag::CertificateSubjectO, &mut self.certificate_subject_o),
            (Tag::CertificateSubjectOU, &mut self.certificate_subject_ou),
            (
                Tag::CertificateSubjectEmail,
                &mut self.certificate_subject_email,
            ),
            (Tag::CertificateSubjectC, &mut self.certificate_subject_c),
            (Tag::CertificateSubjectST, &mut self.certificate_subject_st),
            (Tag::CertificateSubjectL, &mut self.certificate_subject_l),
            (
                Tag::CertificateSubjectUID,
                &mut self.certificate_subject_uid,
            ),
            (
                Tag::CertificateSubjectSerialNumber,
                &mut self.certificate_subject_serial_number,
            ),
            (
                Tag::CertificateSubjectTitle,
                &mut self.certificate_subject_title,
            ),
            (Tag::CertificateSubjectDC, &mut self.certificate_subject_dc),
            (
                Tag::CertificateSubjectDNQualifier,
                &mut self.certificate_subject_dn_qualifier,
            ),
            (Tag::CertificateIssuerCN, &mut self.certificate_issuer_cn),
            (Tag::CertificateIssuerO, &mut self.certificate_issuer_o),
            (Tag::CertificateIssuerOU, &mut self.certificate_issuer_ou),
            (
                Tag::CertificateIssuerEmail,
                &mut self.certificate_issuer_email,
            ),
            (Tag::CertificateIssuerC, &mut self.certificate_issuer_c),
            (Tag::CertificateIssuerST, &mut self.certificate_issuer_st),
            (Tag::CertificateIssuerL, &mut self.certificate_issuer_l),
            (Tag::CertificateIssuerUID, &mut self.certificate_issuer_uid),
            (
                Tag::CertificateIssuerSerialNumber,
                &mut self.certificate_issuer_serial_number,
            ),
            (
                Tag::CertificateIssuerTitle,
                &mut self.certificate_issuer_title,
            ),
            (Tag::CertificateIssuerDC, &mut self.certificate_issuer_dc),
            (
                Tag::CertificateIssuerDNQualifier,
                &mut self.certificate_issuer_dn_qualifier,
            ),
        ]
    }

    /// Merge the attributes from `other` into `self`.
    /// If an attribute is present in both `self` and `other`, and *overwrite* is set,
    /// the value from `other` is used else the value from `self` is used.
    pub fn merge(&mut self, other: &Self, overwrite: bool) {
        /// Copy `src` into `dst` when `src` is set and either `overwrite` is set or `dst` is empty.
        fn merge_option<T: Clone>(dst: &mut Option<T>, src: &Option<T>, overwrite: bool) {
            if src.is_some() && (overwrite || dst.is_none()) {
                dst.clone_from(src);
            }
        }

        // Merge the Option<T> fields
        merge_option(&mut self.activation_date, &other.activation_date, overwrite);
        merge_option(
            &mut self.alternative_name,
            &other.alternative_name,
            overwrite,
        );
        merge_option(
            &mut self.always_sensitive,
            &other.always_sensitive,
            overwrite,
        );
        merge_option(
            &mut self.application_specific_information,
            &other.application_specific_information,
            overwrite,
        );
        merge_option(&mut self.archive_date, &other.archive_date, overwrite);
        merge_option(&mut self.attribute_index, &other.attribute_index, overwrite);
        merge_option(
            &mut self.certificate_attributes,
            &other.certificate_attributes,
            overwrite,
        );
        merge_option(
            &mut self.certificate_type,
            &other.certificate_type,
            overwrite,
        );
        merge_option(
            &mut self.certificate_length,
            &other.certificate_length,
            overwrite,
        );
        merge_option(
            &mut self.certificate_subject_cn,
            &other.certificate_subject_cn,
            overwrite,
        );
        merge_option(
            &mut self.certificate_subject_o,
            &other.certificate_subject_o,
            overwrite,
        );
        merge_option(
            &mut self.certificate_subject_ou,
            &other.certificate_subject_ou,
            overwrite,
        );
        merge_option(
            &mut self.certificate_subject_email,
            &other.certificate_subject_email,
            overwrite,
        );
        merge_option(
            &mut self.certificate_subject_c,
            &other.certificate_subject_c,
            overwrite,
        );
        merge_option(
            &mut self.certificate_subject_st,
            &other.certificate_subject_st,
            overwrite,
        );
        merge_option(
            &mut self.certificate_subject_l,
            &other.certificate_subject_l,
            overwrite,
        );
        merge_option(
            &mut self.certificate_subject_uid,
            &other.certificate_subject_uid,
            overwrite,
        );
        merge_option(
            &mut self.certificate_subject_serial_number,
            &other.certificate_subject_serial_number,
            overwrite,
        );
        merge_option(
            &mut self.certificate_subject_title,
            &other.certificate_subject_title,
            overwrite,
        );
        merge_option(
            &mut self.certificate_subject_dc,
            &other.certificate_subject_dc,
            overwrite,
        );
        merge_option(
            &mut self.certificate_subject_dn_qualifier,
            &other.certificate_subject_dn_qualifier,
            overwrite,
        );
        merge_option(
            &mut self.certificate_issuer_cn,
            &other.certificate_issuer_cn,
            overwrite,
        );
        merge_option(
            &mut self.certificate_issuer_o,
            &other.certificate_issuer_o,
            overwrite,
        );
        merge_option(
            &mut self.certificate_issuer_ou,
            &other.certificate_issuer_ou,
            overwrite,
        );
        merge_option(
            &mut self.certificate_issuer_email,
            &other.certificate_issuer_email,
            overwrite,
        );
        merge_option(
            &mut self.certificate_issuer_c,
            &other.certificate_issuer_c,
            overwrite,
        );
        merge_option(
            &mut self.certificate_issuer_st,
            &other.certificate_issuer_st,
            overwrite,
        );
        merge_option(
            &mut self.certificate_issuer_l,
            &other.certificate_issuer_l,
            overwrite,
        );
        merge_option(
            &mut self.certificate_issuer_uid,
            &other.certificate_issuer_uid,
            overwrite,
        );
        merge_option(
            &mut self.certificate_issuer_serial_number,
            &other.certificate_issuer_serial_number,
            overwrite,
        );
        merge_option(
            &mut self.certificate_issuer_title,
            &other.certificate_issuer_title,
            overwrite,
        );
        merge_option(
            &mut self.certificate_issuer_dc,
            &other.certificate_issuer_dc,
            overwrite,
        );
        merge_option(
            &mut self.certificate_issuer_dn_qualifier,
            &other.certificate_issuer_dn_qualifier,
            overwrite,
        );
        merge_option(&mut self.comment, &other.comment, overwrite);
        merge_option(&mut self.compromise_date, &other.compromise_date, overwrite);
        merge_option(
            &mut self.compromise_occurrence_date,
            &other.compromise_occurrence_date,
            overwrite,
        );
        merge_option(
            &mut self.contact_information,
            &other.contact_information,
            overwrite,
        );
        merge_option(&mut self.critical, &other.critical, overwrite);
        merge_option(
            &mut self.cryptographic_algorithm,
            &other.cryptographic_algorithm,
            overwrite,
        );
        merge_option(
            &mut self.cryptographic_domain_parameters,
            &other.cryptographic_domain_parameters,
            overwrite,
        );
        merge_option(
            &mut self.cryptographic_length,
            &other.cryptographic_length,
            overwrite,
        );
        merge_option(
            &mut self.cryptographic_parameters,
            &other.cryptographic_parameters,
            overwrite,
        );
        merge_option(
            &mut self.cryptographic_usage_mask,
            &other.cryptographic_usage_mask,
            overwrite,
        );
        merge_option(
            &mut self.deactivation_date,
            &other.deactivation_date,
            overwrite,
        );
        merge_option(&mut self.description, &other.description, overwrite);
        merge_option(&mut self.destroy_date, &other.destroy_date, overwrite);
        merge_option(&mut self.digest, &other.digest, overwrite);
        merge_option(
            &mut self.digital_signature_algorithm,
            &other.digital_signature_algorithm,
            overwrite,
        );
        merge_option(&mut self.extractable, &other.extractable, overwrite);
        merge_option(&mut self.fresh, &other.fresh, overwrite);
        merge_option(&mut self.initial_date, &other.initial_date, overwrite);
        merge_option(&mut self.key_format_type, &other.key_format_type, overwrite);
        merge_option(
            &mut self.key_value_location,
            &other.key_value_location,
            overwrite,
        );
        merge_option(
            &mut self.key_value_present,
            &other.key_value_present,
            overwrite,
        );
        merge_option(
            &mut self.last_change_date,
            &other.last_change_date,
            overwrite,
        );
        merge_option(&mut self.lease_time, &other.lease_time, overwrite);
        merge_option(&mut self.nist_key_type, &other.nist_key_type, overwrite);
        merge_option(&mut self.object_group, &other.object_group, overwrite);
        merge_option(
            &mut self.object_group_member,
            &other.object_group_member,
            overwrite,
        );
        merge_option(&mut self.object_type, &other.object_type, overwrite);
        merge_option(
            &mut self.opaque_data_type,
            &other.opaque_data_type,
            overwrite,
        );
        merge_option(
            &mut self.original_creation_date,
            &other.original_creation_date,
            overwrite,
        );
        merge_option(
            &mut self.pkcs_12_friendly_name,
            &other.pkcs_12_friendly_name,
            overwrite,
        );
        merge_option(
            &mut self.process_start_date,
            &other.process_start_date,
            overwrite,
        );
        merge_option(
            &mut self.protect_stop_date,
            &other.protect_stop_date,
            overwrite,
        );
        merge_option(
            &mut self.protection_level,
            &other.protection_level,
            overwrite,
        );
        merge_option(
            &mut self.protection_period,
            &other.protection_period,
            overwrite,
        );
        merge_option(
            &mut self.protection_storage_masks,
            &other.protection_storage_masks,
            overwrite,
        );
        merge_option(&mut self.quantum_safe, &other.quantum_safe, overwrite);
        merge_option(
            &mut self.random_number_generator,
            &other.random_number_generator,
            overwrite,
        );
        merge_option(
            &mut self.revocation_reason,
            &other.revocation_reason,
            overwrite,
        );
        merge_option(
            &mut self.rotate_automatic,
            &other.rotate_automatic,
            overwrite,
        );
        merge_option(&mut self.rotate_date, &other.rotate_date, overwrite);
        merge_option(
            &mut self.rotate_generation,
            &other.rotate_generation,
            overwrite,
        );
        merge_option(&mut self.rotate_interval, &other.rotate_interval, overwrite);
        merge_option(&mut self.rotate_latest, &other.rotate_latest, overwrite);
        merge_option(&mut self.rotate_name, &other.rotate_name, overwrite);
        merge_option(&mut self.rotate_offset, &other.rotate_offset, overwrite);
        merge_option(&mut self.sensitive, &other.sensitive, overwrite);
        merge_option(
            &mut self.short_unique_identifier,
            &other.short_unique_identifier,
            overwrite,
        );
        merge_option(&mut self.state, &other.state, overwrite);
        merge_option(
            &mut self.unique_identifier,
            &other.unique_identifier,
            overwrite,
        );
        merge_option(&mut self.usage_limits, &other.usage_limits, overwrite);
        merge_option(
            &mut self.x_509_certificate_identifier,
            &other.x_509_certificate_identifier,
            overwrite,
        );
        merge_option(
            &mut self.x_509_certificate_issuer,
            &other.x_509_certificate_issuer,
            overwrite,
        );
        merge_option(
            &mut self.x_509_certificate_subject,
            &other.x_509_certificate_subject,
            overwrite,
        );

        // Handle Vec fields specially
        // For name
        if let Some(other_names) = &other.name {
            if self.name.is_none() || overwrite {
                self.name = Some(other_names.clone());
            } else {
                // Merge names without duplicates
                let self_names = self.name.get_or_insert_with(Vec::new);
                for name in other_names {
                    if !self_names.contains(name) {
                        self_names.push(name.clone());
                    }
                }
            }
        }

        // For link
        if let Some(other_links) = &other.link {
            if self.link.is_none() || overwrite {
                self.link = Some(other_links.clone());
            } else {
                // Merge links without duplicates by link_type
                let self_links = self.link.get_or_insert_with(Vec::new);
                for link in other_links {
                    if !self_links.iter().any(|l| l.link_type == link.link_type) {
                        self_links.push(link.clone());
                    }
                }
            }
        }

        // For vendor_attributes
        if let Some(other_vas) = &other.vendor_attributes {
            if self.vendor_attributes.is_none() || overwrite {
                self.vendor_attributes = Some(other_vas.clone());
            } else {
                // Merge vendor attributes without duplicates by vendor_identification and attribute_name
                let self_vas = self.vendor_attributes.get_or_insert_with(Vec::new);
                for va in other_vas {
                    if !self_vas.iter().any(|v| {
                        v.vendor_identification == va.vendor_identification
                            && v.attribute_name == va.attribute_name
                    }) {
                        self_vas.push(va.clone());
                    }
                }
            }
        }
    }
}

impl Display for Attributes {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        writeln!(f, "Attributes {{")?;
        if let Some(value) = &self.activation_date {
            writeln!(f, "  Activation Date: {value}")?;
        }
        if let Some(value) = &self.alternative_name {
            writeln!(f, "  Alternative Name: {value}")?;
        }
        if let Some(value) = &self.always_sensitive {
            writeln!(f, "  Always Sensitive: {value}")?;
        }
        for value in self.application_specific_information.iter().flatten() {
            writeln!(f, "  Application Specific Information: {value}")?;
        }
        if let Some(value) = &self.archive_date {
            writeln!(f, "  Archive Date: {value}")?;
        }
        if let Some(value) = &self.attribute_index {
            writeln!(f, "  Attribute Index: {value}")?;
        }
        if let Some(value) = &self.certificate_attributes {
            writeln!(f, "  Certificate Attributes: {value}")?;
        }
        if let Some(value) = &self.certificate_type {
            writeln!(f, "  Certificate Type: {value}")?;
        }
        if let Some(value) = &self.certificate_length {
            writeln!(f, "  Certificate Length: {value}")?;
        }
        if let Some(value) = &self.certificate_subject_cn {
            writeln!(f, "  Certificate Subject CN: {value}")?;
        }
        if let Some(value) = &self.certificate_subject_o {
            writeln!(f, "  Certificate Subject O: {value}")?;
        }
        if let Some(value) = &self.certificate_subject_ou {
            writeln!(f, "  Certificate Subject OU: {value}")?;
        }
        if let Some(value) = &self.certificate_subject_email {
            writeln!(f, "  Certificate Subject Email: {value}")?;
        }
        if let Some(value) = &self.certificate_subject_c {
            writeln!(f, "  Certificate Subject C: {value}")?;
        }
        if let Some(value) = &self.certificate_subject_st {
            writeln!(f, "  Certificate Subject ST: {value}")?;
        }
        if let Some(value) = &self.certificate_subject_l {
            writeln!(f, "  Certificate Subject L: {value}")?;
        }
        if let Some(value) = &self.certificate_subject_uid {
            writeln!(f, "  Certificate Subject UID: {value}")?;
        }
        if let Some(value) = &self.certificate_subject_serial_number {
            writeln!(f, "  Certificate Subject Serial Number: {value}")?;
        }
        if let Some(value) = &self.certificate_subject_title {
            writeln!(f, "  Certificate Subject Title: {value}")?;
        }
        if let Some(value) = &self.certificate_subject_dc {
            writeln!(f, "  Certificate Subject DC: {value}")?;
        }
        if let Some(value) = &self.certificate_subject_dn_qualifier {
            writeln!(f, "  Certificate Subject DN Qualifier: {value}")?;
        }
        if let Some(value) = &self.certificate_issuer_cn {
            writeln!(f, "  Certificate Issuer CN: {value}")?;
        }
        if let Some(value) = &self.certificate_issuer_o {
            writeln!(f, "  Certificate Issuer O: {value}")?;
        }
        if let Some(value) = &self.certificate_issuer_ou {
            writeln!(f, "  Certificate Issuer OU: {value}")?;
        }
        if let Some(value) = &self.certificate_issuer_email {
            writeln!(f, "  Certificate Issuer Email: {value}")?;
        }
        if let Some(value) = &self.certificate_issuer_c {
            writeln!(f, "  Certificate Issuer C: {value}")?;
        }
        if let Some(value) = &self.certificate_issuer_st {
            writeln!(f, "  Certificate Issuer ST: {value}")?;
        }
        if let Some(value) = &self.certificate_issuer_l {
            writeln!(f, "  Certificate Issuer L: {value}")?;
        }
        if let Some(value) = &self.certificate_issuer_uid {
            writeln!(f, "  Certificate Issuer UID: {value}")?;
        }
        if let Some(value) = &self.certificate_issuer_serial_number {
            writeln!(f, "  Certificate Issuer Serial Number: {value}")?;
        }
        if let Some(value) = &self.certificate_issuer_title {
            writeln!(f, "  Certificate Issuer Title: {value}")?;
        }
        if let Some(value) = &self.certificate_issuer_dc {
            writeln!(f, "  Certificate Issuer DC: {value}")?;
        }
        if let Some(value) = &self.certificate_issuer_dn_qualifier {
            writeln!(f, "  Certificate Issuer DN Qualifier: {value}")?;
        }
        if let Some(value) = &self.comment {
            writeln!(f, "  Comment: {value}")?;
        }
        if let Some(value) = &self.compromise_date {
            writeln!(f, "  Compromise Date: {value}")?;
        }
        if let Some(value) = &self.compromise_occurrence_date {
            writeln!(f, "  Compromise Occurrence Date: {value}")?;
        }
        if let Some(value) = &self.contact_information {
            writeln!(f, "  Contact Information: {value}")?;
        }
        if let Some(value) = &self.critical {
            writeln!(f, "  Critical: {value}")?;
        }
        if let Some(value) = &self.cryptographic_algorithm {
            writeln!(f, "  Cryptographic Algorithm: {value}")?;
        }
        if let Some(value) = &self.cryptographic_domain_parameters {
            writeln!(f, "  Cryptographic Domain Parameters: {value}")?;
        }
        if let Some(value) = &self.cryptographic_length {
            writeln!(f, "  Cryptographic Length: {value}")?;
        }
        if let Some(value) = &self.cryptographic_parameters {
            writeln!(f, "  Cryptographic Parameters: {value}")?;
        }
        if let Some(value) = &self.cryptographic_usage_mask {
            writeln!(f, "  Cryptographic Usage Mask: {value}")?;
        }
        if let Some(value) = &self.deactivation_date {
            writeln!(f, "  Deactivation Date: {value}")?;
        }
        if let Some(value) = &self.description {
            writeln!(f, "  Description: {value}")?;
        }
        if let Some(value) = &self.destroy_date {
            writeln!(f, "  Destroy Date: {value}")?;
        }
        for value in self.digest.iter().flatten() {
            writeln!(f, "  Digest: {value}")?;
        }
        if let Some(value) = &self.digital_signature_algorithm {
            writeln!(f, "  Digital Signature Algorithm: {value}")?;
        }
        if let Some(value) = &self.extractable {
            writeln!(f, "  Extractable: {value}")?;
        }
        if let Some(value) = &self.never_extractable {
            writeln!(f, "  Never Extractable: {value}")?;
        }
        if let Some(value) = &self.fresh {
            writeln!(f, "  Fresh: {value}")?;
        }
        if let Some(value) = &self.initial_date {
            writeln!(f, "  Initial Date: {value}")?;
        }
        if let Some(value) = &self.key_format_type {
            writeln!(f, "  Key Format Type: {value}")?;
        }
        if let Some(value) = &self.key_value_location {
            writeln!(f, "  Key Value Location: {value}")?;
        }
        if let Some(value) = &self.key_value_present {
            writeln!(f, "  Key Value Present: {value}")?;
        }
        if let Some(names) = &self.name {
            for name in names {
                writeln!(f, "  Name: {} ({})", name.name_value, name.name_type)?;
            }
        }
        if let Some(value) = &self.last_change_date {
            writeln!(f, "  Last Change Date: {value}")?;
        }
        if let Some(value) = &self.lease_time {
            writeln!(f, "  Lease Time: {value}")?;
        }
        if let Some(value) = &self.nist_key_type {
            writeln!(f, "  NIST Key Type: {value}")?;
        }
        if let Some(value) = &self.object_group {
            writeln!(f, "  Object Group: {value}")?;
        }
        if let Some(value) = &self.object_group_member {
            writeln!(f, "  Object Group Member: {value}")?;
        }
        if let Some(value) = &self.object_type {
            writeln!(f, "  Object Type: {value}")?;
        }
        if let Some(value) = &self.opaque_data_type {
            writeln!(f, "  Opaque Data Type: {value}")?;
        }
        if let Some(value) = &self.original_creation_date {
            writeln!(f, "  Original Creation Date: {value}")?;
        }
        if let Some(value) = &self.pkcs_12_friendly_name {
            writeln!(f, "  PKCS#12 Friendly Name: {value}")?;
        }
        if let Some(value) = &self.process_start_date {
            writeln!(f, "  Process Start Date: {value}")?;
        }
        if let Some(value) = &self.protect_stop_date {
            writeln!(f, "  Protect Stop Date: {value}")?;
        }
        if let Some(value) = &self.protection_level {
            writeln!(f, "  Protection Level: {value}")?;
        }
        if let Some(value) = &self.protection_period {
            writeln!(f, "  Protection Period: {value}")?;
        }
        if let Some(value) = &self.protection_storage_masks {
            writeln!(f, "  Protection Storage Masks: {value}")?;
        }
        if let Some(value) = &self.quantum_safe {
            writeln!(f, "  Quantum Safe: {value}")?;
        }
        if let Some(value) = &self.random_number_generator {
            writeln!(f, "  Random Number Generator: {value}")?;
        }
        if let Some(value) = &self.revocation_reason {
            writeln!(f, "  Revocation Reason: {value}")?;
        }
        if let Some(value) = &self.rotate_automatic {
            writeln!(f, "  Rotate Automatic: {value}")?;
        }
        if let Some(value) = &self.rotate_date {
            writeln!(f, "  Rotate Date: {value}")?;
        }
        if let Some(value) = &self.rotate_generation {
            writeln!(f, "  Rotate Generation: {value}")?;
        }
        if let Some(value) = &self.rotate_interval {
            writeln!(f, "  Rotate Interval: {value}")?;
        }
        if let Some(value) = &self.rotate_latest {
            writeln!(f, "  Rotate Latest: {value}")?;
        }
        if let Some(value) = &self.rotate_name {
            writeln!(f, "  Rotate Name: {value}")?;
        }
        if let Some(value) = &self.rotate_offset {
            writeln!(f, "  Rotate Offset: {value}")?;
        }
        if let Some(value) = &self.sensitive {
            writeln!(f, "  Sensitive: {value}")?;
        }
        if let Some(value) = &self.short_unique_identifier {
            writeln!(f, "  Short Unique Identifier: {value}")?;
        }
        if let Some(value) = &self.state {
            writeln!(f, "  State: {value}")?;
        }
        if let Some(value) = &self.unique_identifier {
            writeln!(f, "  Unique Identifier: {value}")?;
        }
        if let Some(value) = &self.usage_limits {
            writeln!(f, "  Usage Limits: {value}")?;
        }
        if let Some(value) = &self.x_509_certificate_identifier {
            writeln!(f, "  X.509 Certificate Identifier: {value}")?;
        }
        if let Some(value) = &self.x_509_certificate_issuer {
            writeln!(f, "  X.509 Certificate Issuer: {value}")?;
        }
        if let Some(value) = &self.x_509_certificate_subject {
            writeln!(f, "  X.509 Certificate Subject: {value}")?;
        }
        if let Some(links) = &self.link {
            for link in links {
                writeln!(f, "  Link: {link}")?;
            }
        }
        if let Some(vendor_attributes) = &self.vendor_attributes {
            for va in vendor_attributes {
                writeln!(f, "  Vendor Attribute: {va}")?;
            }
        }
        writeln!(f, "}}")
    }
}

/// Structure used in various operations to provide the New Attribute value in the request.
/// Each variant corresponds to a field in the Attributes struct.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, strum::VariantNames, Display, Debug)]
pub enum Attribute {
    /// The Activation Date attribute contains the date and time when the
    /// Managed Object MAY begin to be used. This time corresponds to state
    /// transition. The object SHALL NOT be used for any cryptographic
    /// purpose before the Activation Date has been reached. Once the state
    /// transition from Pre-Active has occurred, then this attribute SHALL
    /// NOT be changed or deleted before the object is destroyed.
    ActivationDate(OffsetDateTime),

    /// The Alternative Name attribute is a variable length text string that is associated
    /// with the unique identifier of the object. It may be used as an alternative name to
    /// identify the object, instead of using its unique identifier.
    AlternativeName(AlternativeName),

    /// The Always Sensitive attribute is a Boolean that indicates whether the key material
    /// of a Symmetric Key, Private Key, or Secret Data object has always been considered
    /// sensitive. This attribute SHOULD only be used for Managed Objects with the Sensitive
    /// attribute set to True.
    AlwaysSensitive(bool),

    /// The Application Specific Information attribute is a structure used to store data specific
    /// to the application(s) using the Managed Object. It consists of the following fields:
    /// - Application Namespace - Text String
    /// - Application Data - Text String
    ApplicationSpecificInformation(ApplicationSpecificInformation),

    /// The Archive Date attribute contains the date and time when the Managed Object was
    /// transferred to the Archive state in the Object States table.
    ArchiveDate(OffsetDateTime),

    /// The Attribute Index attribute is used to identify distinct instances of multi-instance attributes.
    /// The combination of the attribute name and the Attribute Index SHALL be unique
    /// within an instance of a managed object.
    AttributeIndex(i32),

    /// The Certificate Attributes are the various items included in a certificate.
    /// The following list is based on RFC2253.
    CertificateAttributes(Box<CertificateAttributes>),

    /// The Certificate Type attribute is a type of certificate (e.g., X.509).
    /// The Certificate Type value SHALL be set by the server when the certificate
    /// is created or registered and then SHALL NOT be changed or deleted
    /// before the object is destroyed.
    CertificateType(CertificateType),

    /// The Certificate Length attribute is the length in bytes of the Certificate object.
    /// The Certificate Length SHALL be set by the server when the object is created or registered,
    /// and then SHALL NOT be changed or deleted before the object is destroyed.
    CertificateLength(i32),

    /// Certificate Subject CN (KMIP 2.1 §4.6).
    CertificateSubjectCN(String),

    /// Certificate Subject O (KMIP 2.1 §4.6).
    CertificateSubjectO(String),

    /// Certificate Subject OU (KMIP 2.1 §4.6).
    CertificateSubjectOU(String),

    /// Certificate Subject Email (KMIP 2.1 §4.6).
    CertificateSubjectEmail(String),

    /// Certificate Subject C (KMIP 2.1 §4.6).
    CertificateSubjectC(String),

    /// Certificate Subject ST (KMIP 2.1 §4.6).
    CertificateSubjectST(String),

    /// Certificate Subject L (KMIP 2.1 §4.6).
    CertificateSubjectL(String),

    /// Certificate Subject UID (KMIP 2.1 §4.6).
    CertificateSubjectUID(String),

    /// Certificate Subject Serial Number (KMIP 2.1 §4.6).
    CertificateSubjectSerialNumber(String),

    /// Certificate Subject Title (KMIP 2.1 §4.6).
    CertificateSubjectTitle(String),

    /// Certificate Subject DC (KMIP 2.1 §4.6).
    CertificateSubjectDC(String),

    /// Certificate Subject DN Qualifier (KMIP 2.1 §4.6).
    CertificateSubjectDNQualifier(String),

    /// Certificate Issuer CN (KMIP 2.1 §4.6).
    CertificateIssuerCN(String),

    /// Certificate Issuer O (KMIP 2.1 §4.6).
    CertificateIssuerO(String),

    /// Certificate Issuer OU (KMIP 2.1 §4.6).
    CertificateIssuerOU(String),

    /// Certificate Issuer Email (KMIP 2.1 §4.6).
    CertificateIssuerEmail(String),

    /// Certificate Issuer C (KMIP 2.1 §4.6).
    CertificateIssuerC(String),

    /// Certificate Issuer ST (KMIP 2.1 §4.6).
    CertificateIssuerST(String),

    /// Certificate Issuer L (KMIP 2.1 §4.6).
    CertificateIssuerL(String),

    /// Certificate Issuer UID (KMIP 2.1 §4.6).
    CertificateIssuerUID(String),

    /// Certificate Issuer Serial Number (KMIP 2.1 §4.6).
    CertificateIssuerSerialNumber(String),

    /// Certificate Issuer Title (KMIP 2.1 §4.6).
    CertificateIssuerTitle(String),

    /// Certificate Issuer DC (KMIP 2.1 §4.6).
    CertificateIssuerDC(String),

    /// Certificate Issuer DN Qualifier (KMIP 2.1 §4.6).
    CertificateIssuerDNQualifier(String),

    /// The Comment attribute is a text string that MAY be used to provide additional
    /// information about the object.
    Comment(String),

    /// The Compromise Date attribute contains the date and time when the Managed Object
    /// entered the Compromised state in the Object States table.
    CompromiseDate(OffsetDateTime),

    /// The Compromise Occurrence Date attribute contains the date and time when the
    /// Managed Object was first believed to be compromised.
    CompromiseOccurrenceDate(OffsetDateTime),

    /// The Contact Information attribute is a text string that MAY be used to identify
    /// or provide information about the Contact for the Managed Object.
    ContactInformation(String),

    /// The Critical attribute is a Boolean value that indicates whether the Cryptographic
    /// Usage Mask attribute should be always provided for the object.
    Critical(bool),

    /// The Cryptographic Algorithm of an object. The Cryptographic Algorithm of
    /// a Certificate object identifies the algorithm for the public key
    /// contained within the Certificate. The digital signature algorithm used
    /// to sign the Certificate is identified in the Digital Signature
    /// Algorithm attribute. This attribute SHALL be set by the server when
    /// the object is created or registered and then SHALL NOT be changed or
    /// deleted before the object is destroyed.
    CryptographicAlgorithm(CryptographicAlgorithm),

    /// The Cryptographic Domain Parameters attribute is a structure that
    /// contains fields that MAY need to be specified in the Create Key Pair
    /// Request Payload. Specific fields MAY only pertain to certain types
    /// of Managed Cryptographic Objects.
    CryptographicDomainParameters(CryptographicDomainParameters),

    /// For keys, Cryptographic Length is the length in bits of the clear-text
    /// cryptographic key material of the Managed Cryptographic Object. For
    /// certificates, Cryptographic Length is the length in bits of the public
    /// key contained within the Certificate. This attribute SHALL be set by the
    /// server when the object is created or registered, and then SHALL NOT
    /// be changed or deleted before the object is destroyed.
    CryptographicLength(i32),

    /// Contains cryptographic parameters for operations
    CryptographicParameters(CryptographicParameters),

    /// The Cryptographic Usage Mask attribute defines the cryptographic usage
    /// of a key. This is a bit mask that indicates to the client which
    /// cryptographic functions MAY be performed using the key, and which ones
    /// SHALL NOT be performed.
    CryptographicUsageMask(CryptographicUsageMask),

    /// The Deactivation Date attribute contains the date and time when the
    /// Managed Object SHALL NOT be used for any purpose, except for deletion,
    /// destruction, or re-activation.
    DeactivationDate(OffsetDateTime),

    /// The Description attribute is a string containing a description of the object.
    Description(String),

    /// The Destroy Date attribute contains the date and time when the Managed Object
    /// was destroyed.
    DestroyDate(OffsetDateTime),

    /// The Digest attribute is a structure that contains the digest value of the key
    /// or secret data (i.e., digest of the Key Material),
    /// certificate (i.e., digest of the Certificate Value),
    /// or opaque object (i.e., digest of the Opaque Data Value)
    Digest(Digest),

    /// The Digital Signature Algorithm attribute specifies the digital signature algorithm
    /// that is used with the signing key.
    DigitalSignatureAlgorithm(DigitalSignatureAlgorithm),

    /// The Extractable attribute is a Boolean that indicates whether the Managed Object
    /// may be extracted from the cryptographic device on which it is stored.
    Extractable(bool),

    /// The Fresh attribute indicates if the key value has remained unchanged
    /// since its initial generation.
    Fresh(bool),

    /// The Initial Date attribute contains the date and time when the Managed Object
    /// was first created or registered at the server.
    InitialDate(OffsetDateTime),

    /// The Key Format Type attribute is a required attribute of a
    /// Cryptographic Object. It is set by the server, but a particular Key
    /// Format Type MAY be requested by the client.
    KeyFormatType(KeyFormatType),

    /// The Key Value Location attribute indicates where the Key Value absent from the
    /// Key Block of a registered object is held.
    KeyValueLocation(KeyValueLocation),

    /// The Key Value Present attribute is a Boolean that indicates whether a key value
    /// is present in the key block.
    KeyValuePresent(bool),

    /// The Last Change Date attribute contains the date and time of the last change
    /// to the Managed Object.
    LastChangeDate(OffsetDateTime),

    /// The Lease Time attribute is the length of time in seconds that the object MAY
    /// be retained by the client. KMIP Interval type (32-bit signed integer in TTLV).
    LeaseTime(Interval),

    /// The Link attribute is a structure used to create a link from one Managed
    /// Cryptographic Object to another, closely related target Managed
    /// Cryptographic Object.
    Link(Link),

    /// The Name attribute is a structure used to identify and locate the object.
    /// The Name attribute MUST contain the Name Value. The Name Value member is
    /// either a Text String or Enumeration.
    Name(Name),

    /// The Never Extractable attribute is a Boolean that indicates whether the key material
    /// of a Symmetric Key, Private Key, or Secret Data object has never been extractable.
    NeverExtractable(bool),

    /// The NIST Key Type attribute is used to identify the key type used with the
    /// NIST SP 800-56 and SP 800-108 operations.
    #[serde(rename = "NISTKeyType", alias = "NistKeyType")]
    NistKeyType(NistKeyType),

    /// The Object Group attribute is a Text String that MAY be used to identify a group
    /// of objects.
    ObjectGroup(String),

    /// The Object Group Member attribute is an enumeration that indicates how the
    /// object is a member of an object group.
    ObjectGroupMember(ObjectGroupMember),

    /// The Object Type of a Managed Object (e.g., public key, private key,
    /// symmetric key, etc.) SHALL be set by the server when the object is
    /// created or registered and then SHALL NOT be changed or deleted before
    /// the object is destroyed.
    ObjectType(ObjectType),

    /// The Opaque Data Type attribute is an enumeration that indicates the type of opaque
    /// data contained in the value of the opaque data attribute.
    OpaqueDataType(OpaqueDataType),

    /// The Original Creation Date attribute contains the date and time the object
    /// was created by the client that first created it.
    OriginalCreationDate(OffsetDateTime),

    /// The PKCS#12 Friendly Name attribute is a string used to identify the key
    /// material stored within a PKCS#12 object.
    #[serde(rename = "PKCS12FriendlyName", alias = "Pkcs12FriendlyName")]
    Pkcs12FriendlyName(String),

    /// The Process Start Date attribute is the date and time that a managed object
    /// is considered to enter the processing state.
    ProcessStartDate(OffsetDateTime),

    /// The Protect Stop Date attribute is the date and time that a managed object
    /// is considered to enter the protected state.
    ProtectStopDate(OffsetDateTime),

    /// The Protection Level attribute indicates the level of protection required for a object.
    ProtectionLevel(ProtectionLevel),

    /// The Protection Period attribute is the length of time in seconds that the
    /// object MAY be protected.
    #[serde(serialize_with = "crate::ttlv::interval::serialize_secs_lenient")]
    ProtectionPeriod(i64),

    /// The Protection Storage Mask attribute identifies a required storage protection.
    #[serde(alias = "ProtectionStorageMasks")]
    ProtectionStorageMask(ProtectionStorageMasks),

    /// The Quantum Safe attribute is a Boolean that indicates whether the key is
    /// quantum safe or not.
    QuantumSafe(bool),

    /// The Random Number Generator attribute is a structure that contains the details
    /// of the random number generation.
    RandomNumberGenerator(RandomNumberGenerator),

    /// The Revocation Reason attribute is a structure used to indicate why the
    /// Managed Object was revoked.
    RevocationReason(RevocationReason),

    /// If set to True, specifies the Managed Object will be automatically rotated by the server
    /// using the Rotate Interval (KMIP 2.1 §4.48).
    RotateAutomatic(bool),

    /// The Rotate Date attribute specifies the date and time for the last rotation
    /// of a Managed Cryptographic Object. The Rotate Date attribute SHALL be set by
    /// the server when the Rotate operation successfully completes.
    RotateDate(OffsetDateTime),

    /// The Rotate Generation attribute specifies the generation of the last rotation
    /// of a Managed Cryptographic Object. The Rotate Generation attribute SHALL be set
    /// by the server when the Rotate operation successfully completes.
    RotateGeneration(i32),

    /// The Rotate Interval attribute specifies the interval between rotations of a
    /// Managed Cryptographic Object, measured in seconds.
    #[serde(serialize_with = "crate::ttlv::interval::serialize_secs_lenient")]
    RotateInterval(i64),

    /// If set to True, specifies the Managed Object is the most recent object of the set of
    /// rotated Managed Objects (KMIP 2.1 §4.52). Set by the server; not modifiable by client.
    RotateLatest(bool),

    /// The Rotate Name attribute identifies a set of managed objects that have been
    /// rotated ([KMIP 2.1], Section 4.53, "Rotate Name").
    RotateName(RotateName),

    /// The Rotate Offset attribute specifies the time offset between the Creation
    /// Date and the Rotation Date of a Managed Cryptographic Object, measured in
    /// seconds.
    #[serde(serialize_with = "crate::ttlv::interval::serialize_secs_lenient")]
    RotateOffset(i64),

    /// If True then the server SHALL prevent the object value being retrieved (via the Get operation) unless it is
    /// wrapped by another key. The server SHALL set the value to False if the value is not provided by the
    /// client.
    Sensitive(bool),

    /// The Short Unique Identifier attribute is used for compact identification of objects.
    #[serde(serialize_with = "crate::ttlv::short_uid::serialize_hex_as_bytes")]
    ShortUniqueIdentifier(String),

    /// The State attribute indicates the current state of a Managed Object.
    State(State),

    /// The Unique Identifier is generated by the key management system
    /// to uniquely identify a Managed Object. It is only REQUIRED to be unique
    /// within the identifier space managed by a single key management system,
    /// however this identifier SHOULD be globally unique.
    UniqueIdentifier(UniqueIdentifier),

    /// The Usage Limits attribute is a mechanism for limiting the usage of a
    /// Managed Cryptographic Object.
    UsageLimits(UsageLimits),

    /// A vendor specific Attribute is a structure used for sending and
    /// receiving a Managed Object attribute. The Vendor Identification and
    /// Attribute Name are text-strings that are used to identify the attribute.
    #[serde(rename = "Attribute")]
    VendorAttribute(VendorAttribute),

    /// The X.509 Certificate Identifier attribute is the X.509 certificate identifier
    /// stored in the Issuer and Serial Number attributes from the X.509 Certificate
    /// Issuer and the X.509 Certificate Serial Number.
    X509CertificateIdentifier(X509CertificateIdentifier),

    /// The X.509 Certificate Issuer attribute is the Distinguished Name of the
    /// Certificate Authority that issued the certificate.
    X509CertificateIssuer(String),

    /// The X.509 Certificate Subject attribute is the Distinguished Name of the
    /// entity associated with the public key contained in the certificate.
    X509CertificateSubject(String),
}

impl Attribute {
    /// The `Attributes` field name and value when this is one of the Date attributes a Locate
    /// range can restrict (see `LOCATE_DATE_ATTRIBUTES`).
    #[must_use]
    pub const fn as_date(&self) -> Option<(&'static str, OffsetDateTime)> {
        Some(match self {
            Self::ActivationDate(d) => ("ActivationDate", *d),
            Self::ArchiveDate(d) => ("ArchiveDate", *d),
            Self::CompromiseDate(d) => ("CompromiseDate", *d),
            Self::CompromiseOccurrenceDate(d) => ("CompromiseOccurrenceDate", *d),
            Self::DeactivationDate(d) => ("DeactivationDate", *d),
            Self::DestroyDate(d) => ("DestroyDate", *d),
            Self::InitialDate(d) => ("InitialDate", *d),
            Self::LastChangeDate(d) => ("LastChangeDate", *d),
            Self::OriginalCreationDate(d) => ("OriginalCreationDate", *d),
            Self::ProcessStartDate(d) => ("ProcessStartDate", *d),
            Self::ProtectStopDate(d) => ("ProtectStopDate", *d),
            Self::RotateDate(d) => ("RotateDate", *d),
            _ => return None,
        })
    }

    /// Existing KMIP 2.1 tag, or `None` for vendor attributes and legacy `AttributeIndex`.
    #[must_use]
    pub const fn tag(&self) -> Option<Tag> {
        match self {
            Self::ActivationDate(_) => Some(Tag::ActivationDate),
            Self::AlternativeName(_) => Some(Tag::AlternativeName),
            Self::AlwaysSensitive(_) => Some(Tag::AlwaysSensitive),
            Self::ApplicationSpecificInformation(_) => Some(Tag::ApplicationSpecificInformation),
            Self::ArchiveDate(_) => Some(Tag::ArchiveDate),
            Self::CertificateAttributes(_) => Some(Tag::CertificateAttributes),
            Self::CertificateType(_) => Some(Tag::CertificateType),
            Self::CertificateLength(_) => Some(Tag::CertificateLength),
            Self::CertificateSubjectCN(_) => Some(Tag::CertificateSubjectCN),
            Self::CertificateSubjectO(_) => Some(Tag::CertificateSubjectO),
            Self::CertificateSubjectOU(_) => Some(Tag::CertificateSubjectOU),
            Self::CertificateSubjectEmail(_) => Some(Tag::CertificateSubjectEmail),
            Self::CertificateSubjectC(_) => Some(Tag::CertificateSubjectC),
            Self::CertificateSubjectST(_) => Some(Tag::CertificateSubjectST),
            Self::CertificateSubjectL(_) => Some(Tag::CertificateSubjectL),
            Self::CertificateSubjectUID(_) => Some(Tag::CertificateSubjectUID),
            Self::CertificateSubjectSerialNumber(_) => Some(Tag::CertificateSubjectSerialNumber),
            Self::CertificateSubjectTitle(_) => Some(Tag::CertificateSubjectTitle),
            Self::CertificateSubjectDC(_) => Some(Tag::CertificateSubjectDC),
            Self::CertificateSubjectDNQualifier(_) => Some(Tag::CertificateSubjectDNQualifier),
            Self::CertificateIssuerCN(_) => Some(Tag::CertificateIssuerCN),
            Self::CertificateIssuerO(_) => Some(Tag::CertificateIssuerO),
            Self::CertificateIssuerOU(_) => Some(Tag::CertificateIssuerOU),
            Self::CertificateIssuerEmail(_) => Some(Tag::CertificateIssuerEmail),
            Self::CertificateIssuerC(_) => Some(Tag::CertificateIssuerC),
            Self::CertificateIssuerST(_) => Some(Tag::CertificateIssuerST),
            Self::CertificateIssuerL(_) => Some(Tag::CertificateIssuerL),
            Self::CertificateIssuerUID(_) => Some(Tag::CertificateIssuerUID),
            Self::CertificateIssuerSerialNumber(_) => Some(Tag::CertificateIssuerSerialNumber),
            Self::CertificateIssuerTitle(_) => Some(Tag::CertificateIssuerTitle),
            Self::CertificateIssuerDC(_) => Some(Tag::CertificateIssuerDC),
            Self::CertificateIssuerDNQualifier(_) => Some(Tag::CertificateIssuerDNQualifier),
            Self::Comment(_) => Some(Tag::Comment),
            Self::CompromiseDate(_) => Some(Tag::CompromiseDate),
            Self::CompromiseOccurrenceDate(_) => Some(Tag::CompromiseOccurrenceDate),
            Self::ContactInformation(_) => Some(Tag::ContactInformation),
            Self::Critical(_) => Some(Tag::CriticalityIndicator),
            Self::CryptographicAlgorithm(_) => Some(Tag::CryptographicAlgorithm),
            Self::CryptographicDomainParameters(_) => Some(Tag::CryptographicDomainParameters),
            Self::CryptographicLength(_) => Some(Tag::CryptographicLength),
            Self::CryptographicParameters(_) => Some(Tag::CryptographicParameters),
            Self::CryptographicUsageMask(_) => Some(Tag::CryptographicUsageMask),
            Self::DeactivationDate(_) => Some(Tag::DeactivationDate),
            Self::Description(_) => Some(Tag::Description),
            Self::DestroyDate(_) => Some(Tag::DestroyDate),
            Self::Digest(_) => Some(Tag::Digest),
            Self::DigitalSignatureAlgorithm(_) => Some(Tag::DigitalSignatureAlgorithm),
            Self::Extractable(_) => Some(Tag::Extractable),
            Self::Fresh(_) => Some(Tag::Fresh),
            Self::InitialDate(_) => Some(Tag::InitialDate),
            Self::KeyFormatType(_) => Some(Tag::KeyFormatType),
            Self::KeyValueLocation(_) => Some(Tag::KeyValueLocation),
            Self::KeyValuePresent(_) => Some(Tag::KeyValuePresent),
            Self::LastChangeDate(_) => Some(Tag::LastChangeDate),
            Self::LeaseTime(_) => Some(Tag::LeaseTime),
            Self::Link(_) => Some(Tag::Link),
            Self::Name(_) => Some(Tag::Name),
            Self::NeverExtractable(_) => Some(Tag::NeverExtractable),
            Self::NistKeyType(_) => Some(Tag::NISTKeyType),
            Self::ObjectGroup(_) => Some(Tag::ObjectGroup),
            Self::ObjectGroupMember(_) => Some(Tag::ObjectGroupMember),
            Self::ObjectType(_) => Some(Tag::ObjectType),
            Self::OpaqueDataType(_) => Some(Tag::OpaqueDataType),
            Self::OriginalCreationDate(_) => Some(Tag::OriginalCreationDate),
            Self::Pkcs12FriendlyName(_) => Some(Tag::PKCS12FriendlyName),
            Self::ProcessStartDate(_) => Some(Tag::ProcessStartDate),
            Self::ProtectStopDate(_) => Some(Tag::ProtectStopDate),
            Self::ProtectionLevel(_) => Some(Tag::ProtectionLevel),
            Self::ProtectionPeriod(_) => Some(Tag::ProtectionPeriod),
            Self::ProtectionStorageMask(_) => Some(Tag::ProtectionStorageMask),
            Self::QuantumSafe(_) => Some(Tag::QuantumSafe),
            Self::RandomNumberGenerator(_) => Some(Tag::RandomNumberGenerator),
            Self::RevocationReason(_) => Some(Tag::RevocationReason),
            Self::RotateAutomatic(_) => Some(Tag::RotateAutomatic),
            Self::RotateDate(_) => Some(Tag::RotateDate),
            Self::RotateGeneration(_) => Some(Tag::RotateGeneration),
            Self::RotateInterval(_) => Some(Tag::RotateInterval),
            Self::RotateLatest(_) => Some(Tag::RotateLatest),
            Self::RotateName(_) => Some(Tag::RotateName),
            Self::RotateOffset(_) => Some(Tag::RotateOffset),
            Self::Sensitive(_) => Some(Tag::Sensitive),
            Self::ShortUniqueIdentifier(_) => Some(Tag::ShortUniqueIdentifier),
            Self::State(_) => Some(Tag::State),
            Self::UniqueIdentifier(_) => Some(Tag::UniqueIdentifier),
            Self::UsageLimits(_) => Some(Tag::UsageLimits),
            Self::AttributeIndex(_) | Self::VendorAttribute(_) => None,
            Self::X509CertificateIdentifier(_) => Some(Tag::X509CertificateIdentifier),
            Self::X509CertificateIssuer(_) => Some(Tag::X509CertificateIssuer),
            Self::X509CertificateSubject(_) => Some(Tag::X509CertificateSubject),
        }
    }
}

impl From<Attributes> for Vec<Attribute> {
    fn from(attributes: Attributes) -> Self {
        let mut vec = Self::new();
        if let Some(activation_date) = attributes.activation_date {
            vec.push(Attribute::ActivationDate(activation_date));
        }
        if let Some(alternative_name) = attributes.alternative_name {
            vec.push(Attribute::AlternativeName(alternative_name));
        }
        if let Some(always_sensitive) = attributes.always_sensitive {
            vec.push(Attribute::AlwaysSensitive(always_sensitive));
        }
        for asi in attributes
            .application_specific_information
            .into_iter()
            .flatten()
        {
            vec.push(Attribute::ApplicationSpecificInformation(asi));
        }
        if let Some(archive_date) = attributes.archive_date {
            vec.push(Attribute::ArchiveDate(archive_date));
        }
        if let Some(attribute_index) = attributes.attribute_index {
            vec.push(Attribute::AttributeIndex(attribute_index));
        }
        if let Some(certificate_attributes) = attributes.certificate_attributes {
            vec.push(Attribute::CertificateAttributes(certificate_attributes));
        }
        if let Some(certificate_type) = attributes.certificate_type {
            vec.push(Attribute::CertificateType(certificate_type));
        }
        if let Some(certificate_length) = attributes.certificate_length {
            vec.push(Attribute::CertificateLength(certificate_length));
        }
        if let Some(value) = attributes.certificate_subject_cn {
            vec.push(Attribute::CertificateSubjectCN(value));
        }
        if let Some(value) = attributes.certificate_subject_o {
            vec.push(Attribute::CertificateSubjectO(value));
        }
        if let Some(value) = attributes.certificate_subject_ou {
            vec.push(Attribute::CertificateSubjectOU(value));
        }
        if let Some(value) = attributes.certificate_subject_email {
            vec.push(Attribute::CertificateSubjectEmail(value));
        }
        if let Some(value) = attributes.certificate_subject_c {
            vec.push(Attribute::CertificateSubjectC(value));
        }
        if let Some(value) = attributes.certificate_subject_st {
            vec.push(Attribute::CertificateSubjectST(value));
        }
        if let Some(value) = attributes.certificate_subject_l {
            vec.push(Attribute::CertificateSubjectL(value));
        }
        if let Some(value) = attributes.certificate_subject_uid {
            vec.push(Attribute::CertificateSubjectUID(value));
        }
        if let Some(value) = attributes.certificate_subject_serial_number {
            vec.push(Attribute::CertificateSubjectSerialNumber(value));
        }
        if let Some(value) = attributes.certificate_subject_title {
            vec.push(Attribute::CertificateSubjectTitle(value));
        }
        if let Some(value) = attributes.certificate_subject_dc {
            vec.push(Attribute::CertificateSubjectDC(value));
        }
        if let Some(value) = attributes.certificate_subject_dn_qualifier {
            vec.push(Attribute::CertificateSubjectDNQualifier(value));
        }
        if let Some(value) = attributes.certificate_issuer_cn {
            vec.push(Attribute::CertificateIssuerCN(value));
        }
        if let Some(value) = attributes.certificate_issuer_o {
            vec.push(Attribute::CertificateIssuerO(value));
        }
        if let Some(value) = attributes.certificate_issuer_ou {
            vec.push(Attribute::CertificateIssuerOU(value));
        }
        if let Some(value) = attributes.certificate_issuer_email {
            vec.push(Attribute::CertificateIssuerEmail(value));
        }
        if let Some(value) = attributes.certificate_issuer_c {
            vec.push(Attribute::CertificateIssuerC(value));
        }
        if let Some(value) = attributes.certificate_issuer_st {
            vec.push(Attribute::CertificateIssuerST(value));
        }
        if let Some(value) = attributes.certificate_issuer_l {
            vec.push(Attribute::CertificateIssuerL(value));
        }
        if let Some(value) = attributes.certificate_issuer_uid {
            vec.push(Attribute::CertificateIssuerUID(value));
        }
        if let Some(value) = attributes.certificate_issuer_serial_number {
            vec.push(Attribute::CertificateIssuerSerialNumber(value));
        }
        if let Some(value) = attributes.certificate_issuer_title {
            vec.push(Attribute::CertificateIssuerTitle(value));
        }
        if let Some(value) = attributes.certificate_issuer_dc {
            vec.push(Attribute::CertificateIssuerDC(value));
        }
        if let Some(value) = attributes.certificate_issuer_dn_qualifier {
            vec.push(Attribute::CertificateIssuerDNQualifier(value));
        }
        if let Some(comment) = attributes.comment {
            vec.push(Attribute::Comment(comment));
        }
        if let Some(compromise_date) = attributes.compromise_date {
            vec.push(Attribute::CompromiseDate(compromise_date));
        }
        if let Some(compromise_occurrence_date) = attributes.compromise_occurrence_date {
            vec.push(Attribute::CompromiseOccurrenceDate(
                compromise_occurrence_date,
            ));
        }
        if let Some(contact_information) = attributes.contact_information {
            vec.push(Attribute::ContactInformation(contact_information));
        }
        if let Some(critical) = attributes.critical {
            vec.push(Attribute::Critical(critical));
        }
        if let Some(cryptographic_algorithm) = attributes.cryptographic_algorithm {
            vec.push(Attribute::CryptographicAlgorithm(cryptographic_algorithm));
        }
        if let Some(cryptographic_domain_parameters) = attributes.cryptographic_domain_parameters {
            vec.push(Attribute::CryptographicDomainParameters(
                cryptographic_domain_parameters,
            ));
        }
        if let Some(cryptographic_length) = attributes.cryptographic_length {
            vec.push(Attribute::CryptographicLength(cryptographic_length));
        }
        if let Some(cryptographic_parameters) = attributes.cryptographic_parameters {
            vec.push(Attribute::CryptographicParameters(cryptographic_parameters));
        }
        if let Some(cryptographic_usage_mask) = attributes.cryptographic_usage_mask {
            vec.push(Attribute::CryptographicUsageMask(cryptographic_usage_mask));
        }
        if let Some(deactivation_date) = attributes.deactivation_date {
            vec.push(Attribute::DeactivationDate(deactivation_date));
        }
        if let Some(description) = attributes.description {
            vec.push(Attribute::Description(description));
        }
        if let Some(destroy_date) = attributes.destroy_date {
            vec.push(Attribute::DestroyDate(destroy_date));
        }
        for digest in attributes.digest.into_iter().flatten() {
            vec.push(Attribute::Digest(digest));
        }
        if let Some(digital_signature_algorithm) = attributes.digital_signature_algorithm {
            vec.push(Attribute::DigitalSignatureAlgorithm(
                digital_signature_algorithm,
            ));
        }
        if let Some(extractable) = attributes.extractable {
            vec.push(Attribute::Extractable(extractable));
        }
        if let Some(fresh) = attributes.fresh {
            vec.push(Attribute::Fresh(fresh));
        }
        if let Some(initial_date) = attributes.initial_date {
            vec.push(Attribute::InitialDate(initial_date));
        }
        if let Some(key_format_type) = attributes.key_format_type {
            vec.push(Attribute::KeyFormatType(key_format_type));
        }
        if let Some(key_value_location) = attributes.key_value_location {
            vec.push(Attribute::KeyValueLocation(key_value_location));
        }
        if let Some(key_value_present) = attributes.key_value_present {
            vec.push(Attribute::KeyValuePresent(key_value_present));
        }
        if let Some(last_change_date) = attributes.last_change_date {
            vec.push(Attribute::LastChangeDate(last_change_date));
        }
        if let Some(lease_time) = attributes.lease_time {
            vec.push(Attribute::LeaseTime(lease_time));
        }
        if let Some(links) = attributes.link {
            for link in links {
                vec.push(Attribute::Link(link));
            }
        }
        if let Some(names) = attributes.name {
            for name in names {
                vec.push(Attribute::Name(name));
            }
        }
        if let Some(nist_key_type) = attributes.nist_key_type {
            vec.push(Attribute::NistKeyType(nist_key_type));
        }
        if let Some(never_extractable) = attributes.never_extractable {
            vec.push(Attribute::NeverExtractable(never_extractable));
        }
        if let Some(object_group) = attributes.object_group {
            vec.push(Attribute::ObjectGroup(object_group));
        }
        if let Some(object_group_member) = attributes.object_group_member {
            vec.push(Attribute::ObjectGroupMember(object_group_member));
        }
        if let Some(object_type) = attributes.object_type {
            vec.push(Attribute::ObjectType(object_type));
        }
        if let Some(opaque_data_type) = attributes.opaque_data_type {
            vec.push(Attribute::OpaqueDataType(opaque_data_type));
        }
        if let Some(original_creation_date) = attributes.original_creation_date {
            vec.push(Attribute::OriginalCreationDate(original_creation_date));
        }
        if let Some(pkcs_12_friendly_name) = attributes.pkcs_12_friendly_name {
            vec.push(Attribute::Pkcs12FriendlyName(pkcs_12_friendly_name));
        }
        if let Some(process_start_date) = attributes.process_start_date {
            vec.push(Attribute::ProcessStartDate(process_start_date));
        }
        if let Some(protect_stop_date) = attributes.protect_stop_date {
            vec.push(Attribute::ProtectStopDate(protect_stop_date));
        }
        if let Some(protection_level) = attributes.protection_level {
            vec.push(Attribute::ProtectionLevel(protection_level));
        }
        if let Some(protection_period) = attributes.protection_period {
            vec.push(Attribute::ProtectionPeriod(protection_period));
        }
        if let Some(protection_storage_masks) = attributes.protection_storage_masks {
            vec.push(Attribute::ProtectionStorageMask(protection_storage_masks));
        }
        if let Some(quantum_safe) = attributes.quantum_safe {
            vec.push(Attribute::QuantumSafe(quantum_safe));
        }
        if let Some(random_number_generator) = attributes.random_number_generator {
            vec.push(Attribute::RandomNumberGenerator(random_number_generator));
        }
        if let Some(revocation_reason) = attributes.revocation_reason {
            vec.push(Attribute::RevocationReason(revocation_reason));
        }
        if let Some(rotate_automatic) = attributes.rotate_automatic {
            vec.push(Attribute::RotateAutomatic(rotate_automatic));
        }
        if let Some(rotate_date) = attributes.rotate_date {
            vec.push(Attribute::RotateDate(rotate_date));
        }
        if let Some(rotate_generation) = attributes.rotate_generation {
            vec.push(Attribute::RotateGeneration(rotate_generation));
        }
        if let Some(rotate_interval) = attributes.rotate_interval {
            vec.push(Attribute::RotateInterval(rotate_interval));
        }
        if let Some(rotate_latest) = attributes.rotate_latest {
            vec.push(Attribute::RotateLatest(rotate_latest));
        }
        if let Some(rotate_name) = attributes.rotate_name {
            vec.push(Attribute::RotateName(rotate_name));
        }
        if let Some(rotate_offset) = attributes.rotate_offset {
            vec.push(Attribute::RotateOffset(rotate_offset));
        }
        if let Some(sensitive) = attributes.sensitive {
            vec.push(Attribute::Sensitive(sensitive));
        }
        if let Some(short_unique_identifier) = attributes.short_unique_identifier {
            vec.push(Attribute::ShortUniqueIdentifier(short_unique_identifier));
        }
        if let Some(state) = attributes.state {
            vec.push(Attribute::State(state));
        }
        if let Some(unique_identifier) = attributes.unique_identifier {
            vec.push(Attribute::UniqueIdentifier(unique_identifier));
        }
        if let Some(usage_limits) = attributes.usage_limits {
            vec.push(Attribute::UsageLimits(usage_limits));
        }
        if let Some(vendor_attributes) = attributes.vendor_attributes {
            for vendor_attribute in vendor_attributes {
                vec.push(Attribute::VendorAttribute(vendor_attribute));
            }
        }
        if let Some(x_509_certificate_identifier) = attributes.x_509_certificate_identifier {
            vec.push(Attribute::X509CertificateIdentifier(
                x_509_certificate_identifier,
            ));
        }
        if let Some(x_509_certificate_issuer) = attributes.x_509_certificate_issuer {
            vec.push(Attribute::X509CertificateIssuer(x_509_certificate_issuer));
        }
        if let Some(x_509_certificate_subject) = attributes.x_509_certificate_subject {
            vec.push(Attribute::X509CertificateSubject(x_509_certificate_subject));
        }
        vec
    }
}

impl From<Vec<Attribute>> for Attributes {
    fn from(attributes: Vec<Attribute>) -> Self {
        let mut attrs = Self::default();
        for attribute in attributes {
            match attribute {
                Attribute::ActivationDate(value) => attrs.activation_date = Some(value),
                Attribute::AlternativeName(value) => attrs.alternative_name = Some(value),
                Attribute::AlwaysSensitive(value) => attrs.always_sensitive = Some(value),
                Attribute::ApplicationSpecificInformation(value) => attrs
                    .application_specific_information
                    .get_or_insert_with(Vec::new)
                    .push(value),
                Attribute::ArchiveDate(value) => attrs.archive_date = Some(value),
                Attribute::AttributeIndex(value) => attrs.attribute_index = Some(value),
                Attribute::CertificateAttributes(value) => {
                    attrs.certificate_attributes = Some(value);
                }
                Attribute::CertificateType(value) => attrs.certificate_type = Some(value),
                Attribute::CertificateLength(value) => attrs.certificate_length = Some(value),
                Attribute::CertificateSubjectCN(value) => {
                    attrs.certificate_subject_cn = Some(value);
                }
                Attribute::CertificateSubjectO(value) => attrs.certificate_subject_o = Some(value),
                Attribute::CertificateSubjectOU(value) => {
                    attrs.certificate_subject_ou = Some(value);
                }
                Attribute::CertificateSubjectEmail(value) => {
                    attrs.certificate_subject_email = Some(value);
                }
                Attribute::CertificateSubjectC(value) => attrs.certificate_subject_c = Some(value),
                Attribute::CertificateSubjectST(value) => {
                    attrs.certificate_subject_st = Some(value);
                }
                Attribute::CertificateSubjectL(value) => attrs.certificate_subject_l = Some(value),
                Attribute::CertificateSubjectUID(value) => {
                    attrs.certificate_subject_uid = Some(value);
                }
                Attribute::CertificateSubjectSerialNumber(value) => {
                    attrs.certificate_subject_serial_number = Some(value);
                }
                Attribute::CertificateSubjectTitle(value) => {
                    attrs.certificate_subject_title = Some(value);
                }
                Attribute::CertificateSubjectDC(value) => {
                    attrs.certificate_subject_dc = Some(value);
                }
                Attribute::CertificateSubjectDNQualifier(value) => {
                    attrs.certificate_subject_dn_qualifier = Some(value);
                }
                Attribute::CertificateIssuerCN(value) => attrs.certificate_issuer_cn = Some(value),
                Attribute::CertificateIssuerO(value) => attrs.certificate_issuer_o = Some(value),
                Attribute::CertificateIssuerOU(value) => attrs.certificate_issuer_ou = Some(value),
                Attribute::CertificateIssuerEmail(value) => {
                    attrs.certificate_issuer_email = Some(value);
                }
                Attribute::CertificateIssuerC(value) => attrs.certificate_issuer_c = Some(value),
                Attribute::CertificateIssuerST(value) => attrs.certificate_issuer_st = Some(value),
                Attribute::CertificateIssuerL(value) => attrs.certificate_issuer_l = Some(value),
                Attribute::CertificateIssuerUID(value) => {
                    attrs.certificate_issuer_uid = Some(value);
                }
                Attribute::CertificateIssuerSerialNumber(value) => {
                    attrs.certificate_issuer_serial_number = Some(value);
                }
                Attribute::CertificateIssuerTitle(value) => {
                    attrs.certificate_issuer_title = Some(value);
                }
                Attribute::CertificateIssuerDC(value) => attrs.certificate_issuer_dc = Some(value),
                Attribute::CertificateIssuerDNQualifier(value) => {
                    attrs.certificate_issuer_dn_qualifier = Some(value);
                }
                Attribute::Comment(value) => attrs.comment = Some(value),
                Attribute::CompromiseDate(value) => attrs.compromise_date = Some(value),
                Attribute::CompromiseOccurrenceDate(value) => {
                    attrs.compromise_occurrence_date = Some(value);
                }
                Attribute::ContactInformation(value) => attrs.contact_information = Some(value),
                Attribute::Critical(value) => attrs.critical = Some(value),
                Attribute::CryptographicAlgorithm(value) => {
                    attrs.cryptographic_algorithm = Some(value);
                }
                Attribute::CryptographicDomainParameters(value) => {
                    attrs.cryptographic_domain_parameters = Some(value);
                }
                Attribute::CryptographicLength(value) => attrs.cryptographic_length = Some(value),
                Attribute::CryptographicParameters(value) => {
                    attrs.cryptographic_parameters = Some(value);
                }
                Attribute::CryptographicUsageMask(value) => {
                    attrs.cryptographic_usage_mask = Some(value);
                }
                Attribute::DeactivationDate(value) => attrs.deactivation_date = Some(value),
                Attribute::Description(value) => attrs.description = Some(value),
                Attribute::DestroyDate(value) => attrs.destroy_date = Some(value),
                Attribute::Digest(value) => attrs.digest.get_or_insert_with(Vec::new).push(value),
                Attribute::DigitalSignatureAlgorithm(value) => {
                    attrs.digital_signature_algorithm = Some(value);
                }
                Attribute::Extractable(value) => attrs.extractable = Some(value),
                Attribute::Fresh(value) => attrs.fresh = Some(value),
                Attribute::InitialDate(value) => attrs.initial_date = Some(value),
                Attribute::KeyFormatType(value) => attrs.key_format_type = Some(value),
                Attribute::KeyValueLocation(value) => attrs.key_value_location = Some(value),
                Attribute::KeyValuePresent(value) => attrs.key_value_present = Some(value),
                Attribute::LastChangeDate(value) => attrs.last_change_date = Some(value),
                Attribute::LeaseTime(value) => attrs.lease_time = Some(value),
                Attribute::Link(value) => {
                    attrs.link.get_or_insert_with(Vec::new).push(value);
                }
                Attribute::Name(value) => {
                    attrs.name.get_or_insert_with(Vec::new).push(value);
                }
                Attribute::NistKeyType(value) => attrs.nist_key_type = Some(value),
                Attribute::ObjectGroup(value) => attrs.object_group = Some(value),
                Attribute::ObjectGroupMember(value) => attrs.object_group_member = Some(value),
                Attribute::ObjectType(value) => attrs.object_type = Some(value),
                Attribute::OpaqueDataType(value) => attrs.opaque_data_type = Some(value),
                Attribute::OriginalCreationDate(value) => {
                    attrs.original_creation_date = Some(value);
                }
                Attribute::Pkcs12FriendlyName(value) => attrs.pkcs_12_friendly_name = Some(value),
                Attribute::ProcessStartDate(value) => attrs.process_start_date = Some(value),
                Attribute::ProtectStopDate(value) => attrs.protect_stop_date = Some(value),
                Attribute::ProtectionLevel(value) => attrs.protection_level = Some(value),
                Attribute::ProtectionPeriod(value) => attrs.protection_period = Some(value),
                Attribute::ProtectionStorageMask(value) => {
                    attrs.protection_storage_masks = Some(value);
                }
                Attribute::QuantumSafe(value) => attrs.quantum_safe = Some(value),
                Attribute::RandomNumberGenerator(value) => {
                    attrs.random_number_generator = Some(value);
                }
                Attribute::RevocationReason(value) => attrs.revocation_reason = Some(value),
                Attribute::RotateAutomatic(value) => attrs.rotate_automatic = Some(value),
                Attribute::RotateDate(value) => attrs.rotate_date = Some(value),
                Attribute::RotateGeneration(value) => attrs.rotate_generation = Some(value),
                Attribute::RotateInterval(value) => attrs.rotate_interval = Some(value),
                Attribute::RotateLatest(value) => attrs.rotate_latest = Some(value),
                Attribute::RotateName(value) => attrs.rotate_name = Some(value),
                Attribute::RotateOffset(value) => attrs.rotate_offset = Some(value),
                Attribute::Sensitive(value) => attrs.sensitive = Some(value),
                Attribute::ShortUniqueIdentifier(value) => {
                    attrs.short_unique_identifier = Some(value);
                }
                Attribute::State(value) => attrs.state = Some(value),
                Attribute::UniqueIdentifier(value) => attrs.unique_identifier = Some(value),
                Attribute::UsageLimits(value) => attrs.usage_limits = Some(value),
                Attribute::VendorAttribute(value) => {
                    attrs
                        .vendor_attributes
                        .get_or_insert_with(Vec::new)
                        .push(value);
                }
                Attribute::X509CertificateIdentifier(value) => {
                    attrs.x_509_certificate_identifier = Some(value);
                }
                Attribute::X509CertificateIssuer(value) => {
                    attrs.x_509_certificate_issuer = Some(value);
                }
                Attribute::X509CertificateSubject(value) => {
                    attrs.x_509_certificate_subject = Some(value);
                }
                // Map NeverExtractable to the Attributes field
                Attribute::NeverExtractable(value) => {
                    attrs.never_extractable = Some(value);
                }
            }
        }
        attrs
    }
}

impl Attributes {
    // ─── Key rotation helpers ──────────────────────────────────────────────────

    /// Return a clean copy of these attributes suitable for use as input to
    /// `Create` / `CreateKeyPair` when generating a rotation replacement.
    ///
    /// Strips identity fields, lifecycle dates, rotation metadata, and vendor
    /// tags that must not leak from the old key into the new key's generation
    /// request. Cryptographic parameters (algorithm, length, domain parameters)
    /// are preserved so the replacement key has identical cryptographic properties.
    #[must_use]
    pub fn clean_for_generation(&self, vendor_id: &str) -> Self {
        let mut attrs = self.clone();
        // Identity — the new key gets its own UID and links
        attrs.unique_identifier = None;
        attrs.link = None;
        attrs.name = None;
        // Lifecycle dates — must not leak from old key
        attrs.initial_date = None;
        attrs.last_change_date = None;
        attrs.activation_date = None;
        attrs.deactivation_date = None;
        attrs.destroy_date = None;
        attrs.compromise_date = None;
        attrs.compromise_occurrence_date = None;
        // Only an Archive of the new key sets its Archive Date (KMIP 2.1 §4.5)
        attrs.archive_date = None;
        // Generation format — let Create/CreateKeyPair choose
        attrs.key_format_type = None;
        // Rotation metadata — new key starts fresh; server re-stamps these
        attrs.rotate_interval = None;
        attrs.rotate_name = None;
        attrs.rotate_offset = None;
        // rotate_generation / rotate_latest / rotate_date are server-managed:
        // clear them so the outer-metadata values set by set_rotation_metadata_from
        // are not blocked by the merge(overwrite=false) in GetAttributes.
        attrs.rotate_generation = None;
        attrs.rotate_latest = None;
        attrs.rotate_date = None;
        // Vendor tags — assigned fresh by Create
        drop(attrs.remove_tags(vendor_id));
        attrs
    }

    /// Update these (old) attributes to record that they have been replaced.
    ///
    /// Per KMIP 1.4 §4.4 Table 173 / §4.5 Table 177 / §4.8 Table 187:
    /// - Sets `ReplacementObjectLink` → new key UID
    /// - Removes the Name attribute (transferred to the replacement)
    /// - Updates Last Change Date to now
    /// - When `deactivate` is set (the object is Active), sets the Deactivation Date to
    ///   now; KMIP 2.1 §4.18 forbids changing it in any other state.
    pub fn retire_for_replacement(
        &mut self,
        new_uid: &str,
        deactivate: bool,
    ) -> Result<(), KmipError> {
        let now = time_normalize()?;
        self.set_link(
            LinkType::ReplacementObjectLink,
            LinkedObjectIdentifier::TextString(new_uid.to_owned()),
        );
        self.name = None;
        if deactivate {
            self.deactivation_date = Some(now);
        }
        self.last_change_date = Some(now);
        Ok(())
    }

    /// Set rotation metadata on these (new) attributes based on the old key's attributes.
    ///
    /// Per the auto-rotation spec (Manual rekey table):
    /// - `rotate_generation` = old value + 1
    /// - `rotate_date` = now
    /// - `rotate_interval` = 0 (manual rekey does not inherit the policy)
    /// - `rotate_name` = inherited from old key (required for keyset resolution)
    /// - `rotate_offset` = None (cleared for manual rekey)
    /// - `rotate_latest` = true (new key is the latest in the keyset)
    pub fn set_rotation_metadata_from(&mut self, old: &Self) -> Result<(), KmipError> {
        self.rotate_generation = Some(old.rotate_generation.unwrap_or(0) + 1);
        self.rotate_date = Some(time_normalize()?);
        // Manual rekey: do not inherit the rotation policy — user must re-arm explicitly
        self.rotate_interval = Some(0);
        // Inherit rotate_name so keyset resolution can find the new key
        self.rotate_name.clone_from(&old.rotate_name);
        self.rotate_offset = None;
        // Mark the new key as the latest in the keyset
        self.rotate_latest = Some(true);
        Ok(())
    }

    /// Clear rotation flags after this key is retired as part of a rekey.
    ///
    /// - `rotate_interval` = 0 (prevent the scheduler from picking it up again)
    /// - `rotate_latest` = false (the old key is no longer the latest in the keyset)
    /// - `rotate_generation` = 0 if unset (ensure gen-0 is queryable)
    pub const fn clear_rotation_flags(&mut self) {
        self.rotate_interval = Some(0);
        self.rotate_latest = Some(false);
        if self.rotate_generation.is_none() {
            self.rotate_generation = Some(0);
        }
    }

    /// Validate that the request attributes do not attempt to change cryptographic parameters.
    ///
    /// `ReKeyKeyPair` must preserve the algorithm, curve, and key length of the original key
    /// pair. Changing these requires a new `CreateKeyPair` operation instead.
    ///
    /// The `attrs_iter` yields each `Option<&Attributes>` from the request (up to three for
    /// `ReKeyKeyPair`).
    pub fn validate_no_crypto_param_change<'a>(
        &self,
        attrs_iter: impl IntoIterator<Item = Option<&'a Self>> + Clone,
        operation_name: &str,
    ) -> Result<(), KmipError> {
        self.validate_same_algorithm_and_curve(attrs_iter.clone(), operation_name)?;
        for req_attrs in attrs_iter.into_iter().flatten() {
            if let Some(len) = req_attrs.cryptographic_length
                && self.cryptographic_length.is_some()
                && self.cryptographic_length != Some(len)
            {
                return Err(KmipError::InvalidKmip21Value(
                    ErrorReason::Invalid_Field,
                    format!(
                        "{operation_name}: changing the cryptographic length is not allowed. \
                             Use Create/CreateKeyPair for a different key size."
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Validate that the request attributes keep the algorithm and recommended curve.
    ///
    /// A symmetric `ReKey` is "analogous to the Create operation" (KMIP 2.1 §6.1.46) and may
    /// request a new Cryptographic Length, but a different algorithm or curve is a different
    /// kind of key: it requires a new `Create` or `CreateKeyPair`.
    pub fn validate_same_algorithm_and_curve<'a>(
        &self,
        attrs_iter: impl IntoIterator<Item = Option<&'a Self>>,
        operation_name: &str,
    ) -> Result<(), KmipError> {
        for req_attrs in attrs_iter.into_iter().flatten() {
            if let Some(algo) = req_attrs.cryptographic_algorithm
                && self.cryptographic_algorithm != Some(algo)
            {
                return Err(KmipError::InvalidKmip21Value(
                    ErrorReason::Invalid_Field,
                    format!(
                        "{operation_name}: changing the cryptographic algorithm is not \
                             allowed. Use Create/CreateKeyPair for a different algorithm."
                    ),
                ));
            }
            if let Some(ref cdp) = req_attrs.cryptographic_domain_parameters
                && let Some(ref existing_cdp) = self.cryptographic_domain_parameters
                && cdp.recommended_curve.is_some()
                && cdp.recommended_curve != existing_cdp.recommended_curve
            {
                return Err(KmipError::InvalidKmip21Value(
                    ErrorReason::Invalid_Field,
                    format!(
                        "{operation_name}: changing the recommended curve is not allowed. \
                                 Use Create/CreateKeyPair for a different curve."
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Create replacement attributes for a new key based on these (old) attributes.
    ///
    /// Per KMIP 2.1 Tables 298/303/304 (Re-certify / Re-key / Re-key Key Pair):
    /// - Copies attributes from the existing key
    /// - Removes stale unique identifier, links, and the Destroy Date, Compromise Dates
    ///   and Revocation Reason
    /// - Sets `ReplacedObjectLink` → old key UID
    /// - Without `offset` (seconds), keeps the Activation, Process Start, Protect Stop and
    ///   Deactivation Dates of the existing key; with `offset`, the Activation Date is
    ///   `now + offset` and the other dates are shifted by the same amount as the
    ///   Activation Date
    /// - The Usage Limits Count is reset to the Usage Limits Total
    pub fn for_replacement(&self, old_uid: &str, offset: Option<i64>) -> Result<Self, KmipError> {
        let now = time_normalize()?;
        let mut new_attrs = self.clone();

        // Clear fields that must not be set on the replacement key
        new_attrs.unique_identifier = None;
        new_attrs.destroy_date = None;
        new_attrs.compromise_date = None;
        new_attrs.compromise_occurrence_date = None;
        new_attrs.revocation_reason = None;
        // Only an Archive of the new key sets its Archive Date (KMIP 2.1 §4.5)
        new_attrs.archive_date = None;

        // Remove any existing replacement/replaced links (from a previous rekey)
        new_attrs.remove_link(LinkType::ReplacementObjectLink);
        new_attrs.remove_link(LinkType::ReplacedObjectLink);

        // Set the ReplacedObjectLink on the new key pointing to the old key
        new_attrs.set_link(
            LinkType::ReplacedObjectLink,
            LinkedObjectIdentifier::TextString(old_uid.to_owned()),
        );

        new_attrs.initial_date = Some(creation_time()?);
        new_attrs.last_change_date = Some(now);
        if let Some(secs) = offset {
            // A stored Rotate Offset or a client Offset can leave the supported date range
            let out_of_range = || {
                KmipError::InvalidKmip21Value(
                    ErrorReason::Invalid_Field,
                    format!("Offset {secs}s moves a date out of the supported range"),
                )
            };
            let shift_date = |date: OffsetDateTime, shift: Duration| {
                date.checked_add(shift).ok_or_else(out_of_range)
            };
            let activation_date = shift_date(now, Duration::seconds(secs))?;
            if let Some(old_activation) = self.activation_date {
                let shift = activation_date - old_activation;
                new_attrs.process_start_date = self
                    .process_start_date
                    .map(|d| shift_date(d, shift))
                    .transpose()?;
                new_attrs.protect_stop_date = self
                    .protect_stop_date
                    .map(|d| shift_date(d, shift))
                    .transpose()?;
                new_attrs.deactivation_date = self
                    .deactivation_date
                    .map(|d| shift_date(d, shift))
                    .transpose()?;
            }
            new_attrs.activation_date = Some(activation_date);
        }
        new_attrs.reset_usage_limits_count();

        Ok(new_attrs)
    }
}

/// In non-FIPS mode a usage flag is also satisfied by the `Unrestricted` bit.
#[cfg(feature = "non-fips")]
fn allow_unrestricted(flag: CryptographicUsageMask) -> CryptographicUsageMask {
    flag | CryptographicUsageMask::Unrestricted
}

/// FIPS mode has no `Unrestricted` usage.
#[cfg(not(feature = "non-fips"))]
const fn allow_unrestricted(flag: CryptographicUsageMask) -> CryptographicUsageMask {
    flag
}

/// Deserializes a multi-instance attribute (`Digest`, `ApplicationSpecificInformation`).
///
/// TTLV (not human readable) carries repeated elements. JSON also accepts the single object
/// that earlier releases persisted in the attributes column.
fn deserialize_one_or_many<'de, D, T>(deserializer: D) -> Result<Option<Vec<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany<T> {
        Many(Vec<T>),
        One(T),
    }
    if !deserializer.is_human_readable() {
        return Vec::<T>::deserialize(deserializer).map(Some);
    }
    Ok(
        Option::<OneOrMany<T>>::deserialize(deserializer)?.map(|values| match values {
            OneOrMany::Many(values) => values,
            OneOrMany::One(value) => vec![value],
        }),
    )
}

/// Serializes a multi-instance attribute so that releases which stored it as a single value
/// still read it: JSON writes one instance as the bare object, TTLV repeats the element.
fn serialize_one_or_many<S, T>(values: &Option<Vec<T>>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
    T: Serialize,
{
    match values.as_deref() {
        Some([one]) if serializer.is_human_readable() => serializer.serialize_some(one),
        _ => values.serialize(serializer),
    }
}

/// An empty multi-instance attribute is not written, so earlier releases never read `[]`.
fn is_none_or_empty<T>(values: &Option<Vec<T>>) -> bool {
    values.as_ref().is_none_or(Vec::is_empty)
}

#[cfg(test)]
mod tests {
    use super::Attribute;
    use crate::{
        kmip_0::kmip_types::ApplicationSpecificInformation,
        kmip_2_1::kmip_types::{ProtectionStorageMasks, Tag},
    };

    /// An Offset that leaves the supported date range is an error, not a panic.
    #[test]
    fn for_replacement_rejects_an_out_of_range_offset() {
        let attributes = super::Attributes::default();
        for secs in [i64::MAX, i64::MIN] {
            assert!(
                matches!(
                    attributes.for_replacement("old", Some(secs)),
                    Err(crate::error::KmipError::InvalidKmip21Value(..))
                ),
                "{secs}"
            );
        }
        assert!(matches!(
            attributes.for_replacement("old", Some(3600)),
            Ok(replacement) if replacement.activation_date.is_some()
        ));
    }

    #[test]
    fn attribute_variants_use_spec_tag_names() {
        let value = serde_json::to_value(Attribute::Pkcs12FriendlyName("n".to_owned())).ok();
        assert!(value.is_some_and(|v| v.get("PKCS12FriendlyName").is_some()));
        let old: Option<Attribute> =
            serde_json::from_value(serde_json::json!({"Pkcs12FriendlyName": "n"})).ok();
        assert_eq!(old, Some(Attribute::Pkcs12FriendlyName("n".to_owned())));
    }

    /// Symmetric Re-key may change the length but not the algorithm; Re-key Key Pair may
    /// change neither.
    #[test]
    fn crypto_param_change_checks_split_length_from_algorithm() {
        use crate::kmip_2_1::kmip_types::CryptographicAlgorithm;

        let old = super::Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(128),
            ..super::Attributes::default()
        };
        let new_length = super::Attributes {
            cryptographic_length: Some(256),
            ..super::Attributes::default()
        };
        let new_algorithm = super::Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::ChaCha20),
            ..super::Attributes::default()
        };
        assert!(matches!(
            old.validate_same_algorithm_and_curve([Some(&new_length)], "ReKey"),
            Ok(())
        ));
        assert!(
            old.validate_same_algorithm_and_curve([Some(&new_algorithm)], "ReKey")
                .is_err()
        );
        assert!(
            old.validate_no_crypto_param_change([Some(&new_length)], "ReKeyKeyPair")
                .is_err()
        );
        assert!(
            old.validate_no_crypto_param_change([Some(&new_algorithm)], "ReKeyKeyPair")
                .is_err()
        );
        assert!(matches!(
            old.validate_no_crypto_param_change([None, Some(&old)], "ReKeyKeyPair"),
            Ok(())
        ));
    }

    #[test]
    fn protection_storage_mask_uses_singular_tag() {
        let attribute = Attribute::ProtectionStorageMask(ProtectionStorageMasks::Software);
        assert_eq!(attribute.tag(), Some(Tag::ProtectionStorageMask));
    }

    #[test]
    fn protection_storage_mask_accepts_legacy_plural_variant_name() -> Result<(), String> {
        let mask = ProtectionStorageMasks::Software;
        let expected = Attribute::ProtectionStorageMask(mask);
        let value = serde_json::to_value(&expected).map_err(|e| e.to_string())?;
        let inner = value
            .get("ProtectionStorageMask")
            .ok_or("expected ProtectionStorageMask variant name")?
            .clone();
        let legacy = serde_json::json!({ "ProtectionStorageMasks": inner });
        let decoded: Attribute = serde_json::from_value(legacy).map_err(|e| e.to_string())?;
        if decoded == expected {
            Ok(())
        } else {
            Err(format!("unexpected decode: {decoded:?}"))
        }
    }

    /// Attributes persisted by earlier releases with the old NIST Key Type and Key Value
    /// Location Type names still decode (to the variant with the same code where one exists).
    #[test]
    fn stored_attributes_with_legacy_enumeration_names_decode() -> Result<(), String> {
        use super::Attributes;
        use crate::{kmip_0::kmip_types::KeyValueLocationType, kmip_2_1::kmip_types::NistKeyType};

        for (nist, expected_nist) in [
            ("AESP1", NistKeyType::PrivateSignatureKey),
            ("DESRW256", NistKeyType::PrivateKeyTransportKey),
            ("HMACSHA384", NistKeyType::PublicStaticKeyAgreementKey),
            ("HMACSHA512", NistKeyType::PrivateEphemeralKeyAgreementKey),
        ] {
            for (location, expected_location) in [
                ("Unspecified", KeyValueLocationType::UninterpretedTextString),
                ("OnPremise", KeyValueLocationType::URI),
                ("OffPremise", KeyValueLocationType::UninterpretedTextString),
                (
                    "OnPremiseOffPremise",
                    KeyValueLocationType::UninterpretedTextString,
                ),
            ] {
                let stored =
                    format!(r#"{{"NistKeyType":"{nist}","KeyValueLocation":"{location}"}}"#);
                let decoded: Attributes =
                    serde_json::from_str(&stored).map_err(|e| format!("{stored}: {e}"))?;
                if decoded.nist_key_type != Some(expected_nist)
                    || decoded.key_value_location.as_ref().map(|l| {
                        (
                            l.key_value_location_value.as_str(),
                            l.key_value_location_type,
                        )
                    }) != Some(("", expected_location))
                {
                    return Err(format!("{stored}: unexpected decode {decoded:?}"));
                }
            }
        }
        // New values serialize under their spec names
        let value =
            serde_json::to_value(NistKeyType::PrivateSignatureKey).map_err(|e| e.to_string())?;
        if value != serde_json::json!("PrivateSignatureKey") {
            return Err(format!("unexpected spec name {value}"));
        }
        Ok(())
    }

    /// Key Value Location is a structure (KMIP 2.1 Table 82) in TTLV and in persisted JSON.
    #[test]
    fn key_value_location_is_a_structure() -> Result<(), String> {
        use super::Attributes;
        use crate::{
            kmip_0::kmip_types::{KeyValueLocation, KeyValueLocationType},
            ttlv::{from_ttlv, to_ttlv},
        };

        let attributes = Attributes {
            key_value_location: Some(KeyValueLocation {
                key_value_location_value: "HSM-13345".to_owned(),
                key_value_location_type: KeyValueLocationType::URI,
            }),
            ..Attributes::default()
        };
        let ttlv = to_ttlv(&attributes).map_err(|e| e.to_string())?;
        let decoded: Attributes = from_ttlv(&ttlv).map_err(|e| e.to_string())?;
        let json = serde_json::to_string(&attributes).map_err(|e| e.to_string())?;
        let from_json: Attributes = serde_json::from_str(&json).map_err(|e| e.to_string())?;
        if decoded != attributes || from_json != attributes {
            return Err(format!(
                "round trip: {decoded:?} / {from_json:?} via {json}"
            ));
        }
        Ok(())
    }

    /// Several Digest attributes round-trip through TTLV and JSON; the single object
    /// persisted by earlier releases still decodes.
    #[test]
    fn digest_is_multi_instance() -> Result<(), String> {
        use super::Attributes;
        use crate::{
            kmip_0::kmip_types::HashingAlgorithm,
            kmip_2_1::kmip_types::{Digest, KeyFormatType},
            ttlv::{from_ttlv, to_ttlv},
        };

        let digest = |value: u8, kft| Digest {
            hashing_algorithm: HashingAlgorithm::SHA256,
            digest_value: Some(vec![value; 32]),
            key_format_type: Some(kft),
        };
        let same = |decoded: &Attributes, expected: &Attributes, form: &str| {
            if decoded == expected {
                Ok(())
            } else {
                Err(format!("{form}: {decoded:?} != {expected:?}"))
            }
        };
        let attributes = Attributes {
            digest: Some(vec![
                digest(1, KeyFormatType::TransparentRSAPrivateKey),
                digest(2, KeyFormatType::PKCS1),
            ]),
            ..Attributes::default()
        };
        let ttlv = to_ttlv(&attributes).map_err(|e| e.to_string())?;
        same(
            &from_ttlv(&ttlv).map_err(|e| e.to_string())?,
            &attributes,
            "TTLV",
        )?;
        let json = serde_json::to_string(&attributes).map_err(|e| e.to_string())?;
        same(
            &serde_json::from_str(&json).map_err(|e| e.to_string())?,
            &attributes,
            "JSON",
        )?;

        let single = Attributes {
            digest: Some(vec![digest(3, KeyFormatType::Raw)]),
            ..Attributes::default()
        };
        let ttlv = to_ttlv(&single).map_err(|e| e.to_string())?;
        same(
            &from_ttlv(&ttlv).map_err(|e| e.to_string())?,
            &single,
            "TTLV single",
        )?;
        let legacy =
            serde_json::to_value(digest(3, KeyFormatType::Raw)).map_err(|e| e.to_string())?;
        let decoded = serde_json::from_value(serde_json::json!({ "Digest": legacy }))
            .map_err(|e| e.to_string())?;
        same(&decoded, &single, "legacy JSON object")
    }

    fn asi(namespace: &str, data: Option<&str>) -> ApplicationSpecificInformation {
        ApplicationSpecificInformation {
            application_namespace: namespace.to_owned(),
            application_data: data.map(str::to_owned),
        }
    }

    /// A TTLV `Attributes` structure with two `ApplicationSpecificInformation` children
    /// (KMIP 2.1 §4.4: multiple instances permitted) decodes both, in order.
    #[test]
    fn attributes_accept_several_application_specific_information() -> Result<(), String> {
        use super::Attributes;
        use crate::ttlv::{TTLV, TTLValue, from_ttlv};

        let child = |namespace: &str, data: &str| TTLV {
            tag: "ApplicationSpecificInformation".into(),
            value: TTLValue::Structure(vec![
                TTLV {
                    tag: "ApplicationNamespace".into(),
                    value: TTLValue::TextString(namespace.to_owned()),
                },
                TTLV {
                    tag: "ApplicationData".into(),
                    value: TTLValue::TextString(data.to_owned()),
                },
            ]),
        };
        let ttlv = TTLV {
            tag: "Attributes".into(),
            value: TTLValue::Structure(vec![child("ns-a", "a"), child("ns-b", "b")]),
        };
        let decoded: Attributes = from_ttlv(&ttlv).map_err(|e| e.to_string())?;
        let instances = serde_json::to_value(&decoded.application_specific_information)
            .map_err(|e| e.to_string())?;
        let expected = serde_json::to_value([asi("ns-a", Some("a")), asi("ns-b", Some("b"))])
            .map_err(|e| e.to_string())?;
        if instances == expected {
            Ok(())
        } else {
            Err(format!("{decoded:?}"))
        }
    }

    /// JSON keeps one instance in the single-object form earlier releases stored (N-1 readable),
    /// writes several as an array and never writes an empty list; TTLV repeats the element.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "tests: a panic is the failure signal"
    )]
    fn application_specific_information_json_and_ttlv_forms() -> Result<(), String> {
        use serde_json::json;

        use super::Attributes;
        use crate::ttlv::{TTLValue, from_ttlv, to_ttlv};

        let with = |instances: Option<Vec<ApplicationSpecificInformation>>| Attributes {
            application_specific_information: instances,
            ..Attributes::default()
        };
        let to_json = |a: &Attributes| serde_json::to_value(a).map_err(|e| e.to_string());
        let from_json = |v: serde_json::Value| {
            serde_json::from_value::<Attributes>(v).map_err(|e| e.to_string())
        };
        let long = "x".repeat(1024);

        let one = with(Some(vec![asi("ns-a", Some("a"))]));
        let one_json = json!({"ApplicationSpecificInformation":
            {"ApplicationNamespace": "ns-a", "ApplicationData": "a"}});
        assert_eq!(to_json(&one)?, one_json);
        assert_eq!(from_json(one_json)?, one);

        let several = with(Some(vec![
            asi("ns-a", None),
            asi("ns-a", Some(&long)),
            asi("", Some("b")),
        ]));
        let several_json = to_json(&several)?;
        assert!(several_json["ApplicationSpecificInformation"].is_array());
        assert_eq!(from_json(several_json)?, several);

        for attributes in [&one, &several] {
            let ttlv = to_ttlv(attributes).map_err(|e| e.to_string())?;
            let TTLValue::Structure(children) = &ttlv.value else {
                return Err(format!("{ttlv:?}"));
            };
            let count = attributes
                .application_specific_information
                .as_ref()
                .map_or(0, Vec::len);
            assert_eq!(
                children
                    .iter()
                    .filter(|c| c.tag == "ApplicationSpecificInformation")
                    .count(),
                count
            );
            assert_eq!(
                &from_ttlv::<Attributes>(&ttlv).map_err(|e| e.to_string())?,
                attributes
            );
        }

        let empty = with(Some(vec![]));
        assert_eq!(to_json(&empty)?, json!({}));
        let ttlv = to_ttlv(&empty).map_err(|e| e.to_string())?;
        assert_eq!(ttlv.value, TTLValue::Structure(vec![]));
        assert_eq!(from_json(json!({}))?, Attributes::default());

        for bad in [json!(5), json!("x"), json!({"ApplicationData": "a"})] {
            from_json(json!({ "ApplicationSpecificInformation": bad })).unwrap_err();
        }

        let attributes = Vec::<Attribute>::from(several.clone());
        assert_eq!(attributes.len(), 3);
        assert_eq!(Attributes::from(attributes), several);
        Ok(())
    }

    /// A TTLV instance without the required Application Namespace (KMIP 2.1 Table 35) is refused.
    #[test]
    fn application_specific_information_requires_namespace() {
        use super::Attributes;
        use crate::ttlv::{TTLV, TTLValue, from_ttlv};

        let ttlv = TTLV {
            tag: "Attributes".into(),
            value: TTLValue::Structure(vec![TTLV {
                tag: "ApplicationSpecificInformation".into(),
                value: TTLValue::Structure(vec![TTLV {
                    tag: "ApplicationData".into(),
                    value: TTLValue::TextString("a".to_owned()),
                }]),
            }]),
        };
        let error = from_ttlv::<Attributes>(&ttlv).err().map(|e| e.to_string());
        assert!(
            error
                .as_deref()
                .is_some_and(|e| e.contains("ApplicationNamespace")),
            "{error:?}"
        );
    }

    /// Certificate Attributes survive binary TTLV; JSON keeps the historical names
    /// (`CertificateSubjectCn`) and also decodes the spec tag names (`CertificateSubjectCN`).
    #[test]
    fn certificate_attributes_round_trip_binary_ttlv() -> Result<(), String> {
        use super::Attributes;
        use crate::{
            kmip_2_1::kmip_types::CertificateAttributes,
            ttlv::{KmipFlavor, TTLV, from_ttlv, to_ttlv},
        };

        let attributes = Attributes {
            certificate_attributes: Some(Box::new(CertificateAttributes {
                certificate_subject_cn: "CN".to_owned(),
                certificate_subject_ou: "OU".to_owned(),
                certificate_issuer_dn_qualifier: "Q".to_owned(),
                ..CertificateAttributes::default()
            })),
            ..Attributes::default()
        };
        let bytes = to_ttlv(&attributes)
            .and_then(|ttlv| ttlv.to_bytes(KmipFlavor::Kmip2))
            .map_err(|e| e.to_string())?;
        let ttlv = TTLV::from_bytes(&bytes, KmipFlavor::Kmip2).map_err(|e| e.to_string())?;
        let decoded: Attributes = from_ttlv(&ttlv).map_err(|e| e.to_string())?;
        if decoded != attributes {
            return Err(format!("binary TTLV: {decoded:?}"));
        }
        // The stored JSON of the boxed field is the historical one (golden from develop)
        let stored = serde_json::to_string(&attributes).map_err(|e| e.to_string())?;
        if !stored.starts_with(
            r#"{"CertificateAttributes":{"CertificateSubjectCn":"CN","CertificateSubjectO":"","CertificateSubjectOu":"OU","#,
        ) {
            return Err(format!("stored JSON changed: {stored}"));
        }
        let mut legacy = serde_json::to_value(&attributes).map_err(|e| e.to_string())?;
        let cert = legacy
            .get_mut("CertificateAttributes")
            .and_then(serde_json::Value::as_object_mut)
            .ok_or("no CertificateAttributes")?;
        for (new, old) in [
            ("CertificateSubjectCN", "CertificateSubjectCn"),
            ("CertificateSubjectOU", "CertificateSubjectOu"),
            (
                "CertificateIssuerDNQualifier",
                "CertificateIssuerDnQualifier",
            ),
        ] {
            // JSON keeps the historical name; the KMIP tag name is accepted as an alias.
            let value = cert.remove(old).ok_or(old)?;
            cert.insert(new.to_owned(), value);
        }
        let decoded: Attributes = serde_json::from_value(legacy).map_err(|e| e.to_string())?;
        if decoded == attributes {
            Ok(())
        } else {
            Err(format!("legacy JSON: {decoded:?}"))
        }
    }

    /// Fixture covering the Interval and Short Unique Identifier fields with other
    /// commonly stored attributes.
    fn wire_type_fixture() -> super::Attributes {
        super::Attributes {
            cryptographic_algorithm: Some(crate::kmip_2_1::kmip_types::CryptographicAlgorithm::AES),
            cryptographic_length: Some(256),
            protection_period: Some(86_400),
            rotate_interval: Some(3600),
            rotate_offset: Some(60),
            rotate_automatic: Some(true),
            short_unique_identifier: Some(hex::encode([0xab_u8; 32])),
            sensitive: Some(false),
            ..Default::default()
        }
    }

    /// The stored (database) JSON must not change with the TTLV wire types.
    #[test]
    fn attributes_json_is_unchanged_by_wire_types() {
        let json = serde_json::to_string(&wire_type_fixture()).unwrap_or_default();
        assert_eq!(json, GOLDEN_ATTRIBUTES_JSON);
        let back: Option<super::Attributes> = serde_json::from_str(&json).ok();
        assert_eq!(back, Some(wire_type_fixture()));
    }

    const GOLDEN_ATTRIBUTES_JSON: &str = r#"{"CryptographicAlgorithm":"AES","CryptographicLength":256,"ProtectionPeriod":86400,"RotateAutomatic":true,"RotateInterval":3600,"RotateOffset":60,"Sensitive":false,"ShortUniqueIdentifier":"abababababababababababababababababababababababababababababababab"}"#;

    /// The `Attribute` JSON form (Add/Set/Modify Attribute over `/kmip/2_1`) is unchanged too.
    #[test]
    fn attribute_json_is_unchanged_by_wire_types() {
        let json =
            serde_json::to_string(&Vec::<Attribute>::from(wire_type_fixture())).unwrap_or_default();
        assert!(json.contains(r#"{"ProtectionPeriod":86400}"#), "{json}");
        assert!(json.contains(r#"{"RotateInterval":3600}"#), "{json}");
        assert!(json.contains(r#"{"RotateOffset":60}"#), "{json}");
        assert!(
            json.contains(&format!(
                r#"{{"ShortUniqueIdentifier":"{}"}}"#,
                "ab".repeat(32)
            )),
            "{json}"
        );
    }

    /// KMIP 2.1 §4.43/§4.51/§4.54 type these as `Interval` and §4.56 as a 32-byte
    /// `Byte String`, on both `Attributes` and `Attribute`.
    #[test]
    fn interval_and_short_uid_ttlv_wire_types() {
        use crate::ttlv::{TTLValue, to_ttlv};
        let find = |ttlv: &crate::ttlv::TTLV, tag: &str| -> Option<TTLValue> {
            match &ttlv.value {
                TTLValue::Structure(children) => children
                    .iter()
                    .find(|c| c.tag == tag)
                    .map(|c| c.value.clone()),
                _ => None,
            }
        };
        let ttlv = to_ttlv(&wire_type_fixture());
        assert!(ttlv.is_ok(), "{ttlv:?}");
        let ttlv = ttlv.unwrap_or_else(|_| crate::ttlv::TTLV::default());
        assert_eq!(
            find(&ttlv, "ProtectionPeriod"),
            Some(TTLValue::Interval(86_400))
        );
        assert_eq!(
            find(&ttlv, "RotateInterval"),
            Some(TTLValue::Interval(3600))
        );
        assert_eq!(find(&ttlv, "RotateOffset"), Some(TTLValue::Interval(60)));
        assert_eq!(
            find(&ttlv, "ShortUniqueIdentifier"),
            Some(TTLValue::ByteString(vec![0xab; 32]))
        );
        for (attribute, expected) in [
            (Attribute::RotateInterval(3600), TTLValue::Interval(3600)),
            (Attribute::RotateOffset(60), TTLValue::Interval(60)),
            (Attribute::ProtectionPeriod(1), TTLValue::Interval(1)),
            (
                Attribute::ShortUniqueIdentifier("0102".to_owned()),
                TTLValue::ByteString(vec![1, 2]),
            ),
            // Legacy values that do not fit: a negative Interval and an odd-length identifier.
            (Attribute::RotateOffset(-1), TTLValue::LongInteger(-1)),
            (
                Attribute::ShortUniqueIdentifier("abc".to_owned()),
                TTLValue::TextString("abc".to_owned()),
            ),
        ] {
            let ttlv = to_ttlv(&attribute).map(|t| t.value);
            assert_eq!(ttlv.ok(), Some(expected), "{attribute:?}");
        }
        // Legacy rows outside the Interval range stay readable as `LongInteger`;
        // a non-hex legacy identifier stays a `Text String`.
        let legacy = super::Attributes {
            rotate_interval: Some(5_000_000_000),
            short_unique_identifier: Some("not-hex".to_owned()),
            ..Default::default()
        };
        let ttlv = to_ttlv(&legacy).unwrap_or_else(|_| crate::ttlv::TTLV::default());
        assert_eq!(
            find(&ttlv, "RotateInterval"),
            Some(TTLValue::LongInteger(5_000_000_000))
        );
        assert_eq!(
            find(&ttlv, "ShortUniqueIdentifier"),
            Some(TTLValue::TextString("not-hex".to_owned()))
        );
        // Round trip through TTLV keeps the Rust values.
        let back: Option<super::Attributes> = to_ttlv(&wire_type_fixture())
            .ok()
            .and_then(|t| crate::ttlv::from_ttlv(&t).ok());
        assert_eq!(back, Some(wire_type_fixture()));
    }
}
