// Centralized set of KMIP tags that represent byte-like fields.
// Used by normalization to collapse runs or wrappers into ByteString values.
// Keep this list conservative and informed by protocol fields and observed encodings.
pub(super) const BYTE_LIKE_TAGS: &[&str] = &[
    // Generic
    "ByteString",
    "Key",
    // KMIP 2.1 messages/types + common vector fields
    "UniqueBatchItemID",
    "AsynchronousCorrelationValue",
    // Derivation parameters (both canonical and serde-derived lowercase)
    "Salt",
    "DerivationData",
    "InitializationVector",
    "salt",
    "derivation_data",
    "initialization_vector",
    // Other byte-like fields encountered across requests/responses
    "CertificateValue",
    "OpaqueDataValue",
    "DigestValue",
    "IVCounterNonce",
    "CorrelationValue",
    "AuthenticatedEncryptionAdditionalData",
    "AuthenticatedEncryptionTag",
    "SignatureData",
    "DigestedData",
    "CertificateRequestValue",
    // KMIP 1.x name of the Certify CSR tag (0x420018)
    "CertificateRequest",
    "IssuerDistinguishedName",
    "SubjectDistinguishedName",
    "CertificateSerialNumber",
    "TicketValue",
    "Data",
    "AttestationMeasurement",
    "AttestationAssertion",
    "ServerHashedPassword",
    "HashedPassword",
    // Accept both official and commonly cased forms
    "MACData",
    "MacData",
    "ClientCorrelationValue",
    "ServerCorrelationValue",
    // PKCS#11 extension output parameters blob should be treated as opaque bytes
    "PKCS11OutputParameters",
    // Wrapping/MAC signatures
    "MACSignature",
    // EC public key octet string
    "QString",
    // KMIP 0 Nonce variants
    "NonceID",
    "NonceId",
    "NonceValue",
    // OAEP PSource (byte sequence represented as repeated Integer children)
    "PSource",
];
