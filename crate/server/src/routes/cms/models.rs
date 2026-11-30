//! JSON request and response bodies of the `/v1/cms/*` endpoints. Binary fields are base64url
//! without padding (RFC 4648 §5).

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// `POST /v1/cms/sign`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignRequest {
    /// Unique identifier of the signing private key; its certificate is linked to it.
    pub(crate) signing_key_id: String,
    /// The content to sign (base64url).
    pub(crate) data: String,
    /// Omit the content from the `SignedData` (default: `false`, the content is embedded).
    #[serde(default)]
    pub(crate) detached: bool,
    /// `SHA-256` (default), `SHA-384` or `SHA-512`.
    pub(crate) hash_algorithm: Option<String>,
}

/// Response carrying a DER CMS structure.
#[derive(Debug, Serialize)]
pub(crate) struct CmsResponse {
    /// The DER `ContentInfo` (base64url).
    pub(crate) cms: String,
}

/// `POST /v1/cms/verify`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VerifyRequest {
    /// The signed content (base64url); required for a detached signature.
    pub(crate) data: Option<String>,
    /// The DER `SignedData` (base64url).
    pub(crate) cms: String,
    /// Unique identifier of the trusted CA certificate (root or intermediate).
    pub(crate) ca_certificate_id: String,
}

/// Response of `POST /v1/cms/verify`.
#[derive(Debug, Serialize)]
pub(crate) struct VerifyResponse {
    /// `true` when every signature and the signer chain verify.
    pub(crate) valid: bool,
    /// Subject of the (first) signer certificate, when valid.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) signer_subject: Option<String>,
    /// `signingTime` claimed by the signer (RFC 3339), when valid and present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) signing_time: Option<String>,
}

/// `POST /v1/cms/envelope`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EnvelopeRequest {
    /// Unique identifiers of the recipient certificates.
    pub(crate) recipient_certificate_ids: Vec<String>,
    /// The content to encrypt (base64url).
    pub(crate) data: Zeroizing<String>,
    /// `AES-256-CBC` (default), `AES-192-CBC` or `AES-128-CBC`.
    pub(crate) content_encryption_algorithm: Option<String>,
}

/// `POST /v1/cms/open`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OpenRequest {
    /// Unique identifier of the recipient RSA private key.
    pub(crate) recipient_private_key_id: String,
    /// The DER `EnvelopedData` (base64url).
    pub(crate) cms: String,
}

/// Response of `POST /v1/cms/open`.
#[derive(Serialize)]
pub(crate) struct OpenResponse {
    /// The decrypted content (base64url).
    pub(crate) data: Zeroizing<String>,
}
