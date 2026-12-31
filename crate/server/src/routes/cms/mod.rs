//! CMS (Cryptographic Message Syntax, RFC 5652) REST endpoints.
//!
//! ```text
//! POST /v1/cms/sign       SignedData over the data, signed by a KMS private key
//! POST /v1/cms/verify     verify a SignedData against a trusted CA certificate
//! POST /v1/cms/envelope   EnvelopedData for recipient certificates
//! POST /v1/cms/open       open an EnvelopedData with a KMS RSA private key
//! ```
//!
//! Requests are authenticated like `/v1/crypto/*`, JSON bounded by [`MAX_JSON_BODY`], and
//! use the same JSON error body. The cryptography is in
//! [`crate::core::operations::cms`]: signing and opening are subject to the checks of KMIP
//! `Sign` and `Decrypt`.

mod models;
#[cfg(test)]
mod tests;

use actix_web::{
    HttpRequest, post,
    web::{Data, Json, JsonConfig},
};
use cosmian_kms_server_database::reexport::cosmian_kms_crypto::openssl::oid::nid_of;
use cosmian_logger::{trace, warn};
use openssl::{hash::MessageDigest, nid::Nid, symm::Cipher, x509::X509Ref};
use x509_parser::{
    asn1_rs::ToDer,
    prelude::{FromDer, X509Certificate},
};
use zeroize::Zeroizing;

use self::models::{
    CmsResponse, EnvelopeRequest, OpenRequest, OpenResponse, SignRequest, VerifyRequest,
    VerifyResponse,
};
use super::jose::{
    CryptoApiError, CryptoResult, audit, b64_decode, b64_encode, crypto_json_error_handler,
};
use crate::{
    core::{
        KMS,
        operations::cms::{cms_envelope, cms_open, cms_sign, cms_verify},
    },
    error::KmsError,
};

/// Largest JSON body accepted (8 MiB: about 6 MiB of content once base64url-decoded).
pub(crate) const MAX_JSON_BODY: usize = 8 * 1024 * 1024;

/// JSON extractor configuration of the `/v1/cms` scope: bounded body, standard JSON errors.
pub(crate) fn json_config() -> JsonConfig {
    JsonConfig::default()
        .limit(MAX_JSON_BODY)
        .error_handler(|err, req| crypto_json_error_handler(&err, req))
}

fn digest(name: Option<&str>) -> Result<MessageDigest, CryptoApiError> {
    match name.map(str::to_ascii_uppercase).as_deref() {
        None | Some("SHA-256") => Ok(MessageDigest::sha256()),
        Some("SHA-384") => Ok(MessageDigest::sha384()),
        Some("SHA-512") => Ok(MessageDigest::sha512()),
        Some(other) => Err(CryptoApiError::UnsupportedAlgorithm(format!(
            "hash_algorithm {other} is not supported: use SHA-256, SHA-384 or SHA-512"
        ))),
    }
}

fn content_cipher(name: Option<&str>) -> Result<Cipher, CryptoApiError> {
    match name.map(str::to_ascii_uppercase).as_deref() {
        None | Some("AES-256-CBC") => Ok(Cipher::aes_256_cbc()),
        Some("AES-192-CBC") => Ok(Cipher::aes_192_cbc()),
        Some("AES-128-CBC") => Ok(Cipher::aes_128_cbc()),
        Some(other) => Err(CryptoApiError::UnsupportedAlgorithm(format!(
            "content_encryption_algorithm {other} is not supported: use AES-256-CBC, \
             AES-192-CBC or AES-128-CBC"
        ))),
    }
}

fn hex_upper(bytes: &[u8]) -> String {
    bytes
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 0x0f])
        .filter_map(|nibble| char::from_digit(u32::from(nibble), 16))
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// RFC 4514 §2.4: escape a value (special characters, a leading `#` or space, a trailing space,
/// and control characters as `\XX`).
fn escape_rdn_value(value: &str) -> String {
    let last = value.chars().count().saturating_sub(1);
    let mut out = String::with_capacity(value.len());
    for (i, c) in value.chars().enumerate() {
        match c {
            '"' | '+' | ',' | ';' | '<' | '>' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '#' | ' ' if i == 0 || (c == ' ' && i == last) => {
                out.push('\\');
                out.push(c);
            }
            c if c.is_control() => {
                let mut buf = [0_u8; 4];
                for byte in c.encode_utf8(&mut buf).bytes() {
                    out.push('\\');
                    out.push_str(&hex_upper(&[byte]));
                }
            }
            c => out.push(c),
        }
    }
    out
}

/// The subject of `certificate` as an RFC 4514 string: RDNs in reverse order, `+` between the
/// attributes of a multi-valued RDN. Attribute types without a short name of RFC 4514 §3 are
/// written as their dotted OID with the `#` hex of the BER encoding of the value.
/// `None` when the certificate cannot be re-encoded or parsed.
fn subject(certificate: &X509Ref) -> Option<String> {
    let der = certificate
        .to_der()
        .inspect_err(|e| warn!("CMS verify: cannot encode the signer certificate: {e}"))
        .ok()?;
    let (_, parsed) = X509Certificate::from_der(&der)
        .inspect_err(|e| warn!("CMS verify: cannot parse the signer certificate: {e}"))
        .ok()?;
    let mut rdns = Vec::new();
    for rdn in parsed.subject().iter_rdn() {
        let attributes: Vec<String> = rdn
            .iter()
            .map(|attribute| {
                let oid = attribute.attr_type().to_id_string();
                let name = match nid_of(&oid) {
                    Nid::COMMONNAME => "CN",
                    Nid::COUNTRYNAME => "C",
                    Nid::LOCALITYNAME => "L",
                    Nid::STATEORPROVINCENAME => "ST",
                    Nid::STREETADDRESS => "STREET",
                    Nid::ORGANIZATIONNAME => "O",
                    Nid::ORGANIZATIONALUNITNAME => "OU",
                    Nid::USERID => "UID",
                    Nid::DOMAINCOMPONENT => "DC",
                    _ => oid.as_str(),
                };
                // RFC 4514 §2.4: a dotted-decimal type, or a value that is not a string, is
                // written as `#` and the hex of the BER encoding of the value
                let known = name != oid;
                match attribute.as_str() {
                    Ok(value) if known => format!("{name}={}", escape_rdn_value(value)),
                    _ => {
                        let der = attribute.attr_value().to_der_vec().unwrap_or_default();
                        format!("{name}=#{}", hex_upper(&der).to_lowercase())
                    }
                }
            })
            .collect();
        rdns.push(attributes.join("+"));
    }
    rdns.reverse();
    Some(rdns.join(","))
}

/// `POST /v1/cms/sign` — RFC 5652 §5 `SignedData`, signed by a KMS private key.
#[post("/sign")]
pub(crate) async fn sign(
    req: HttpRequest,
    kms: Data<KMS>,
    body: Json<SignRequest>,
) -> CryptoResult<CmsResponse> {
    let user = kms.get_user(&req);
    let body = body.into_inner();
    trace!(user = user.as_str(), "POST /v1/cms/sign");
    audit(&req, Some(&body.signing_key_id));
    let digest = digest(body.hash_algorithm.as_deref())?;
    let data = b64_decode("data", &body.data)?;
    let der = cms_sign(
        &kms,
        &body.signing_key_id,
        data,
        body.detached,
        digest,
        &user,
    )
    .await?;
    Ok(Json(CmsResponse {
        cms: b64_encode(&der),
    }))
}

/// `POST /v1/cms/verify` — verify a `SignedData`; a signature that does not verify is a `200`
/// with `valid: false`, a body that is not a usable `SignedData` a `400`.
#[post("/verify")]
pub(crate) async fn verify(
    req: HttpRequest,
    kms: Data<KMS>,
    body: Json<VerifyRequest>,
) -> CryptoResult<VerifyResponse> {
    let user = kms.get_user(&req);
    let body = body.into_inner();
    trace!(user = user.as_str(), "POST /v1/cms/verify");
    audit(&req, Some(&body.ca_certificate_id));
    let der = b64_decode("cms", &body.cms)?;
    let data = body
        .data
        .as_deref()
        .map(|data| b64_decode("data", data))
        .transpose()?;
    let outcome = cms_verify(&kms, &der, data.as_deref(), &body.ca_certificate_id, &user).await?;
    Ok(Json(match outcome {
        Ok(verified) => VerifyResponse {
            valid: true,
            signer_subject: subject(&verified.signer),
            signing_time: verified.signing_time,
        },
        Err(reason) => {
            cosmian_logger::warn!("CMS verification failed: {reason}");
            VerifyResponse {
                valid: false,
                signer_subject: None,
                signing_time: None,
            }
        }
    }))
}

/// `POST /v1/cms/envelope` — RFC 5652 §6 `EnvelopedData` for recipient certificates.
#[post("/envelope")]
pub(crate) async fn envelope(
    req: HttpRequest,
    kms: Data<KMS>,
    body: Json<EnvelopeRequest>,
) -> CryptoResult<CmsResponse> {
    let user = kms.get_user(&req);
    let body = body.into_inner();
    trace!(user = user.as_str(), "POST /v1/cms/envelope");
    audit(
        &req,
        body.recipient_certificate_ids.first().map(String::as_str),
    );
    let cipher = content_cipher(body.content_encryption_algorithm.as_deref())?;
    let data = Zeroizing::new(b64_decode("data", &body.data)?);
    let der = cms_envelope(&kms, &body.recipient_certificate_ids, &data, cipher, &user).await?;
    Ok(Json(CmsResponse {
        cms: b64_encode(&der),
    }))
}

/// `POST /v1/cms/open` — open an `EnvelopedData` with a KMS RSA private key.
#[post("/open")]
pub(crate) async fn open(
    req: HttpRequest,
    kms: Data<KMS>,
    body: Json<OpenRequest>,
) -> CryptoResult<OpenResponse> {
    let user = kms.get_user(&req);
    let body = body.into_inner();
    trace!(user = user.as_str(), "POST /v1/cms/open");
    audit(&req, Some(&body.recipient_private_key_id));
    let der = b64_decode("cms", &body.cms)?;
    let data = cms_open(&kms, &body.recipient_private_key_id, der, &user)
        .await
        .map_err(|e| match e {
            // the same answer for every failure of the decryption itself (no padding oracle)
            KmsError::CryptographicError(_) => CryptoApiError::DecryptionFailed,
            other => CryptoApiError::from(other),
        })?;
    Ok(Json(OpenResponse {
        data: Zeroizing::new(b64_encode(&data)),
    }))
}
