//! CMC (Certificate Management over CMS, RFC 5272) messages over CMS `SignedData`.
//!
//! - [`parse_request`] verifies the signatures of a request and decodes it: a Full PKI Request
//!   (RFC 5272 §3.2, a `PKIData` in a `SignedData`) or a Simple PKI Request carried in a
//!   `SignedData` (a PKCS#10 request as `id-data`).
//! - [`certification_request`] checks the proof of possession of one certification request (a
//!   PKCS#10 request, or a CRMF `CertReqMsg`, RFC 4211) and returns what to hand to `Certify`.
//! - [`build_full_response`] produces a Full PKI Response (RFC 5272 §4.2): a `PKIResponse` in a
//!   `SignedData` signed by the CA, carrying the issued certificates.
//!
//! The ASN.1 is read with a small non-recursive DER reader: definite lengths only, every
//! sequence bounded, no panic on malformed input. The functions take already-authorized key
//! material: access control is the caller's job.
//!
//! Every `unsafe` block carries a `// SAFETY:` comment.

use std::{collections::HashSet, ptr};

use foreign_types::{ForeignType, ForeignTypeRef};
use openssl::{
    asn1::{Asn1Object, Asn1ObjectRef},
    bn::BigNum,
    cms::{CMSOptions, CmsContentInfo},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, PKeyRef, Private},
    sign::Verifier,
    stack::Stack,
    x509::{X509, X509Ref, X509Req},
};
use x509_parser::asn1_rs::Oid;

use super::{
    cms::{
        MAX_CERTIFICATES, SignatureScheme, ensure_signing_certificate, signature_scheme,
        signer_certificate, signer_infos,
    },
    cms_ffi::{CMS_BINARY, CMS_NOSMIMECAP},
    drain_error_queue,
    ffi::MemBio,
    scep_cms::{SIGNER_DIGESTS, signer_digest},
};
use crate::{crypto_bail, crypto_error, error::result::CryptoResult};

/// Most controls of a `PKIData`.
pub const MAX_CONTROLS: usize = 32;
/// Most certification requests of a `PKIData`: each one costs a signature check and, when
/// accepted, a certificate signature.
pub const MAX_REQUESTS: usize = 16;
/// Most `AttributeValue`s of a control that are looked at (only the first one is used).
const MAX_CONTROL_VALUES: usize = 16;

/// `id-data` (RFC 5652 §4), the encapsulated content type of a Simple PKI Request in a
/// `SignedData`.
const OID_DATA: &str = "1.2.840.113549.1.7.1";
/// `id-cct-PKIData` (RFC 5272 §3.2.1).
pub const OID_CCT_PKI_DATA: &str = "1.3.6.1.5.5.7.12.2";
/// `id-cct-PKIResponse` (RFC 5272 §4.2.1).
pub const OID_CCT_PKI_RESPONSE: &str = "1.3.6.1.5.5.7.12.3";
/// `id-cmc-transactionId` control (RFC 5272 §6.6): an `INTEGER`.
pub const OID_CMC_TRANSACTION_ID: &str = "1.3.6.1.5.5.7.7.5";
/// `id-cmc-senderNonce` control (RFC 5272 §6.6): an `OCTET STRING`.
pub const OID_CMC_SENDER_NONCE: &str = "1.3.6.1.5.5.7.7.6";
/// `id-cmc-recipientNonce` control (RFC 5272 §6.6): an `OCTET STRING`.
pub const OID_CMC_RECIPIENT_NONCE: &str = "1.3.6.1.5.5.7.7.7";
/// `id-cmc-revokeRequest` control (RFC 5272 §6.11).
pub const OID_CMC_REVOKE_REQUEST: &str = "1.3.6.1.5.5.7.7.17";
/// `id-cmc-statusInfoV2` control (RFC 5272 §6.1.1).
pub const OID_CMC_STATUS_INFO_V2: &str = "1.3.6.1.5.5.7.7.25";

/// `CMCStatus` success (RFC 5272 §6.1.3).
pub const STATUS_SUCCESS: u8 = 0;
/// `CMCStatus` failed.
pub const STATUS_FAILED: u8 = 2;
/// `CMCStatus` noSupport.
pub const STATUS_NO_SUPPORT: u8 = 4;

/// `CMCFailInfo` badAlg (RFC 5272 §6.1.4).
pub const FAIL_BAD_ALG: u8 = 0;
/// `CMCFailInfo` badRequest.
pub const FAIL_BAD_REQUEST: u8 = 2;
/// `CMCFailInfo` badCertId.
pub const FAIL_BAD_CERT_ID: u8 = 4;
/// `CMCFailInfo` unsupportedExt.
pub const FAIL_UNSUPPORTED_EXT: u8 = 5;
/// `CMCFailInfo` badIdentity.
pub const FAIL_BAD_IDENTITY: u8 = 7;
/// `CMCFailInfo` popRequired.
pub const FAIL_POP_REQUIRED: u8 = 8;
/// `CMCFailInfo` popFailed.
pub const FAIL_POP_FAILED: u8 = 9;
/// `CMCFailInfo` internalCAError.
pub const FAIL_INTERNAL_CA_ERROR: u8 = 11;

// DER tags used by the messages.
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_ENUMERATED: u8 = 0x0a;
const TAG_UTF8_STRING: u8 = 0x0c;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
/// Context-specific constructed tag `[n]`.
const fn context(n: u8) -> u8 {
    0xa0 | n
}

// ── DER reader ─────────────────────────────────────────────────────────────────────────────

/// One DER element.
#[derive(Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
    /// The whole element: tag, length and content.
    raw: &'a [u8],
}

/// Read the element at the start of `input`; returns it and the bytes that follow. Only
/// single-byte tags and definite lengths are accepted.
fn read_tlv(input: &[u8]) -> CryptoResult<(Tlv<'_>, &[u8])> {
    let truncated = || crypto_error!("CMC: truncated ASN.1");
    let (&tag, rest) = input.split_first().ok_or_else(truncated)?;
    if tag & 0x1f == 0x1f {
        crypto_bail!("CMC: ASN.1 high tag numbers are not supported");
    }
    let (&first, rest) = rest.split_first().ok_or_else(truncated)?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            crypto_bail!("CMC: ASN.1 indefinite or oversized length");
        }
        let (bytes, rest) = rest.split_at_checked(count).ok_or_else(truncated)?;
        let length = bytes
            .iter()
            .fold(0_usize, |acc, byte| (acc << 8) | usize::from(*byte));
        (length, rest)
    };
    let (content, remaining) = rest.split_at_checked(length).ok_or_else(truncated)?;
    let raw = input
        .get(..input.len().saturating_sub(remaining.len()))
        .ok_or_else(truncated)?;
    Ok((Tlv { tag, content, raw }, remaining))
}

/// The elements of `content`, at most `max`.
fn children(content: &[u8], max: usize) -> CryptoResult<Vec<Tlv<'_>>> {
    let mut items = Vec::new();
    let mut rest = content;
    while !rest.is_empty() {
        if items.len() >= max {
            crypto_bail!("CMC: more than {max} elements in a sequence");
        }
        let (item, next) = read_tlv(rest)?;
        items.push(item);
        rest = next;
    }
    Ok(items)
}

/// The single element of `input`, which must have tag `tag`.
fn single(input: &[u8], tag: u8, what: &str) -> CryptoResult<()> {
    let (item, rest) = read_tlv(input)?;
    if item.tag != tag || !rest.is_empty() {
        crypto_bail!("CMC: {what} is not a single element of the expected type");
    }
    Ok(())
}

fn expect_tag<'a>(item: &Tlv<'a>, tag: u8, what: &str) -> CryptoResult<&'a [u8]> {
    if item.tag != tag {
        crypto_bail!("CMC: {what} has an unexpected ASN.1 type");
    }
    Ok(item.content)
}

/// A non-negative `INTEGER` of at most 32 bits (a `BodyPartID`, RFC 5272 §3.2.2).
fn uint32(content: &[u8], what: &str) -> CryptoResult<u32> {
    let bad = || crypto_error!("CMC: {what} is not an INTEGER of 0..4294967295");
    let (&first, _) = content.split_first().ok_or_else(bad)?;
    if first >= 0x80 {
        return Err(bad());
    }
    let digits = content.strip_prefix(&[0]).unwrap_or(content);
    if digits.len() > 4 {
        return Err(bad());
    }
    Ok(digits
        .iter()
        .fold(0_u32, |acc, byte| (acc << 8) | u32::from(*byte)))
}

fn body_part_id(item: &Tlv<'_>, what: &str) -> CryptoResult<u32> {
    uint32(expect_tag(item, TAG_INTEGER, what)?, what)
}

fn oid_string(item: &Tlv<'_>, what: &str) -> CryptoResult<String> {
    Ok(Oid::new(std::borrow::Cow::Borrowed(expect_tag(item, TAG_OID, what)?)).to_id_string())
}

// ── DER writer ─────────────────────────────────────────────────────────────────────────────

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len().saturating_add(6));
    out.push(tag);
    match u8::try_from(content.len()) {
        Ok(length) if length < 0x80 => out.push(length),
        _ => {
            let bytes = content.len().to_be_bytes();
            let significant: Vec<u8> = bytes.iter().copied().skip_while(|b| *b == 0).collect();
            out.push(u8::try_from(significant.len()).map_or(0x88, |n| 0x80 | n));
            out.extend_from_slice(&significant);
        }
    }
    out.extend_from_slice(content);
    out
}

fn concat(parts: &[&[u8]]) -> Vec<u8> {
    parts.iter().flat_map(|part| part.iter().copied()).collect()
}

fn sequence(parts: &[&[u8]]) -> Vec<u8> {
    tlv(TAG_SEQUENCE, &concat(parts))
}

fn der_uint(value: u32) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let mut digits: Vec<u8> = bytes.iter().copied().skip_while(|b| *b == 0).collect();
    if digits.first().is_none_or(|b| *b >= 0x80) {
        digits.insert(0, 0);
    }
    tlv(TAG_INTEGER, &digits)
}

fn der_oid(dotted: &str) -> CryptoResult<Vec<u8>> {
    let object = Asn1Object::from_str(dotted).map_err(|e| crypto_error!("invalid OID: {e}"))?;
    Ok(tlv(TAG_OID, object.as_slice()))
}

// ── Messages ───────────────────────────────────────────────────────────────────────────────

/// One control of a `PKIData` (RFC 5272 §3.2.1.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Control {
    /// The `bodyPartID` of the control.
    pub body_part_id: u32,
    /// The dotted OID of the control.
    pub oid: String,
    /// The DER of the first `AttributeValue`; empty when the control has none.
    pub value: Vec<u8>,
}

/// A certification request of a `PKIData` (RFC 5272 §3.2.1.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Certification {
    /// A PKCS#10 `CertificationRequest` (DER).
    Pkcs10(Vec<u8>),
    /// A CRMF `CertReqMsg` (DER); the `certReqId` is the body part ID (RFC 5272 §3.2.1.2.2).
    Crmf(Vec<u8>),
    /// An externally defined request (RFC 5272 §3.2.1.2.3).
    Other,
}

/// An element of the `reqSequence` of a `PKIData`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaggedRequest {
    /// The `bodyPartID` of the request.
    pub body_part_id: u32,
    /// The request.
    pub certification: Certification,
}

/// A `PKIData` (RFC 5272 §3.2.1). The `cmsSequence` and `otherMsgSequence` are not read: they
/// matter only to controls that refer to them, none of which is supported.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PkiData {
    /// The controls.
    pub controls: Vec<Control>,
    /// The certification requests.
    pub requests: Vec<TaggedRequest>,
}

/// A decoded CMC request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CmcMessage {
    /// A Full PKI Request.
    Full(PkiData),
    /// A Simple PKI Request, wrapped in a `SignedData` or sent bare: the DER of the PKCS#10
    /// request, whose content is not checked yet.
    Simple(Vec<u8>),
}

/// A CMC request whose signatures verified.
#[derive(Debug)]
pub struct CmcRequest {
    /// The certificate of the first signer, taken from the message. Its trust chain is **not**
    /// evaluated: it only says who signed.
    pub signer: X509,
    /// The decoded content.
    pub message: CmcMessage,
}

/// Why a certification request is refused: the `CMCStatus` and `CMCFailInfo` to report, and a
/// reason for the log (never sent to the client).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rejection {
    /// `CMCStatus`.
    pub status: u8,
    /// `CMCFailInfo`.
    pub fail_info: u8,
    /// What was wrong.
    pub reason: String,
}

impl Rejection {
    fn new(status: u8, fail_info: u8, reason: impl Into<String>) -> Self {
        Self {
            status,
            fail_info,
            reason: reason.into(),
        }
    }

    fn bad_request(reason: impl Into<String>) -> Self {
        Self::new(STATUS_FAILED, FAIL_BAD_REQUEST, reason)
    }
}

/// Whether `der` encloses `oid` as the encapsulated content type of the `SignedData` `cms`.
#[expect(unsafe_code, reason = "OpenSSL CMS FFI")] // SAFETY: OpenSSL FFI; justified at each unsafe block
fn content_type_is(cms: &CmsContentInfo, oid: &str) -> CryptoResult<bool> {
    // SAFETY: `cms` is live; the returned object is owned by it.
    let content_type = unsafe { super::cms_ffi::CMS_get0_eContentType(cms.as_ptr()) };
    if content_type.is_null() {
        crypto_bail!("CMC: the SignedData has no content type");
    }
    // SAFETY: `content_type` is a valid `ASN1_OBJECT` that outlives this borrow.
    let content_type = unsafe { Asn1ObjectRef::from_ptr(content_type.cast_mut()) };
    // both OIDs are known to OpenSSL, so an unknown content type (`UNDEF`) never matches
    let expected = super::oid::nid_of(oid);
    Ok(expected != Nid::UNDEF && content_type.nid() == expected)
}

/// Verify the signatures of a CMC request and decode it.
///
/// Every signature is checked with the certificate embedded in the message, but the signer
/// certificate chain is **not** evaluated: with a request signed by the key being certified
/// (RFC 5272 §3.2) there is no chain yet. The caller decides what the signature is worth.
/// Signer digests other than SHA-256, SHA-384 and SHA-512 are refused.
///
/// # Errors
/// Fails on input that is not a `SignedData` of a CMC request, on more than [`super::cms::MAX_SIGNERS`]
/// signers or [`MAX_CERTIFICATES`] certificates, on a refused digest, on a signature that does
/// not verify, and on a malformed `PKIData`.
#[expect(unsafe_code, reason = "OpenSSL CMS FFI")] // SAFETY: OpenSSL FFI; justified at each unsafe block
pub fn parse_request(der: &[u8]) -> CryptoResult<CmcRequest> {
    let mut cms = CmsContentInfo::from_der(der)?;
    let signer_infos = signer_infos(&cms)?;
    // SAFETY: `cms` is live; the new stack is owned by the `Stack`, which frees it.
    let certificates = unsafe { super::cms_ffi::CMS_get1_certs(cms.as_ptr()) };
    if !certificates.is_null() {
        // SAFETY: `certificates` is a new `STACK_OF(X509)` that nobody else owns.
        let certificates = unsafe { Stack::<X509>::from_ptr(certificates.cast()) };
        if certificates.len() > MAX_CERTIFICATES {
            crypto_bail!("CMC: more than {MAX_CERTIFICATES} certificates");
        }
    }
    for &si in &signer_infos {
        if !SIGNER_DIGESTS.contains(&signer_digest(si)) {
            crypto_bail!("CMC: a signer digest is not SHA-256, SHA-384 or SHA-512");
        }
    }
    // SAFETY: `cms` is live; `CMS_get0_content` returns a pointer into it.
    let detached = unsafe {
        let content = super::cms_ffi::CMS_get0_content(cms.as_ptr());
        content.is_null() || (*content).is_null()
    };
    if detached {
        crypto_bail!("CMC: the request has no encapsulated content");
    }
    let mut content = Vec::new();
    cms.verify(
        None,
        None,
        None,
        Some(&mut content),
        CMSOptions::NO_SIGNER_CERT_VERIFY | CMSOptions::BINARY,
    )
    .map_err(|e| crypto_error!("CMC: the signature does not verify: {e}"))?;

    let mut signer = None;
    for &si in &signer_infos {
        let certificate = signer_certificate(si)?;
        ensure_signing_certificate(&certificate)?;
        // OpenSSL verifies an EC signature without looking at the declared algorithm: it must
        // agree with the key, or a policy checked on the declared one would be moot.
        if !signature_scheme(si)?.fits_key(certificate.public_key()?.id()) {
            crypto_bail!("CMC: the signature algorithm does not match the signer key");
        }
        signer.get_or_insert(certificate);
    }
    let Some(signer) = signer else {
        crypto_bail!("CMC: the SignedData has no signer");
    };

    let message = if content_type_is(&cms, OID_CCT_PKI_DATA)? {
        CmcMessage::Full(parse_pki_data(&content)?)
    } else if content_type_is(&cms, OID_DATA)? {
        single(&content, TAG_SEQUENCE, "the PKCS#10 request")?;
        CmcMessage::Simple(content)
    } else {
        crypto_bail!("CMC: the encapsulated content is neither a PKIData nor a PKCS#10 request");
    };
    Ok(CmcRequest { signer, message })
}

/// Decode a Simple PKI Request sent as a bare DER PKCS#10 request (`application/pkcs10`,
/// RFC 5273 §3). No CMS signature wraps it: its proof of possession, checked by
/// [`verified_pkcs10`], is all that binds it to its key.
///
/// # Errors
/// Fails when `der` is not a single DER `SEQUENCE` of definite length.
pub fn parse_bare_pkcs10(der: &[u8]) -> CryptoResult<CmcMessage> {
    single(der, TAG_SEQUENCE, "the PKCS#10 request")?;
    Ok(CmcMessage::Simple(der.to_vec()))
}

/// Decode a `PKIData` (RFC 5272 §3.2.1).
fn parse_pki_data(content: &[u8]) -> CryptoResult<PkiData> {
    let (outer, rest) = read_tlv(content)?;
    if outer.tag != TAG_SEQUENCE || !rest.is_empty() {
        crypto_bail!("CMC: the PKIData is not a SEQUENCE");
    }
    let parts = children(outer.content, 4)?;
    let [controls, requests, cms_sequence, other_messages] = parts.as_slice() else {
        crypto_bail!("CMC: the PKIData must have four sequences");
    };
    for part in &parts {
        expect_tag(part, TAG_SEQUENCE, "a PKIData sequence")?;
    }
    // not read, but they must be well-formed
    children(cms_sequence.content, MAX_CONTROLS)?;
    children(other_messages.content, MAX_CONTROLS)?;

    let mut ids = HashSet::new();
    let mut unique = |id: u32| -> CryptoResult<u32> {
        // RFC 5272 §3.2.2: 0 designates the PKIData itself
        if id == 0 || !ids.insert(id) {
            crypto_bail!("CMC: bodyPartID {id} is reserved or repeated");
        }
        Ok(id)
    };
    let mut parsed_controls = Vec::new();
    for control in children(controls.content, MAX_CONTROLS)? {
        let fields = children(expect_tag(&control, TAG_SEQUENCE, "a control")?, 3)?;
        let [id, oid, values] = fields.as_slice() else {
            crypto_bail!("CMC: a control must be a TaggedAttribute");
        };
        let values = children(
            expect_tag(values, TAG_SET, "the values of a control")?,
            MAX_CONTROL_VALUES,
        )?;
        parsed_controls.push(Control {
            body_part_id: unique(body_part_id(id, "a control bodyPartID")?)?,
            oid: oid_string(oid, "a control type")?,
            value: values
                .first()
                .map(|value| value.raw.to_vec())
                .unwrap_or_default(),
        });
    }
    let mut parsed_requests = Vec::new();
    for request in children(requests.content, MAX_REQUESTS)? {
        let (id, certification) = if request.tag == context(0) {
            // tcr: IMPLICIT TaggedCertificationRequest
            let fields = children(request.content, 2)?;
            let [id, csr] = fields.as_slice() else {
                crypto_bail!("CMC: a tcr must be a TaggedCertificationRequest");
            };
            expect_tag(csr, TAG_SEQUENCE, "a PKCS#10 request")?;
            (
                body_part_id(id, "a request bodyPartID")?,
                Certification::Pkcs10(csr.raw.to_vec()),
            )
        } else if request.tag == context(1) {
            // crm: IMPLICIT CertReqMsg, identified by its certReqId
            let message = tlv(TAG_SEQUENCE, request.content);
            let (fields, _, _) = crmf_parts(&message)?;
            let id = fields
                .first()
                .ok_or_else(|| crypto_error!("CMC: a CertRequest has no certReqId"))?;
            (
                body_part_id(id, "a certReqId")?,
                Certification::Crmf(message),
            )
        } else if request.tag == context(2) {
            // orm: an externally defined request
            let fields = children(request.content, 3)?;
            let id = fields
                .first()
                .ok_or_else(|| crypto_error!("CMC: an orm has no bodyPartID"))?;
            (
                body_part_id(id, "a request bodyPartID")?,
                Certification::Other,
            )
        } else {
            crypto_bail!("CMC: a request is neither tcr, crm nor orm");
        };
        parsed_requests.push(TaggedRequest {
            body_part_id: unique(id)?,
            certification,
        });
    }
    Ok(PkiData {
        controls: parsed_controls,
        requests: parsed_requests,
    })
}

// ── Certification requests ─────────────────────────────────────────────────────────────────

/// A certification request whose proof of possession verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifiedRequest {
    /// A PKCS#10 request (DER), signed by the key it certifies.
    Pkcs10(Vec<u8>),
    /// The key and subject of a CRMF `CertReqMsg`: there is no PKCS#10 request to sign, the
    /// signature of the CRMF proof of possession was checked instead.
    PublicKey {
        /// The DER `Name` of the requested subject.
        subject: Vec<u8>,
        /// The DER `SubjectPublicKeyInfo` of the key.
        public_key: Vec<u8>,
    },
}

/// Check the proof of possession of `certification` and return what to certify.
///
/// A PKCS#10 request is returned as received after its self-signature is checked. A CRMF
/// `CertReqMsg` (RFC 4211) has its POP checked (RFC 4211 §4.1: a signature over the
/// `CertRequest`; `raVerified` and the key-encipherment/agreement methods are not supported) and
/// is reduced to its subject and public key: a template that asks for anything else (validity,
/// serial number, issuer, extensions, ...) is refused, because the CA decides those.
///
/// # Errors
/// The [`Rejection`] to report: malformed or unsupported request, or failed POP.
pub fn certification_request(certification: &Certification) -> Result<VerifiedRequest, Rejection> {
    match certification {
        Certification::Pkcs10(der) => verified_pkcs10(der).map(VerifiedRequest::Pkcs10),
        Certification::Crmf(der) => verified_crmf(der),
        Certification::Other => Err(Rejection::new(
            STATUS_NO_SUPPORT,
            FAIL_BAD_REQUEST,
            "externally defined certification requests are not supported",
        )),
    }
}

/// Check the proof of possession of a PKCS#10 request (RFC 2986 §3): its signature verifies
/// with the public key it carries. Returns the request unchanged.
///
/// # Errors
/// The [`Rejection`] to report.
pub fn verified_pkcs10(der: &[u8]) -> Result<Vec<u8>, Rejection> {
    let request = X509Req::from_der(der)
        .map_err(|e| Rejection::bad_request(format!("invalid PKCS#10 request: {e}")))?;
    let key = request
        .public_key()
        .map_err(|e| Rejection::bad_request(format!("PKCS#10 request public key: {e}")))?;
    let valid = drain_error_queue(request.verify(&key))
        .map_err(|e| Rejection::new(STATUS_FAILED, FAIL_POP_FAILED, format!("POP: {e}")))?;
    if !valid {
        return Err(Rejection::new(
            STATUS_FAILED,
            FAIL_POP_FAILED,
            "the PKCS#10 signature is invalid (proof of possession failed)",
        ));
    }
    Ok(der.to_vec())
}

/// `(certReq, certReq element, popo)` of a CRMF `CertReqMsg` (RFC 4211 §3).
type CrmfParts<'a> = (Vec<Tlv<'a>>, Tlv<'a>, Option<Tlv<'a>>);

fn crmf_parts(message: &[u8]) -> CryptoResult<CrmfParts<'_>> {
    let (outer, rest) = read_tlv(message)?;
    if outer.tag != TAG_SEQUENCE || !rest.is_empty() {
        crypto_bail!("CMC: a CertReqMsg is not a SEQUENCE");
    }
    let fields = children(outer.content, 3)?;
    let mut fields = fields.into_iter();
    let cert_request = fields
        .next()
        .ok_or_else(|| crypto_error!("CMC: a CertReqMsg has no certReq"))?;
    expect_tag(&cert_request, TAG_SEQUENCE, "a CertRequest")?;
    let popo = fields.next();
    if fields.next().is_some() {
        // RFC 5272 §3.2.1.2.2: regInfo MUST NOT be used
        crypto_bail!("CMC: CRMF regInfo is not allowed");
    }
    Ok((children(cert_request.content, 3)?, cert_request, popo))
}

/// The digest and scheme of a signature algorithm OID, among the signature algorithms the KMS
/// accepts for a proof of possession.
fn pop_algorithm(algorithm: &str) -> Option<(MessageDigest, SignatureScheme)> {
    let rsa = SignatureScheme::RsaPkcs1v15;
    let ecdsa = SignatureScheme::Ecdsa;
    Some(match algorithm {
        "1.2.840.113549.1.1.11" => (MessageDigest::sha256(), rsa),
        "1.2.840.113549.1.1.12" => (MessageDigest::sha384(), rsa),
        "1.2.840.113549.1.1.13" => (MessageDigest::sha512(), rsa),
        "1.2.840.10045.4.3.2" => (MessageDigest::sha256(), ecdsa),
        "1.2.840.10045.4.3.3" => (MessageDigest::sha384(), ecdsa),
        "1.2.840.10045.4.3.4" => (MessageDigest::sha512(), ecdsa),
        _ => return None,
    })
}

/// Verify a CRMF `CertReqMsg` and extract its subject and public key.
fn verified_crmf(message: &[u8]) -> Result<VerifiedRequest, Rejection> {
    let malformed = |e: crate::error::CryptoError| Rejection::bad_request(e.to_string());
    let (fields, cert_request, popo) = crmf_parts(message).map_err(malformed)?;
    let [_, template, rest @ ..] = fields.as_slice() else {
        return Err(Rejection::bad_request("a CertRequest has no certTemplate"));
    };
    if !rest.is_empty() {
        // controls (regToken, pkiArchiveOptions, ...) change what the CA must do
        return Err(Rejection::bad_request("CRMF controls are not supported"));
    }
    let template = children(
        expect_tag(template, TAG_SEQUENCE, "a certTemplate").map_err(malformed)?,
        10,
    )
    .map_err(malformed)?;
    for field in &template {
        // [5] subject and [6] publicKey only; [9] extensions get their own failure (RFC 5272 §3.2.1.2.2)
        if field.tag == context(9) {
            return Err(Rejection::new(
                STATUS_FAILED,
                FAIL_UNSUPPORTED_EXT,
                "requested extensions are not supported",
            ));
        }
        if field.tag != context(5) && field.tag != context(6) {
            return Err(Rejection::bad_request(
                "the certTemplate may only carry a subject and a public key",
            ));
        }
    }
    let field = |n: u8| template.iter().find(|field| field.tag == context(n));
    // RFC 5272 §3.2.1.2.2: subject and publicKey MUST be present
    let subject =
        field(5).ok_or_else(|| Rejection::bad_request("the certTemplate has no subject"))?;
    let subject = children(subject.content, 1)
        .map_err(|e| Rejection::bad_request(format!("the certTemplate subject: {e}")))?
        .first()
        .copied()
        .filter(|name| name.tag == TAG_SEQUENCE)
        .ok_or_else(|| Rejection::bad_request("the certTemplate subject is not a Name"))?;
    let public_key = field(6)
        .map(|field| tlv(TAG_SEQUENCE, field.content))
        .ok_or_else(|| Rejection::bad_request("the certTemplate has no publicKey"))?;
    let key = PKey::public_key_from_der(&public_key)
        .map_err(|e| Rejection::bad_request(format!("CRMF public key: {e}")))?;
    verify_crmf_pop(popo, cert_request.raw, &key)?;
    Ok(VerifiedRequest::PublicKey {
        subject: subject.raw.to_vec(),
        public_key,
    })
}

/// RFC 4211 §4.1: the `popo` must be a `signature` (`[1]`) over the DER of the `CertRequest`,
/// with no `poposkInput` (RFC 5272 §3.2.1.2.2).
fn verify_crmf_pop(
    popo: Option<Tlv<'_>>,
    cert_request: &[u8],
    key: &PKeyRef<openssl::pkey::Public>,
) -> Result<(), Rejection> {
    let unsupported = || {
        Rejection::new(
            STATUS_FAILED,
            FAIL_POP_REQUIRED,
            "a proof of possession by signature is required",
        )
    };
    let popo = popo.ok_or_else(unsupported)?;
    if popo.tag != context(1) {
        // raVerified, keyEncipherment and keyAgreement are not supported
        return Err(unsupported());
    }
    let malformed =
        |what: &dyn std::fmt::Display| Rejection::bad_request(format!("CRMF POP: {what}"));
    let fields = children(popo.content, 3).map_err(|e| malformed(&e))?;
    let [algorithm, signature] = fields.as_slice() else {
        return Err(malformed(
            &"poposkInput is not allowed, and a signature is required",
        ));
    };
    let algorithm = children(
        expect_tag(algorithm, TAG_SEQUENCE, "the POP algorithm").map_err(|e| malformed(&e))?,
        2,
    )
    .map_err(|e| malformed(&e))?;
    let algorithm = algorithm
        .first()
        .ok_or_else(|| malformed(&"no signature algorithm"))
        .and_then(|oid| oid_string(oid, "the POP algorithm").map_err(|e| malformed(&e)))?;
    // OpenSSL verifies with the key whatever algorithm is declared: an EC key declared as RSA
    // would pass, so the declared algorithm must fit the key, as for a CMS signer
    let digest = pop_algorithm(&algorithm)
        .filter(|(_, scheme)| scheme.fits_key(key.id()))
        .map(|(digest, _)| digest)
        .ok_or_else(|| {
            Rejection::new(
                STATUS_FAILED,
                FAIL_BAD_ALG,
                format!("POP signature algorithm {algorithm} is not supported for this key"),
            )
        })?;
    let bits =
        expect_tag(signature, TAG_BIT_STRING, "the POP signature").map_err(|e| malformed(&e))?;
    let signature = bits
        .split_first()
        .filter(|(unused, _)| **unused == 0)
        .map(|(_, signature)| signature)
        .ok_or_else(|| malformed(&"the signature is not a whole number of bytes"))?;
    let failed = |reason: String| Rejection::new(STATUS_FAILED, FAIL_POP_FAILED, reason);
    let valid = Verifier::new(digest, key)
        .and_then(|mut verifier| verifier.verify_oneshot(signature, cert_request))
        .map_err(|e| failed(format!("POP: {e}")))?;
    if !valid {
        return Err(failed(
            "the CRMF signature is invalid (proof of possession failed)".to_owned(),
        ));
    }
    Ok(())
}

// ── Revocation ─────────────────────────────────────────────────────────────────────────────

/// A `RevokeRequest` control (RFC 5272 §6.11). The shared secret and the invalidity date are
/// not read: the KMS authorizes a revocation by the caller's rights on the certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokeRequest {
    /// The DER of the `issuerName` of the certificate to revoke.
    pub issuer_name: Vec<u8>,
    /// The serial number as uppercase hexadecimal, as `openssl x509 -serial` prints it.
    pub serial_hex: String,
    /// The `CRLReason` (RFC 5280 §5.3.1).
    pub reason: u8,
}

/// Decode the value (DER) of a [`OID_CMC_REVOKE_REQUEST`] control.
///
/// # Errors
/// Fails on a malformed value, or a negative serial number.
pub fn parse_revoke_request(value: &[u8]) -> CryptoResult<RevokeRequest> {
    let (request, rest) = read_tlv(value)?;
    if !rest.is_empty() {
        crypto_bail!("CMC: trailing bytes after a RevokeRequest");
    }
    let fields = children(expect_tag(&request, TAG_SEQUENCE, "a RevokeRequest")?, 6)?;
    let [issuer, serial, reason, ..] = fields.as_slice() else {
        crypto_bail!("CMC: a RevokeRequest needs an issuer, a serial number and a reason");
    };
    expect_tag(issuer, TAG_SEQUENCE, "the issuerName")?;
    let serial = expect_tag(serial, TAG_INTEGER, "the serial number")?;
    if serial.first().is_none_or(|byte| *byte >= 0x80) {
        crypto_bail!("CMC: the serial number is not a positive INTEGER");
    }
    let reason = expect_tag(reason, TAG_ENUMERATED, "the revocation reason")?;
    let reason = match reason {
        [code] => *code,
        _ => crypto_bail!("CMC: the revocation reason is out of range"),
    };
    Ok(RevokeRequest {
        issuer_name: issuer.raw.to_vec(),
        serial_hex: BigNum::from_slice(serial)?
            .to_hex_str()?
            .to_ascii_uppercase(),
        reason,
    })
}

// ── Response ───────────────────────────────────────────────────────────────────────────────

/// The status of one element of a request: a `CMCStatusInfoV2` (RFC 5272 §6.1.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusInfo {
    /// `CMCStatus`.
    pub status: u8,
    /// The `bodyPartID`s the status applies to.
    pub body_part_ids: Vec<u32>,
    /// A human-readable text. It reaches the client: it must not carry internal detail.
    pub message: Option<String>,
    /// `CMCFailInfo`, with a failed status.
    pub fail_info: Option<u8>,
}

/// What a Full PKI Response says (RFC 5272 §4.2.1).
#[derive(Clone, Debug, Default)]
pub struct ResponseBody<'a> {
    /// The value of the request's `transactionId` control (DER `INTEGER`), echoed.
    pub transaction_id: Option<&'a [u8]>,
    /// The value of the request's `senderNonce` control (DER `OCTET STRING`), echoed as the
    /// `recipientNonce`.
    pub recipient_nonce: Option<&'a [u8]>,
    /// A fresh `senderNonce` (RFC 5272 §6.6).
    pub sender_nonce: Option<&'a [u8]>,
    /// The status of each processed element.
    pub statuses: Vec<StatusInfo>,
}

fn tagged_attribute(body_part_id: u32, oid: &str, value: &[u8]) -> CryptoResult<Vec<u8>> {
    Ok(sequence(&[
        &der_uint(body_part_id),
        &der_oid(oid)?,
        &tlv(TAG_SET, value),
    ]))
}

fn status_info_value(info: &StatusInfo) -> Vec<u8> {
    let body_list: Vec<u8> = info
        .body_part_ids
        .iter()
        .flat_map(|id| der_uint(*id))
        .collect();
    let message = info
        .message
        .as_deref()
        .map(|text| tlv(TAG_UTF8_STRING, text.as_bytes()));
    let fail_info = info.fail_info.map(|code| der_uint(u32::from(code)));
    sequence(&[
        &der_uint(u32::from(info.status)),
        &tlv(TAG_SEQUENCE, &body_list),
        message.as_deref().unwrap_or_default(),
        fail_info.as_deref().unwrap_or_default(),
    ])
}

/// The DER `PKIResponse` of `body` (RFC 5272 §4.2.1).
fn pki_response(body: &ResponseBody<'_>) -> CryptoResult<Vec<u8>> {
    let mut next_id = 1_u32;
    let mut controls = Vec::new();
    let mut add = |oid: &str, value: &[u8]| -> CryptoResult<()> {
        controls.extend(tagged_attribute(next_id, oid, value)?);
        next_id = next_id.saturating_add(1);
        Ok(())
    };
    for status in &body.statuses {
        add(OID_CMC_STATUS_INFO_V2, &status_info_value(status))?;
    }
    if let Some(transaction_id) = body.transaction_id {
        add(OID_CMC_TRANSACTION_ID, transaction_id)?;
    }
    if let Some(nonce) = body.sender_nonce {
        add(OID_CMC_SENDER_NONCE, &tlv(TAG_OCTET_STRING, nonce))?;
    }
    if let Some(nonce) = body.recipient_nonce {
        add(OID_CMC_RECIPIENT_NONCE, nonce)?;
    }
    Ok(sequence(&[
        &tlv(TAG_SEQUENCE, &controls),
        &tlv(TAG_SEQUENCE, &[]),
        &tlv(TAG_SEQUENCE, &[]),
    ]))
}

/// A `SignedData` over `content`, of content type `content_type`, signed by `signer`/`key`
/// (SHA-256) and carrying `certificates` with the signer certificate.
#[expect(unsafe_code, reason = "OpenSSL CMS FFI")] // SAFETY: OpenSSL FFI; justified at each unsafe block
fn sign_content(
    signer: &X509Ref,
    key: &PKeyRef<Private>,
    certificates: &[X509],
    content_type: &str,
    content: &[u8],
) -> CryptoResult<Vec<u8>> {
    let mut stack = Stack::<X509>::new()?;
    for certificate in certificates {
        stack.push(certificate.clone())?;
    }
    let cms = CmsContentInfo::sign::<Private>(
        None,
        None,
        Some(&stack),
        None,
        CMSOptions::PARTIAL | CMSOptions::BINARY,
    )?;
    let content_type =
        Asn1Object::from_str(content_type).map_err(|e| crypto_error!("invalid OID: {e}"))?;
    // SAFETY: `cms` is a live partial `SignedData`; OpenSSL copies the object.
    if unsafe { super::cms_ffi::CMS_set1_eContentType(cms.as_ptr(), content_type.as_ptr()) } != 1 {
        return Err(openssl::error::ErrorStack::get().into());
    }
    // SAFETY: `cms`, `signer` and `key` are live; `EVP_sha256` returns a static `EVP_MD`.
    let signer_info = unsafe {
        super::cms_ffi::CMS_add1_signer(
            cms.as_ptr(),
            signer.as_ptr(),
            key.as_ptr(),
            openssl_sys::EVP_sha256(),
            CMS_BINARY | CMS_NOSMIMECAP,
        )
    };
    if signer_info.is_null() {
        return Err(openssl::error::ErrorStack::get().into());
    }
    let data = MemBio::over(content)?;
    // SAFETY: `cms` is a partial `SignedData` with its signer added; `data` outlives the call.
    let ok = unsafe {
        super::cms_ffi::CMS_final(cms.as_ptr(), data.as_ptr(), ptr::null_mut(), CMS_BINARY)
    };
    if ok != 1 {
        return Err(openssl::error::ErrorStack::get().into());
    }
    Ok(cms.to_der()?)
}

/// Build a Full PKI Response: a `SignedData` of a `PKIResponse`, signed by `signer`/`key`
/// (SHA-256). The `certificates` (the issued certificates and their chain) and the signer
/// certificate are embedded (RFC 5272 §4.2).
///
/// # Errors
/// Fails when OpenSSL cannot build or sign the structure.
pub fn build_full_response(
    signer: &X509Ref,
    key: &PKeyRef<Private>,
    certificates: &[X509],
    body: &ResponseBody<'_>,
) -> CryptoResult<Vec<u8>> {
    sign_content(
        signer,
        key,
        certificates,
        OID_CCT_PKI_RESPONSE,
        &pki_response(body)?,
    )
}

#[cfg(test)]
mod tests {
    use openssl::{
        asn1::Asn1Time,
        ec::{EcGroup, EcKey},
        error::ErrorStack,
        rsa::Rsa,
        sign::Signer,
        x509::{X509Name, X509NameBuilder},
    };

    use super::*;

    fn rsa_key() -> PKey<Private> {
        PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
    }

    fn name(cn: &str) -> X509Name {
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", cn).unwrap();
        name.build()
    }

    fn self_signed(cn: &str, key: &PKey<Private>) -> X509 {
        let name = name(cn);
        let mut b = X509::builder().unwrap();
        b.set_version(2).unwrap();
        b.set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(&name).unwrap();
        b.set_pubkey(key).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        b.sign(key, MessageDigest::sha256()).unwrap();
        b.build()
    }

    /// A PKCS#10 request for `key`, signed by `signing_key`.
    fn pkcs10(cn: &str, key: &PKey<Private>, signing_key: &PKey<Private>) -> Vec<u8> {
        let mut b = X509Req::builder().unwrap();
        b.set_version(0).unwrap();
        b.set_subject_name(&name(cn)).unwrap();
        b.set_pubkey(key).unwrap();
        b.sign(signing_key, MessageDigest::sha256()).unwrap();
        b.build().to_der().unwrap()
    }

    /// `CertReqMsg` for `key` (`certReqId` 1); `popo` selects the proof of possession.
    fn crmf(cn: &str, key: &PKey<Private>, popo: Popo) -> Vec<u8> {
        let spki = key.public_key_to_der().unwrap();
        let (spki, _) = read_tlv(&spki).unwrap();
        let template = sequence(&[
            &tlv(context(5), &name(cn).to_der().unwrap()),
            &tlv(context(6), spki.content),
        ]);
        let cert_request = sequence(&[&der_uint(1), &template]);
        let (signing_key, algorithm) = match popo {
            Popo::Signature(signing_key) => (signing_key, "1.2.840.113549.1.1.11"),
            Popo::Declared(signing_key, algorithm) => (signing_key, algorithm),
            Popo::RaVerified => return sequence(&[&cert_request, &tlv(0x80, &[])]),
        };
        let mut signer = Signer::new(MessageDigest::sha256(), signing_key).unwrap();
        let mut bits = vec![0];
        bits.extend(signer.sign_oneshot_to_vec(&cert_request).unwrap());
        let algorithm = sequence(&[&der_oid(algorithm).unwrap(), &tlv(0x05, &[])]);
        let popo = tlv(
            context(1),
            &concat(&[&algorithm, &tlv(TAG_BIT_STRING, &bits)]),
        );
        sequence(&[&cert_request, &popo])
    }

    #[derive(Clone, Copy)]
    enum Popo<'a> {
        /// A SHA-256 RSA signature (`sha256WithRSAEncryption`).
        Signature(&'a PKey<Private>),
        /// A SHA-256 signature declared as the signature algorithm OID given.
        Declared(&'a PKey<Private>, &'static str),
        RaVerified,
    }

    fn tcr(id: u32, csr: &[u8]) -> Vec<u8> {
        tlv(context(0), &concat(&[&der_uint(id), csr]))
    }

    fn crm(message: &[u8]) -> Vec<u8> {
        tlv(context(1), read_tlv(message).unwrap().0.content)
    }

    fn pki_data(controls: &[Vec<u8>], requests: &[Vec<u8>]) -> Vec<u8> {
        let join = |items: &[Vec<u8>]| items.iter().flatten().copied().collect::<Vec<u8>>();
        sequence(&[
            &tlv(TAG_SEQUENCE, &join(controls)),
            &tlv(TAG_SEQUENCE, &join(requests)),
            &tlv(TAG_SEQUENCE, &[]),
            &tlv(TAG_SEQUENCE, &[]),
        ])
    }

    fn signed(content_type: &str, content: &[u8], signer: &X509, key: &PKey<Private>) -> Vec<u8> {
        sign_content(signer, key, &[], content_type, content).unwrap()
    }

    #[test]
    fn full_request_with_pkcs10_verifies_and_decodes() {
        let key = rsa_key();
        let signer = self_signed("client", &key);
        let csr = pkcs10("device", &key, &key);
        let transaction = tagged_attribute(1, OID_CMC_TRANSACTION_ID, &der_uint(7)).unwrap();
        let der = signed(
            OID_CCT_PKI_DATA,
            &pki_data(&[transaction], &[tcr(2, &csr)]),
            &signer,
            &key,
        );
        let request = parse_request(&der).unwrap();
        assert_eq!(request.signer.to_der().unwrap(), signer.to_der().unwrap());
        let CmcMessage::Full(data) = request.message else {
            panic!("a Full PKI Request");
        };
        assert_eq!(data.controls.len(), 1);
        assert_eq!(data.controls[0].oid, OID_CMC_TRANSACTION_ID);
        assert_eq!(data.controls[0].value, der_uint(7));
        assert_eq!(data.requests.len(), 1);
        assert_eq!(data.requests[0].body_part_id, 2);
        assert_eq!(
            certification_request(&data.requests[0].certification).unwrap(),
            VerifiedRequest::Pkcs10(csr)
        );
    }

    #[test]
    fn simple_request_is_a_pkcs10_in_a_signed_data() {
        let key = rsa_key();
        let signer = self_signed("client", &key);
        let csr = pkcs10("device", &key, &key);
        let request = parse_request(&signed(OID_DATA, &csr, &signer, &key)).unwrap();
        assert_eq!(request.message, CmcMessage::Simple(csr));
    }

    #[test]
    fn tampered_request_is_rejected() {
        let key = rsa_key();
        let signer = self_signed("client", &key);
        let content = pki_data(&[], &[tcr(1, &pkcs10("device", &key, &key))]);
        let mut der = signed(OID_CCT_PKI_DATA, &content, &signer, &key);
        let at = der
            .windows(b"device".len())
            .position(|window| window == b"device")
            .unwrap();
        der[at] = b'D';
        parse_request(&der).unwrap_err();
    }

    #[test]
    fn unrelated_content_type_is_rejected() {
        let key = rsa_key();
        let signer = self_signed("client", &key);
        let der = signed(OID_CCT_PKI_RESPONSE, &pki_data(&[], &[]), &signer, &key);
        parse_request(&der).unwrap_err();
    }

    #[test]
    fn pkcs10_with_wrong_signature_fails_pop() {
        let key = rsa_key();
        let rejection = verified_pkcs10(&pkcs10("device", &key, &rsa_key())).unwrap_err();
        assert_eq!(rejection.status, STATUS_FAILED);
        assert_eq!(rejection.fail_info, FAIL_POP_FAILED);
    }

    /// A failed proof of possession leaves no error on the thread's OpenSSL error queue (#1888).
    #[test]
    fn pkcs10_pop_check_drains_the_error_queue() {
        let key = rsa_key();
        let valid = pkcs10("device", &key, &key);
        let mut flipped = valid.clone();
        *flipped.last_mut().unwrap() ^= 0x01;

        drop(ErrorStack::get());
        verified_pkcs10(&valid).unwrap();
        assert!(ErrorStack::get().errors().is_empty());

        let rejection = verified_pkcs10(&flipped).unwrap_err();
        assert_eq!(rejection.fail_info, FAIL_POP_FAILED);
        assert!(ErrorStack::get().errors().is_empty());

        let rejection = verified_pkcs10(&valid[..valid.len() / 2]).unwrap_err();
        assert_eq!(rejection.fail_info, FAIL_BAD_REQUEST);
        assert!(ErrorStack::get().errors().is_empty());
    }

    #[test]
    fn crmf_with_signature_pop_yields_the_subject_and_key() {
        let key = rsa_key();
        let message = crmf("device", &key, Popo::Signature(&key));
        let VerifiedRequest::PublicKey {
            subject,
            public_key,
        } = certification_request(&Certification::Crmf(message)).unwrap()
        else {
            panic!("a public key request");
        };
        assert_eq!(subject, name("device").to_der().unwrap());
        assert_eq!(public_key, key.public_key_to_der().unwrap());
    }

    #[test]
    fn crmf_template_with_extensions_or_validity_is_refused() {
        let key = rsa_key();
        let spki = key.public_key_to_der().unwrap();
        let (spki, _) = read_tlv(&spki).unwrap();
        for (extra, fail_info) in [
            (tlv(context(9), &[]), FAIL_UNSUPPORTED_EXT),
            (tlv(context(4), &[]), FAIL_BAD_REQUEST),
        ] {
            let template = sequence(&[
                &tlv(context(5), &name("device").to_der().unwrap()),
                &tlv(context(6), spki.content),
                &extra,
            ]);
            let cert_request = sequence(&[&der_uint(1), &template]);
            let mut signer = Signer::new(MessageDigest::sha256(), &key).unwrap();
            let mut bits = vec![0];
            bits.extend(signer.sign_oneshot_to_vec(&cert_request).unwrap());
            let algorithm =
                sequence(&[&der_oid("1.2.840.113549.1.1.11").unwrap(), &tlv(0x05, &[])]);
            let popo = tlv(
                context(1),
                &concat(&[&algorithm, &tlv(TAG_BIT_STRING, &bits)]),
            );
            let message = sequence(&[&cert_request, &popo]);
            let rejection = certification_request(&Certification::Crmf(message)).unwrap_err();
            assert_eq!(rejection.fail_info, fail_info);
        }
    }

    #[test]
    fn crmf_pop_by_another_key_fails() {
        let key = rsa_key();
        let message = crmf("device", &key, Popo::Signature(&rsa_key()));
        let rejection = certification_request(&Certification::Crmf(message)).unwrap_err();
        assert_eq!(rejection.fail_info, FAIL_POP_FAILED);
    }

    #[test]
    fn crmf_pop_algorithm_must_fit_the_key() {
        let ec = PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
        )
        .unwrap();
        let rsa = rsa_key();
        for (key, algorithm) in [
            (&ec, "1.2.840.113549.1.1.11"),
            (&rsa, "1.2.840.10045.4.3.2"),
        ] {
            let message = crmf("device", key, Popo::Declared(key, algorithm));
            let rejection = certification_request(&Certification::Crmf(message)).unwrap_err();
            assert_eq!(rejection.fail_info, FAIL_BAD_ALG, "{algorithm}");
        }
        let message = crmf("device", &ec, Popo::Declared(&ec, "1.2.840.10045.4.3.2"));
        certification_request(&Certification::Crmf(message)).unwrap();
    }

    #[test]
    fn crmf_without_signature_pop_is_refused() {
        let key = rsa_key();
        let message = crmf("device", &key, Popo::RaVerified);
        let rejection = certification_request(&Certification::Crmf(message)).unwrap_err();
        assert_eq!(rejection.fail_info, FAIL_POP_REQUIRED);
    }

    #[test]
    fn crmf_in_a_full_request_is_identified_by_its_cert_req_id() {
        let key = rsa_key();
        let signer = self_signed("client", &key);
        let message = crmf("device", &key, Popo::Signature(&key));
        let der = signed(
            OID_CCT_PKI_DATA,
            &pki_data(&[], &[crm(&message)]),
            &signer,
            &key,
        );
        let CmcMessage::Full(data) = parse_request(&der).unwrap().message else {
            panic!("a Full PKI Request");
        };
        assert_eq!(data.requests[0].body_part_id, 1);
        assert_eq!(data.requests[0].certification, Certification::Crmf(message));
    }

    #[test]
    fn malformed_pki_data_is_rejected() {
        let key = rsa_key();
        let csr = pkcs10("device", &key, &key);
        let two_of_the_same = pki_data(&[], &[tcr(1, &csr), tcr(1, &csr)]);
        assert!(
            parse_pki_data(&two_of_the_same).is_err(),
            "duplicate bodyPartID"
        );
        assert!(
            parse_pki_data(&pki_data(&[], &[tcr(0, &csr)])).is_err(),
            "bodyPartID 0 is reserved"
        );
        let too_many: Vec<Vec<u8>> = (1..=17).map(|id| tcr(id, &csr)).collect();
        assert!(
            parse_pki_data(&pki_data(&[], &too_many)).is_err(),
            "request cap"
        );
        let good = pki_data(&[], &[tcr(1, &csr)]);
        for cut in [0, 1, 3, good.len() - 1] {
            assert!(parse_pki_data(&good[..cut]).is_err(), "truncated at {cut}");
        }
        assert!(
            parse_pki_data(&[0x30, 0x80, 0x00, 0x00]).is_err(),
            "indefinite length"
        );
        parse_pki_data(&sequence(&[&tlv(TAG_SEQUENCE, &[])])).unwrap_err();
        parse_request(b"not a CMS").unwrap_err();
    }

    #[test]
    fn revoke_request_is_decoded() {
        let issuer = name("ca").to_der().unwrap();
        let value = sequence(&[
            &issuer,
            &tlv(TAG_INTEGER, &[0x01, 0x02]),
            &tlv(TAG_ENUMERATED, &[1]),
        ]);
        let request = parse_revoke_request(&value).unwrap();
        assert_eq!(request.issuer_name, issuer);
        assert_eq!(request.serial_hex, "0102");
        assert_eq!(request.reason, 1);
        let negative = sequence(&[
            &issuer,
            &tlv(TAG_INTEGER, &[0xff]),
            &tlv(TAG_ENUMERATED, &[1]),
        ]);
        parse_revoke_request(&negative).unwrap_err();
        parse_revoke_request(&value[..value.len() - 1]).unwrap_err();
    }

    #[test]
    fn full_response_is_a_signed_pki_response() {
        let key = rsa_key();
        let ca = self_signed("ca", &key);
        let issued = self_signed("device", &rsa_key());
        let body = ResponseBody {
            transaction_id: Some(&der_uint(7)),
            recipient_nonce: Some(&tlv(TAG_OCTET_STRING, &[1; 16])),
            sender_nonce: Some(&[2; 16]),
            statuses: vec![StatusInfo {
                status: STATUS_SUCCESS,
                body_part_ids: vec![2],
                message: None,
                fail_info: None,
            }],
        };
        let der = build_full_response(&ca, &key, std::slice::from_ref(&issued), &body).unwrap();
        let cms = CmsContentInfo::from_der(&der).unwrap();
        assert!(content_type_is(&cms, OID_CCT_PKI_RESPONSE).unwrap());
        let verified = super::super::cms::verify(&der, None, &[ca])
            .unwrap()
            .unwrap();
        assert_eq!(
            verified.signer.subject_name().to_der().unwrap(),
            name("ca").to_der().unwrap()
        );
        assert!(
            find(&der, &issued.to_der().unwrap()),
            "the issued certificate is embedded"
        );
    }

    fn find(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }
}
