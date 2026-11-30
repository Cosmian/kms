//! Cryptographic Message Syntax (RFC 5652): `SignedData` (§5) and `EnvelopedData` (§6) over
//! in-memory keys and certificates.
//!
//! Built on the partial CMS API of [`super::cms_ffi`] and the helpers of [`super::scep_cms`].
//! The functions take already-authorized key material: access control is the caller's job.
//!
//! Every `unsafe` block carries a `// SAFETY:` comment.

use std::ptr;

use foreign_types::{ForeignType, ForeignTypeRef};
use openssl::{
    cms::{CMSOptions, CmsContentInfo},
    hash::MessageDigest,
    pkey::{PKeyRef, Private},
    stack::Stack,
    symm::Cipher,
    x509::{X509, X509PurposeId, X509Ref, store::X509StoreBuilder, verify::X509VerifyFlags},
};

use super::{
    cms_ffi::{CMS_BINARY, CMS_NOSMIMECAP, CMS_SignerInfo},
    scep_cms::{
        MemBio, SIGNER_DIGESTS, add_recipient, check_envelope_algorithms, get_attr, seal,
        set_oaep_key_transport, signer_digest,
    },
};
use crate::{crypto_bail, error::result::CryptoResult};

/// OID of the `signingTime` signed attribute (RFC 5652 §11.3).
const OID_SIGNING_TIME: &str = "1.2.840.113549.1.9.5";

/// A `SignedData` whose signatures and signer chain were verified.
#[derive(Debug)]
pub struct VerifiedSignature {
    /// The certificate of the first signer.
    pub signer: X509,
    /// The `signingTime` signed attribute of the first signer (RFC 3339), if present.
    /// It is claimed by the signer: it is not a trusted timestamp.
    pub signing_time: Option<String>,
}

/// Build a CMS `SignedData` over `data`, signed by `signer`/`key` with `digest`.
///
/// The signer certificate is embedded; the content is omitted when `detached`.
///
/// # Errors
/// Fails when the key does not match the certificate, or OpenSSL cannot sign with this key
/// and digest.
#[expect(unsafe_code, reason = "OpenSSL CMS FFI")] // SAFETY: OpenSSL FFI; justified at each unsafe block
pub fn sign(
    signer: &X509Ref,
    key: &PKeyRef<Private>,
    data: &[u8],
    detached: bool,
    digest: MessageDigest,
) -> CryptoResult<Vec<u8>> {
    let mut flags = CMSOptions::PARTIAL | CMSOptions::BINARY;
    if detached {
        flags |= CMSOptions::DETACHED;
    }
    let cms = CmsContentInfo::sign::<Private>(None, None, None, None, flags)?;
    // SAFETY: `cms`, `signer` and `key` are live; `digest` wraps a static `EVP_MD`.
    let si = unsafe {
        super::cms_ffi::CMS_add1_signer(
            cms.as_ptr(),
            signer.as_ptr(),
            key.as_ptr(),
            digest.as_ptr(),
            CMS_BINARY | CMS_NOSMIMECAP,
        )
    };
    if si.is_null() {
        return Err(openssl::error::ErrorStack::get().into());
    }
    let content = MemBio::over(data)?;
    // SAFETY: `cms` is a partial `SignedData` with its signer added; `content` outlives the call.
    let ok =
        unsafe { super::cms_ffi::CMS_final(cms.as_ptr(), content.0, ptr::null_mut(), CMS_BINARY) };
    if ok != 1 {
        return Err(openssl::error::ErrorStack::get().into());
    }
    Ok(cms.to_der()?)
}

/// Verify a CMS `SignedData` against the trust anchors `trusted`.
///
/// Every signature is checked, and the signer certificate chain up to one of `trusted` (a root,
/// or an intermediate CA: partial chains are accepted) for any purpose. Revocation is not
/// checked. `detached_data` is the content of a detached signature; for an attached one it
/// must be absent or equal to the embedded content. Signer digests other than SHA-256, SHA-384
/// and SHA-512 are refused.
///
/// Returns `Err` for input that is not a usable `SignedData`, and `Ok(Err(reason))` when the
/// message is well-formed but does not verify.
///
/// # Errors
/// See above.
#[expect(unsafe_code, reason = "OpenSSL CMS FFI")] // SAFETY: OpenSSL FFI; justified at each unsafe block
pub fn verify(
    der: &[u8],
    detached_data: Option<&[u8]>,
    trusted: &[X509],
) -> CryptoResult<Result<VerifiedSignature, String>> {
    let mut cms = CmsContentInfo::from_der(der)?;
    // SAFETY: `cms` is live; the returned stack is owned by it.
    let stack = unsafe { super::cms_ffi::CMS_get0_SignerInfos(cms.as_ptr()) };
    if stack.is_null() {
        crypto_bail!("CMS: the message is not a SignedData");
    }
    // SAFETY: `stack` is a valid stack owned by `cms`.
    let count = unsafe { openssl_sys::OPENSSL_sk_num(stack) };
    if count < 1 {
        crypto_bail!("CMS: the SignedData has no signer");
    }
    // SAFETY: the stack holds at least one element.
    let si = unsafe { openssl_sys::OPENSSL_sk_value(stack, 0) }.cast::<CMS_SignerInfo>();
    for index in 0..count {
        // SAFETY: `index < count`.
        let si = unsafe { openssl_sys::OPENSSL_sk_value(stack, index) }.cast::<CMS_SignerInfo>();
        if !SIGNER_DIGESTS.contains(&signer_digest(si)) {
            crypto_bail!("CMS: a signer digest is not SHA-256, SHA-384 or SHA-512");
        }
    }
    // SAFETY: `cms` is live; `CMS_get0_content` returns a pointer into it.
    let detached = unsafe {
        let content = super::cms_ffi::CMS_get0_content(cms.as_ptr());
        content.is_null() || (*content).is_null()
    };
    if detached && detached_data.is_none() {
        crypto_bail!("CMS: the signature is detached: the signed data is required");
    }

    let mut store = X509StoreBuilder::new()?;
    for cert in trusted {
        store.add_cert(cert.clone())?;
    }
    store.set_purpose(X509PurposeId::ANY)?;
    store.set_flags(X509VerifyFlags::PARTIAL_CHAIN)?;
    let store = store.build();
    let mut content = Vec::new();
    if let Err(e) = cms.verify(
        None,
        Some(&store),
        if detached { detached_data } else { None },
        Some(&mut content),
        CMSOptions::BINARY,
    ) {
        return Ok(Err(e.to_string()));
    }
    if !detached && detached_data.is_some_and(|data| data != content) {
        return Ok(Err(
            "the signed content differs from the supplied data".to_owned()
        ));
    }

    let mut signer: *mut openssl_sys::X509 = ptr::null_mut();
    // SAFETY: `si` is live; only the `signer` out-parameter is requested.
    unsafe {
        super::cms_ffi::CMS_SignerInfo_get0_algs(
            si,
            ptr::null_mut(),
            &raw mut signer,
            ptr::null_mut(),
            ptr::null_mut(),
        );
    }
    if signer.is_null() {
        crypto_bail!("CMS: the signer certificate is not in the message");
    }
    // SAFETY: `signer` is a valid X509 owned by `cms`; `to_owned` takes a reference.
    let signer = unsafe { X509Ref::from_ptr(signer) }.to_owned();
    let signing_time = get_attr(si, OID_SIGNING_TIME)?.and_then(|time| rfc3339(&time));
    Ok(Ok(VerifiedSignature {
        signer,
        signing_time,
    }))
}

/// A `UTCTime` (`YYMMDDHHMMSSZ`, RFC 5652 §11.3: years 1950..2049) or `GeneralizedTime`
/// (`YYYYMMDDHHMMSSZ`) as RFC 3339.
fn rfc3339(time: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(time).ok()?.strip_suffix('Z')?;
    if text.len() < 12 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (year, rest) = if text.len() == 12 {
        let (yy, rest) = text.split_at(2);
        let century = if yy.parse::<u8>().ok()? >= 50 {
            "19"
        } else {
            "20"
        };
        (format!("{century}{yy}"), rest)
    } else if text.len() == 14 {
        let (yyyy, rest) = text.split_at(4);
        (yyyy.to_owned(), rest)
    } else {
        return None;
    };
    Some(format!(
        "{year}-{}-{}T{}:{}:{}Z",
        rest.get(0..2)?,
        rest.get(2..4)?,
        rest.get(4..6)?,
        rest.get(6..8)?,
        rest.get(8..10)?
    ))
}

/// Build a CMS `EnvelopedData` of `plaintext`, readable by each of `recipients` (RFC 5652 §6).
///
/// The content is encrypted with `cipher`; an RSA recipient gets RSAES-OAEP (SHA-256) key
/// transport, an elliptic-curve recipient ECDH key agreement.
///
/// # Errors
/// Fails without recipient, or when OpenSSL cannot address a recipient.
pub fn envelope(recipients: &[X509], plaintext: &[u8], cipher: Cipher) -> CryptoResult<Vec<u8>> {
    if recipients.is_empty() {
        crypto_bail!("CMS envelope: at least one recipient is required");
    }
    // With `CMS_PARTIAL` OpenSSL returns before `CMS_final`: the empty stack and data are unused.
    let certs = Stack::<X509>::new()?;
    let cms = CmsContentInfo::encrypt(
        &certs,
        &[],
        cipher,
        CMSOptions::PARTIAL | CMSOptions::BINARY,
    )?;
    for recipient in recipients {
        add_recipient(&cms, recipient, set_oaep_key_transport)?;
    }
    seal(&cms, plaintext)
}

/// Check that `der` is an `EnvelopedData` using only AES-CBC content encryption and RSA key
/// transport (RSAES-OAEP only in FIPS builds), before any key is used.
///
/// # Errors
/// Fails on malformed input or an algorithm outside the allow-list.
pub fn check_envelope(der: &[u8]) -> CryptoResult<()> {
    let cms = CmsContentInfo::from_der(der)?;
    // Walk OpenSSL's DER re-encoding: senders may use BER (indefinite lengths).
    check_envelope_algorithms(&cms.to_der()?)
}

/// Decrypt a CMS `EnvelopedData` with the RSA private key `key`: every recipient is tried, no
/// certificate is needed. The caller should have run [`check_envelope`] first.
///
/// # Errors
/// Fails when `key` opens no recipient or the content cannot be decrypted. OpenSSL substitutes
/// a random content key when the key transport fails, so this reveals nothing about which
/// step failed.
pub fn open(der: &[u8], key: &PKeyRef<Private>) -> CryptoResult<Vec<u8>> {
    Ok(CmsContentInfo::from_der(der)?.decrypt_without_cert_check(key)?)
}

#[cfg(test)]
mod tests {
    use openssl::{
        asn1::Asn1Time,
        bn::BigNum,
        hash::MessageDigest,
        nid::Nid,
        pkey::PKey,
        rsa::Rsa,
        symm::Cipher,
        x509::{X509Builder, X509NameBuilder, extension::BasicConstraints},
    };

    use super::*;

    /// A self-signed CA certificate (RSA 2048) with its key.
    fn ca(common_name: &str) -> (X509, PKey<Private>) {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, common_name)
            .unwrap();
        let name = name.build();
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
        builder.set_serial_number(&serial).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        builder
            .append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();
        (builder.build(), key)
    }

    #[test]
    fn sign_verify_round_trip_attached_and_detached() {
        let (cert, key) = ca("signer");
        for (detached, digest) in [
            (false, MessageDigest::sha256()),
            (true, MessageDigest::sha384()),
            (true, MessageDigest::sha512()),
        ] {
            let der = sign(&cert, &key, b"hello", detached, digest).unwrap();
            let data = detached.then_some(&b"hello"[..]);
            let verified = verify(&der, data, std::slice::from_ref(&cert))
                .unwrap()
                .unwrap();
            assert_eq!(verified.signer.to_der().unwrap(), cert.to_der().unwrap());
            assert!(verified.signing_time.is_some_and(|t| t.ends_with('Z')));
            // tampered or missing data
            if detached {
                verify(&der, Some(b"hellp"), std::slice::from_ref(&cert))
                    .unwrap()
                    .unwrap_err();
                verify(&der, None, std::slice::from_ref(&cert)).unwrap_err();
            }
        }
    }

    #[test]
    fn verify_rejects_unknown_signer_tampering_and_garbage() {
        let (cert, key) = ca("signer");
        let (other, _) = ca("other");
        let mut der = sign(&cert, &key, b"payload", false, MessageDigest::sha256()).unwrap();
        // untrusted signer
        verify(&der, None, std::slice::from_ref(&other))
            .unwrap()
            .unwrap_err();
        // the embedded content is the only place "payload" appears
        let at = der.windows(7).position(|w| w == b"payload").unwrap();
        der[at] ^= 1;
        verify(&der, None, std::slice::from_ref(&cert))
            .unwrap()
            .unwrap_err();
        // attached content that differs from the supplied data
        let der = sign(&cert, &key, b"payload", false, MessageDigest::sha256()).unwrap();
        verify(&der, Some(b"other"), std::slice::from_ref(&cert))
            .unwrap()
            .unwrap_err();
        // not CMS at all, and a CMS that is not a SignedData
        verify(b"not asn1", None, &[]).unwrap_err();
        let env = envelope(std::slice::from_ref(&cert), b"x", Cipher::aes_128_cbc()).unwrap();
        verify(&env, None, &[cert]).unwrap_err();
    }

    #[test]
    fn envelope_round_trip_for_several_ciphers_and_recipients() {
        let (cert_a, key_a) = ca("a");
        let (cert_b, key_b) = ca("b");
        let recipients = [cert_a, cert_b];
        for cipher in [
            Cipher::aes_128_cbc(),
            Cipher::aes_192_cbc(),
            Cipher::aes_256_cbc(),
        ] {
            let der = envelope(&recipients, b"secret", cipher).unwrap();
            check_envelope(&der).unwrap();
            assert_eq!(open(&der, &key_a).unwrap(), b"secret");
            assert_eq!(open(&der, &key_b).unwrap(), b"secret");
        }
        let stranger = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let der = envelope(&recipients, b"secret", Cipher::aes_256_cbc()).unwrap();
        open(&der, &stranger).unwrap_err();
        envelope(&[], b"secret", Cipher::aes_256_cbc()).unwrap_err();
    }

    #[test]
    fn check_envelope_refuses_other_algorithms_and_garbage() {
        let (cert, _) = ca("a");
        let der = envelope(
            std::slice::from_ref(&cert),
            b"secret",
            Cipher::aes_128_gcm(),
        )
        .unwrap();
        // AES-GCM makes OpenSSL build an AuthEnvelopedData (RFC 5083), which is not accepted
        check_envelope(&der).unwrap_err();
        check_envelope(b"\x30\x03\x02\x01\x00").unwrap_err();
    }

    #[test]
    fn times_are_rendered_as_rfc3339() {
        assert_eq!(
            rfc3339(b"261130120102Z").as_deref(),
            Some("2026-11-30T12:01:02Z")
        );
        assert_eq!(
            rfc3339(b"20511130120102Z").as_deref(),
            Some("2051-11-30T12:01:02Z")
        );
        assert_eq!(
            rfc3339(b"491130120102Z").as_deref(),
            Some("2049-11-30T12:01:02Z")
        );
        assert_eq!(
            rfc3339(b"501130120102Z").as_deref(),
            Some("1950-11-30T12:01:02Z")
        );
        assert_eq!(rfc3339(b"2611301201Z"), None);
        assert_eq!(rfc3339(b"26113012010x2Z"), None);
    }
}
