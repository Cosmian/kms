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
    nid::Nid,
    pkey::{Id, PKeyRef, Private},
    stack::Stack,
    symm::Cipher,
    x509::{X509, X509PurposeId, X509Ref, store::X509StoreBuilder, verify::X509VerifyFlags},
};
use x509_parser::{
    extensions::KeyUsage,
    prelude::{FromDer, X509Certificate},
};
use zeroize::Zeroizing;

pub use super::scep_cms::{EnvelopeAlgorithms, KeyTransport, MAX_RECIPIENTS};
use super::{
    cms_ffi::{CMS_BINARY, CMS_NOSMIMECAP, CMS_SignerInfo},
    ffi::MemBio,
    scep_cms::{
        SIGNER_DIGESTS, add_recipient, check_envelope_algorithms,
        envelope_algorithms as parse_envelope_algorithms, get_attr, hash_and_mgf1, seal,
        set_oaep_key_transport, signer_digest, signer_signature_algorithm,
        signer_signature_parameters,
    },
};
use crate::{crypto_bail, crypto_error, error::result::CryptoResult};

/// Most signers, and most embedded certificates, of a `SignedData` to verify: each signer costs
/// a signature check and a chain validation.
pub const MAX_SIGNERS: usize = 8;
/// See [`MAX_SIGNERS`].
pub const MAX_CERTIFICATES: usize = 64;

/// OID of the `signingTime` signed attribute (RFC 5652 §11.3).
const OID_SIGNING_TIME: &str = "1.2.840.113549.1.9.5";

/// A `SignedData` whose signatures and signer chain were verified.
#[derive(Debug)]
pub struct VerifiedSignature {
    /// The certificate of the first signer.
    pub signer: X509,
    /// The certificates of all the signers, in message order (the first is `signer`).
    pub signers: Vec<X509>,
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
pub fn sign(
    signer: &X509Ref,
    key: &PKeyRef<Private>,
    data: &[u8],
    detached: bool,
    digest: MessageDigest,
) -> CryptoResult<Vec<u8>> {
    sign_with(&[(signer, key)], data, detached, digest)
}

/// [`sign`] with several signers, which share `digest`.
#[expect(unsafe_code, reason = "OpenSSL CMS FFI")] // SAFETY: OpenSSL FFI; justified at each unsafe block
fn sign_with(
    signers: &[(&X509Ref, &PKeyRef<Private>)],
    data: &[u8],
    detached: bool,
    digest: MessageDigest,
) -> CryptoResult<Vec<u8>> {
    let mut flags = CMSOptions::PARTIAL | CMSOptions::BINARY;
    if detached {
        flags |= CMSOptions::DETACHED;
    }
    let cms = CmsContentInfo::sign::<Private>(None, None, None, None, flags)?;
    for (signer, key) in signers {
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
    }
    let content = MemBio::over(data)?;
    // SAFETY: `cms` is a partial `SignedData` with its signers added; `content` outlives the call.
    let ok = unsafe {
        super::cms_ffi::CMS_final(cms.as_ptr(), content.as_ptr(), ptr::null_mut(), CMS_BINARY)
    };
    if ok != 1 {
        return Err(openssl::error::ErrorStack::get().into());
    }
    Ok(cms.to_der()?)
}

/// The certificate of a verified signer, which OpenSSL located among the message's certificates.
#[expect(unsafe_code, reason = "OpenSSL CMS FFI")] // SAFETY: OpenSSL FFI; justified at each unsafe block
pub(super) fn signer_certificate(si: *mut CMS_SignerInfo) -> CryptoResult<X509> {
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
    // SAFETY: `signer` is a valid X509 owned by the message; `to_owned` takes a reference.
    Ok(unsafe { X509Ref::from_ptr(signer) }.to_owned())
}

/// The `SignerInfo`s of the `SignedData` `cms` (1 to [`MAX_SIGNERS`]); the pointers are valid
/// while `cms` is.
#[expect(unsafe_code, reason = "OpenSSL CMS FFI")] // SAFETY: OpenSSL FFI; justified at each unsafe block
pub(super) fn signer_infos(cms: &CmsContentInfo) -> CryptoResult<Vec<*mut CMS_SignerInfo>> {
    // SAFETY: `cms` is live; the returned stack is owned by it.
    let stack = unsafe { super::cms_ffi::CMS_get0_SignerInfos(cms.as_ptr()) };
    if stack.is_null() {
        // `CMS_get0_SignerInfos` queued an error: do not leave it for the next operation
        drop(openssl::error::ErrorStack::get());
        crypto_bail!("CMS: the message is not a SignedData");
    }
    // SAFETY: `stack` is a valid stack owned by `cms`.
    let count = unsafe { openssl_sys::OPENSSL_sk_num(stack) };
    if count < 1 {
        crypto_bail!("CMS: the SignedData has no signer");
    }
    if usize::try_from(count).map_or(true, |count| count > MAX_SIGNERS) {
        crypto_bail!("CMS: more than {MAX_SIGNERS} signers");
    }
    Ok((0..count)
        // SAFETY: `index < count`.
        .map(|index| {
            unsafe { openssl_sys::OPENSSL_sk_value(stack, index) }.cast::<CMS_SignerInfo>()
        })
        .collect())
}

/// The signature scheme of a CMS signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureScheme {
    /// RSASSA-PKCS1-v1_5 (RFC 8017 §8.2).
    RsaPkcs1v15,
    /// RSASSA-PSS (RFC 8017 §8.1).
    RsaPss,
    /// ECDSA (RFC 5753 §2.1.1).
    Ecdsa,
}

impl SignatureScheme {
    /// Whether the scheme is an RSA one (PKCS#1 v1.5 or PSS), as opposed to ECDSA.
    #[must_use]
    pub const fn is_rsa(self) -> bool {
        matches!(self, Self::RsaPkcs1v15 | Self::RsaPss)
    }

    /// The scheme [`sign`] uses with a key of type `key`: RSASSA-PKCS1-v1_5 or ECDSA.
    #[must_use]
    pub const fn of_key(key: Id) -> Option<Self> {
        match key {
            Id::RSA => Some(Self::RsaPkcs1v15),
            Id::EC => Some(Self::Ecdsa),
            _ => None,
        }
    }

    /// Whether a signature declared as `self` can come from a key of type `key`. OpenSSL
    /// verifies an EC signature whatever RSA algorithm it is declared as, so a policy checked on
    /// the declared scheme is only meaningful when this holds. An `id-RSASSA-PSS` key only
    /// makes RSASSA-PSS signatures (RFC 4055 §1.2).
    #[must_use]
    pub const fn fits_key(self, key: Id) -> bool {
        matches!(
            (self, key),
            (Self::RsaPkcs1v15 | Self::RsaPss, Id::RSA)
                | (Self::RsaPss, Id::RSA_PSS)
                | (Self::Ecdsa, Id::EC)
        )
    }
}

/// The algorithms of one signature of a `SignedData`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignerAlgorithms {
    /// The digest (`sha256`, ...).
    pub digest: Nid,
    /// The signature scheme.
    pub scheme: SignatureScheme,
    /// The hash of the MGF1 mask generation function of an RSASSA-PSS signature.
    pub pss_mgf1: Option<Nid>,
}

/// The signature scheme declared by the `SignerInfo` `si`.
pub(super) fn signature_scheme(si: *mut CMS_SignerInfo) -> CryptoResult<SignatureScheme> {
    Ok(match signer_signature_algorithm(si) {
        Nid::RSAENCRYPTION
        | Nid::SHA256WITHRSAENCRYPTION
        | Nid::SHA384WITHRSAENCRYPTION
        | Nid::SHA512WITHRSAENCRYPTION => SignatureScheme::RsaPkcs1v15,
        Nid::RSASSAPSS => SignatureScheme::RsaPss,
        Nid::ECDSA_WITH_SHA256 | Nid::ECDSA_WITH_SHA384 | Nid::ECDSA_WITH_SHA512 => {
            SignatureScheme::Ecdsa
        }
        other => crypto_bail!(
            "CMS: the signature algorithm {} is not supported",
            other.short_name().unwrap_or("unknown")
        ),
    })
}

/// The digest and signature scheme of every signer of a `SignedData`, read from the message
/// without verifying it, so that they can be checked against a policy first.
///
/// # Errors
/// Fails when `der` is not a `SignedData` with 1 to [`MAX_SIGNERS`] signers, or a signature uses
/// an algorithm other than RSASSA-PKCS1-v1_5, RSASSA-PSS or ECDSA.
pub fn signer_algorithms(der: &[u8]) -> CryptoResult<Vec<SignerAlgorithms>> {
    let cms = CmsContentInfo::from_der(der)?;
    signer_infos(&cms)?
        .into_iter()
        .map(|si| {
            let scheme = signature_scheme(si)?;
            let pss_mgf1 = if scheme == SignatureScheme::RsaPss {
                Some(hash_and_mgf1(&signer_signature_parameters(si))?.1)
            } else {
                None
            };
            Ok(SignerAlgorithms {
                digest: signer_digest(si),
                scheme,
                pss_mgf1,
            })
        })
        .collect()
}

/// The algorithms declared by an `EnvelopedData`: the key transport of every recipient and the
/// content cipher, read without using any key.
///
/// # Errors
/// Fails on malformed input, more than [`MAX_RECIPIENTS`] recipients, or a recipient that does
/// not use key transport.
pub fn envelope_algorithms(der: &[u8]) -> CryptoResult<EnvelopeAlgorithms> {
    let cms = CmsContentInfo::from_der(der)?;
    // Walk OpenSSL's DER re-encoding: senders may use BER (indefinite lengths).
    parse_envelope_algorithms(&cms.to_der()?)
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
/// message is well-formed but does not verify. Any `CMS_verify` failure, including an OpenSSL,
/// provider or allocation error, is reported as `Ok(Err(reason))`.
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
    let signer_infos = signer_infos(&cms)?;
    // SAFETY: `cms` is live; the new stack is owned by the `Stack`, which frees it.
    let certificates = unsafe { super::cms_ffi::CMS_get1_certs(cms.as_ptr()) };
    if !certificates.is_null() {
        // SAFETY: `certificates` is a new `STACK_OF(X509)` that nobody else owns.
        let certificates = unsafe { Stack::<X509>::from_ptr(certificates.cast()) };
        if certificates.len() > MAX_CERTIFICATES {
            crypto_bail!("CMS: more than {MAX_CERTIFICATES} certificates");
        }
    }
    for &si in &signer_infos {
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

    let mut signers = Vec::with_capacity(signer_infos.len());
    let mut signing_time = None;
    for (index, &each) in signer_infos.iter().enumerate() {
        let signer = signer_certificate(each)?;
        if let Err(reason) = ensure_signing_certificate(&signer) {
            return Ok(Err(reason.to_string()));
        }
        // OpenSSL verifies an EC or DSA signature without looking at the declared algorithm:
        // it must agree with the key, or a policy checked on the declared one would be moot.
        if !signature_scheme(each)?.fits_key(signer.public_key()?.id()) {
            return Ok(Err(
                "the signature algorithm does not match the signer key".to_owned()
            ));
        }
        if index == 0 {
            signing_time = get_attr(each, OID_SIGNING_TIME)?.map(|time| {
                rfc3339(&time).unwrap_or_else(|| String::from_utf8_lossy(&time).into_owned())
            });
        }
        signers.push(signer);
    }
    let Some(signer) = signers.first().cloned() else {
        crypto_bail!("CMS: the SignedData has no signer");
    };
    Ok(Ok(VerifiedSignature {
        signer,
        signers,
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

/// RFC 5280 §4.2.1.3: when the certificate has a `keyUsage` extension it must allow `purpose`.
fn ensure_key_usage(
    certificate: &X509Ref,
    purpose: &str,
    allowed: impl Fn(&KeyUsage) -> bool,
) -> CryptoResult<()> {
    let der = certificate.to_der()?;
    let (_, parsed) = X509Certificate::from_der(&der)
        .map_err(|e| crypto_error!("CMS: unparsable certificate: {e}"))?;
    match parsed.key_usage() {
        Ok(Some(extension)) if !allowed(extension.value) => {
            crypto_bail!("CMS: the certificate keyUsage does not allow {purpose}")
        }
        Ok(_) => Ok(()),
        Err(e) => crypto_bail!("CMS: invalid certificate keyUsage extension: {e}"),
    }
}

/// Fail unless the `keyUsage` of `certificate`, when present, allows `digitalSignature` or
/// `nonRepudiation`/`contentCommitment` (RFC 5280 §4.2.1.3).
///
/// # Errors
/// Fails when the extension forbids signing or cannot be parsed.
pub fn ensure_signing_certificate(certificate: &X509Ref) -> CryptoResult<()> {
    ensure_key_usage(certificate, "signing", |usage| {
        usage.digital_signature() || usage.non_repudiation()
    })
}

/// Build a CMS `EnvelopedData` of `plaintext`, readable by each of `recipients` (RFC 5652 §6).
///
/// The content is encrypted with `cipher`; each recipient gets RSAES-OAEP (SHA-256) key
/// transport. Only RSA recipients are accepted: OpenSSL's ECDH key agreement defaults to a SHA-1
/// KDF, and [`open`] could not open the result.
///
/// # Errors
/// Fails without recipient, with more than [`MAX_RECIPIENTS`], with a recipient that is not an
/// RSA certificate allowing key encipherment, or when OpenSSL cannot address a recipient.
pub fn envelope(recipients: &[X509], plaintext: &[u8], cipher: Cipher) -> CryptoResult<Vec<u8>> {
    if recipients.is_empty() {
        crypto_bail!("CMS envelope: at least one recipient is required");
    }
    if recipients.len() > MAX_RECIPIENTS {
        crypto_bail!("CMS envelope: more than {MAX_RECIPIENTS} recipients");
    }
    for recipient in recipients {
        if recipient.public_key()?.id() != Id::RSA {
            crypto_bail!("CMS envelope: only RSA recipient certificates are supported");
        }
        ensure_key_usage(recipient, "key encipherment", KeyUsage::key_encipherment)?;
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

/// Decrypt a CMS `EnvelopedData` with the RSA private key `key`, whose `certificate` selects the
/// `RecipientInfo` to use. The caller should have run [`check_envelope`] first.
///
/// The certificate is mandatory: OpenSSL without it tries every recipient and answers a failed
/// key transport with a random content key (RFC 3218 §2.3.2 countermeasure), so the CBC padding is
/// valid about once in 256 attempts and garbage is returned instead of an error. With it, a key
/// that is not a recipient is refused every time.
///
/// # Errors
/// Fails when `certificate` names no recipient or the content cannot be decrypted. The error does
/// not reveal which step failed.
pub fn open(
    der: &[u8],
    key: &PKeyRef<Private>,
    certificate: &X509,
) -> CryptoResult<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(
        CmsContentInfo::from_der(der)?.decrypt(key, certificate)?,
    ))
}

#[cfg(test)]
mod tests {
    use openssl::{
        asn1::Asn1Time,
        bn::BigNum,
        ec::{EcGroup, EcKey},
        hash::MessageDigest,
        nid::Nid,
        pkey::PKey,
        rsa::Rsa,
        symm::Cipher,
        x509::{
            X509Builder, X509Extension, X509NameBuilder,
            extension::{BasicConstraints, KeyUsage as KeyUsageExtension},
        },
    };

    use super::*;

    /// A self-signed CA certificate (RSA 2048) with its key.
    fn ca(common_name: &str) -> (X509, PKey<Private>) {
        ca_with(
            common_name,
            PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap(),
            None,
        )
    }

    /// A self-signed certificate of `key`, with an optional `keyUsage` extension.
    fn ca_with(
        common_name: &str,
        key: PKey<Private>,
        key_usage: Option<X509Extension>,
    ) -> (X509, PKey<Private>) {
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
        if let Some(key_usage) = key_usage {
            builder.append_extension(key_usage).unwrap();
        }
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
        let recipients = [cert_a.clone(), cert_b.clone()];
        for cipher in [
            Cipher::aes_128_cbc(),
            Cipher::aes_192_cbc(),
            Cipher::aes_256_cbc(),
        ] {
            let der = envelope(&recipients, b"secret", cipher).unwrap();
            check_envelope(&der).unwrap();
            assert_eq!(open(&der, &key_a, &cert_a).unwrap().as_slice(), b"secret");
            assert_eq!(open(&der, &key_b, &cert_b).unwrap().as_slice(), b"secret");
        }
        envelope(&[], b"secret", Cipher::aes_256_cbc()).unwrap_err();
    }

    /// Without the certificate OpenSSL answers a key that is not a recipient with garbage about
    /// once in 256 attempts; with it, the refusal is certain.
    #[test]
    fn a_key_that_is_not_a_recipient_is_always_refused_with_its_certificate() {
        let (cert_a, _) = ca("a");
        let (stranger_cert, stranger_key) = ca("stranger");
        let der = envelope(&[cert_a], b"secret", Cipher::aes_256_cbc()).unwrap();
        for _ in 0..512 {
            open(&der, &stranger_key, &stranger_cert).unwrap_err();
        }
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
    fn key_usage_is_enforced_when_present() {
        let rsa = || PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let usage = |build: fn(&mut KeyUsageExtension) -> &mut KeyUsageExtension| {
            let mut extension = KeyUsageExtension::new();
            build(&mut extension).critical();
            extension.build().unwrap()
        };
        let (signer, signer_key) = ca_with("s", rsa(), Some(usage(|k| k.digital_signature())));
        let (encryptor, encryptor_key) = ca_with("e", rsa(), Some(usage(|k| k.key_encipherment())));
        // a certificate that may only sign is not an envelope recipient, and the other way round
        envelope(std::slice::from_ref(&signer), b"x", Cipher::aes_256_cbc()).unwrap_err();
        envelope(
            std::slice::from_ref(&encryptor),
            b"x",
            Cipher::aes_256_cbc(),
        )
        .unwrap();
        ensure_signing_certificate(&signer).unwrap();
        ensure_signing_certificate(&encryptor).unwrap_err();
        let der = sign(
            &encryptor,
            &encryptor_key,
            b"x",
            false,
            MessageDigest::sha256(),
        )
        .unwrap();
        verify(&der, None, std::slice::from_ref(&encryptor))
            .unwrap()
            .unwrap_err();
        let der = sign(&signer, &signer_key, b"x", false, MessageDigest::sha256()).unwrap();
        verify(&der, None, &[signer]).unwrap().unwrap();
    }

    #[test]
    fn every_signer_needs_a_signing_certificate() {
        let rsa = || PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let usage = |build: fn(&mut KeyUsageExtension) -> &mut KeyUsageExtension| {
            let mut extension = KeyUsageExtension::new();
            build(&mut extension).critical();
            extension.build().unwrap()
        };
        let (first, first_key) = ca_with("first", rsa(), Some(usage(|k| k.digital_signature())));
        let (second, second_key) = ca_with("second", rsa(), Some(usage(|k| k.digital_signature())));
        let (encryptor, encryptor_key) =
            ca_with("encryptor", rsa(), Some(usage(|k| k.key_encipherment())));
        let trusted = [first.clone(), second.clone(), encryptor.clone()];
        let both = sign_with(
            &[(&first, &first_key), (&second, &second_key)],
            b"x",
            false,
            MessageDigest::sha256(),
        )
        .unwrap();
        verify(&both, None, &trusted).unwrap().unwrap();
        assert_eq!(signer_algorithms(&both).unwrap().len(), 2);
        // the second signer's certificate may not sign: the signature is valid but refused
        let mixed = sign_with(
            &[(&first, &first_key), (&encryptor, &encryptor_key)],
            b"x",
            false,
            MessageDigest::sha256(),
        )
        .unwrap();
        let reason = verify(&mixed, None, &trusted).unwrap().unwrap_err();
        assert!(reason.contains("keyUsage"), "{reason}");
    }

    #[test]
    fn the_declared_algorithms_are_read_from_the_messages() {
        let (cert, key) = ca("a");
        let der = sign(&cert, &key, b"x", false, MessageDigest::sha384()).unwrap();
        let signers = signer_algorithms(&der).unwrap();
        assert_eq!(
            signers,
            [SignerAlgorithms {
                digest: Nid::SHA384,
                scheme: SignatureScheme::RsaPkcs1v15,
                pss_mgf1: None
            }]
        );
        let der = envelope(&[cert], b"x", Cipher::aes_128_cbc()).unwrap();
        let algorithms = envelope_algorithms(&der).unwrap();
        assert_eq!(algorithms.content_cipher, Nid::AES_128_CBC);
        assert_eq!(
            algorithms.key_transports,
            [KeyTransport {
                algorithm: Nid::RSAESOAEP,
                oaep: Some((Nid::SHA256, Nid::SHA256))
            }]
        );
        signer_algorithms(&der).unwrap_err();
        envelope_algorithms(b"not asn1").unwrap_err();
    }

    #[test]
    fn a_declared_scheme_must_fit_the_signer_key() {
        use SignatureScheme::{Ecdsa, RsaPkcs1v15, RsaPss};
        for (key, scheme, fits) in [
            (Id::RSA, RsaPkcs1v15, true),
            (Id::RSA, RsaPss, true),
            (Id::RSA, Ecdsa, false),
            (Id::EC, Ecdsa, true),
            (Id::EC, RsaPkcs1v15, false),
            (Id::EC, RsaPss, false),
            (Id::RSA_PSS, RsaPss, true),
            (Id::RSA_PSS, RsaPkcs1v15, false),
            (Id::RSA_PSS, Ecdsa, false),
            (Id::ED25519, Ecdsa, false),
            (Id::ED25519, RsaPkcs1v15, false),
        ] {
            assert_eq!(scheme.fits_key(key), fits, "{key:?} {scheme:?}");
        }
    }

    #[test]
    fn more_than_max_signers_or_certificates_are_refused() {
        let signers: Vec<_> = (0..=MAX_SIGNERS).map(|i| ca(&format!("s{i}"))).collect();
        let pairs: Vec<_> = signers.iter().map(|(c, k)| (&**c, &**k)).collect();
        let der = sign_with(&pairs, b"x", false, MessageDigest::sha256()).unwrap();
        let trusted: Vec<X509> = signers.iter().map(|(c, _)| c.clone()).collect();
        for err in [
            signer_algorithms(&der).unwrap_err(),
            verify(&der, None, &trusted).unwrap_err(),
        ] {
            assert!(err.to_string().contains("signers"), "{err}");
        }

        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let mut extra = Stack::new().unwrap();
        for i in 0..=MAX_CERTIFICATES {
            let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
            extra.push(ca_with(&format!("c{i}"), key, None).0).unwrap();
        }
        let (cert, key) = ca("signer");
        let der = CmsContentInfo::sign(
            Some(&cert),
            Some(&key),
            Some(&extra),
            Some(b"x"),
            CMSOptions::BINARY,
        )
        .unwrap()
        .to_der()
        .unwrap();
        let err = verify(&der, None, &[cert]).unwrap_err();
        assert!(err.to_string().contains("certificates"), "{err}");
    }

    #[test]
    fn only_rsa_recipients_are_accepted() {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let (cert, _) = ca_with("ec", key, None);
        envelope(&[cert], b"x", Cipher::aes_256_cbc()).unwrap_err();
    }

    #[test]
    fn too_many_recipients_are_refused() {
        let (cert, _) = ca("a");
        envelope(&vec![cert; MAX_RECIPIENTS + 1], b"x", Cipher::aes_256_cbc()).unwrap_err();
    }

    /// OpenSSL's default RSA key transport (PKCS#1 v1.5) is refused in FIPS builds before the
    /// recipients are counted: the count is exercised with it in non-FIPS builds only.
    #[cfg(feature = "non-fips")]
    #[test]
    fn check_envelope_refuses_too_many_recipient_infos() {
        use openssl::stack::Stack;

        let (cert, _) = ca("a");
        let mut certs = Stack::<X509>::new().unwrap();
        for _ in 0..=MAX_RECIPIENTS {
            certs.push(cert.clone()).unwrap();
        }
        let der = CmsContentInfo::encrypt(&certs, b"x", Cipher::aes_256_cbc(), CMSOptions::BINARY)
            .unwrap()
            .to_der()
            .unwrap();
        let error = check_envelope(&der).unwrap_err().to_string();
        assert!(error.contains("recipients"), "{error}");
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
