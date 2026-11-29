//! RFC 3161 time-stamp requests, tokens and a minimal responder on top of the OpenSSL `TS_*`
//! API ([`super::tsa_ffi`]).
//!
//! Used to timestamp audit checkpoints: the KMS builds a request for `SHA-256(signature)`,
//! a time-stamping authority answers, and `ckms audit verify` checks the stored token. The
//! responder ([`respond`]) exists for tests and test servers.
//!
//! Every `unsafe` block carries a `// SAFETY:` comment.
#![expect(unsafe_code, reason = "OpenSSL TS FFI boundary")]

use std::{
    ffi::{c_int, c_long},
    marker::PhantomData,
    ptr,
};

use foreign_types::{ForeignType, ForeignTypeRef};
use openssl::{
    asn1::{Asn1Integer, Asn1Object, Asn1Time},
    bn::BigNum,
    error::ErrorStack,
    hash::MessageDigest,
    pkcs7::Pkcs7,
    pkey::{PKeyRef, Private},
    x509::{X509, X509Ref, store::X509StoreBuilder, verify::X509VerifyParam},
};

use super::tsa_ffi::{
    PKCS7_to_TS_TST_INFO, TS_MSG_IMPRINT, TS_MSG_IMPRINT_free, TS_MSG_IMPRINT_new,
    TS_MSG_IMPRINT_set_algo, TS_MSG_IMPRINT_set_msg, TS_REQ, TS_REQ_free, TS_REQ_new,
    TS_REQ_set_cert_req, TS_REQ_set_msg_imprint, TS_REQ_set_nonce, TS_REQ_set_version,
    TS_REQ_to_TS_VERIFY_CTX, TS_RESP, TS_RESP_CTX, TS_RESP_CTX_add_md, TS_RESP_CTX_free,
    TS_RESP_CTX_new, TS_RESP_CTX_set_def_policy, TS_RESP_CTX_set_ess_cert_id_digest,
    TS_RESP_CTX_set_signer_cert, TS_RESP_CTX_set_signer_digest, TS_RESP_CTX_set_signer_key,
    TS_RESP_create_response, TS_RESP_free, TS_RESP_get_token, TS_RESP_verify_response,
    TS_RESP_verify_token, TS_TST_INFO, TS_TST_INFO_free, TS_TST_INFO_get_time, TS_VERIFY_CTX,
    TS_VERIFY_CTX_free, TS_VERIFY_CTX_set_flags, TS_VERIFY_CTX_set_store, TS_VFY_IMPRINT,
    TS_VFY_NONCE, TS_VFY_SIGNATURE, TS_VFY_SIGNER, TS_VFY_VERSION, X509_ALGOR_free, X509_ALGOR_new,
    X509_ALGOR_set_md, d2i_TS_REQ, d2i_TS_RESP, i2d_TS_REQ, i2d_TS_RESP,
};
use crate::{crypto_bail, error::result::CryptoResult};

/// An OpenSSL object freed on drop.
struct Owned<T> {
    ptr: *mut T,
    free: unsafe extern "C" fn(*mut T),
}

impl<T> Owned<T> {
    /// Wraps a freshly allocated object; a null pointer is an OpenSSL error.
    fn new(ptr: *mut T, free: unsafe extern "C" fn(*mut T)) -> CryptoResult<Self> {
        if ptr.is_null() {
            return Err(ErrorStack::get().into());
        }
        Ok(Self { ptr, free })
    }
}

impl<T> Drop for Owned<T> {
    fn drop(&mut self) {
        // SAFETY: `ptr` is non-null, owned by `self` and freed exactly once, with the
        // function that matches its allocator.
        unsafe { (self.free)(self.ptr) }
    }
}

/// A read-only memory `BIO` over a slice that outlives it.
struct MemBio<'a>(*mut openssl_sys::BIO, PhantomData<&'a [u8]>);

impl<'a> MemBio<'a> {
    fn over(data: &'a [u8]) -> CryptoResult<Self> {
        let len = c_int::try_from(data.len())
            .map_err(|e| crate::crypto_error!("time-stamp request is too large: {e}"))?;
        // SAFETY: the BIO only reads `data`, which the `'a` lifetime keeps alive.
        let bio = unsafe { openssl_sys::BIO_new_mem_buf(data.as_ptr().cast(), len) };
        if bio.is_null() {
            return Err(ErrorStack::get().into());
        }
        Ok(Self(bio, PhantomData))
    }
}

impl Drop for MemBio<'_> {
    fn drop(&mut self) {
        // SAFETY: the BIO is non-null, owned by `self` and freed exactly once.
        unsafe { openssl_sys::BIO_free_all(self.0) }
    }
}

/// OpenSSL `TS_*` functions return 1 on success.
fn check(ret: c_int) -> CryptoResult<()> {
    if ret > 0 {
        Ok(())
    } else {
        Err(ErrorStack::get().into())
    }
}

/// DER-encodes `obj` with its `i2d_*` function.
fn der_of<T>(
    obj: *const T,
    i2d: unsafe extern "C" fn(*const T, *mut *mut u8) -> c_int,
) -> CryptoResult<Vec<u8>> {
    // SAFETY: a null output pointer only asks for the encoded length; `obj` is live.
    let len = unsafe { i2d(obj, ptr::null_mut()) };
    let size = usize::try_from(len).map_err(|_negative_length| ErrorStack::get())?;
    let mut buf = vec![0_u8; size];
    let mut out = buf.as_mut_ptr();
    // SAFETY: `out` points to a buffer of exactly the length reported above.
    let written = unsafe { i2d(obj, &raw mut out) };
    if written != len {
        return Err(ErrorStack::get().into());
    }
    Ok(buf)
}

/// Decodes `der` into an owned object with its `d2i_*` function, rejecting trailing bytes.
fn from_der<T>(
    der: &[u8],
    d2i: unsafe extern "C" fn(*mut *mut T, *mut *const u8, c_long) -> *mut T,
    free: unsafe extern "C" fn(*mut T),
) -> CryptoResult<Owned<T>> {
    let len = c_long::try_from(der.len())
        .map_err(|e| crate::crypto_error!("time-stamp DER is too large: {e}"))?;
    let mut cursor = der.as_ptr();
    // SAFETY: `cursor` points to `len` readable bytes; a null first argument allocates.
    let obj = unsafe { d2i(ptr::null_mut(), &raw mut cursor, len) };
    let owned = Owned::new(obj, free)?;
    // SAFETY: `cursor` was advanced within the `der` allocation by the decoder.
    let consumed = unsafe { cursor.offset_from(der.as_ptr()) };
    if usize::try_from(consumed).ok() != Some(der.len()) {
        crypto_bail!("trailing bytes after the DER time-stamp structure");
    }
    Ok(owned)
}

/// Builds a v1 SHA-256 `TimeStampReq` asking for the TSA certificate.
fn build_request(imprint: &[u8; 32], nonce: Option<&[u8; 8]>) -> CryptoResult<Owned<TS_REQ>> {
    // SAFETY: `TS_REQ_new` has no preconditions; the result is null-checked and owned by
    // the guard.
    let req = Owned::new(unsafe { TS_REQ_new() }, TS_REQ_free)?;
    // SAFETY: `req` is live.
    check(unsafe { TS_REQ_set_version(req.ptr, 1) })?;

    // SAFETY: no preconditions; null-checked and owned by the guard.
    let msg_imprint: Owned<TS_MSG_IMPRINT> =
        Owned::new(unsafe { TS_MSG_IMPRINT_new() }, TS_MSG_IMPRINT_free)?;
    // SAFETY: no preconditions; null-checked and owned by the guard.
    let alg = Owned::new(unsafe { X509_ALGOR_new() }, X509_ALGOR_free)?;
    // SAFETY: `alg` is live and `sha256()` is a static `EVP_MD`.
    unsafe { X509_ALGOR_set_md(alg.ptr, MessageDigest::sha256().as_ptr()) };
    // SAFETY: both pointers are live; the algorithm is copied.
    check(unsafe { TS_MSG_IMPRINT_set_algo(msg_imprint.ptr, alg.ptr) })?;
    let mut data = *imprint;
    // SAFETY: `data` holds 32 readable bytes, which are copied.
    check(unsafe { TS_MSG_IMPRINT_set_msg(msg_imprint.ptr, data.as_mut_ptr(), 32) })?;
    // SAFETY: both pointers are live; the imprint is copied.
    check(unsafe { TS_REQ_set_msg_imprint(req.ptr, msg_imprint.ptr) })?;

    if let Some(nonce) = nonce {
        let bn = BigNum::from_slice(nonce)?;
        let nonce = Asn1Integer::from_bn(&bn)?;
        // SAFETY: both pointers are live; the nonce is copied.
        check(unsafe { TS_REQ_set_nonce(req.ptr, nonce.as_ptr()) })?;
    }
    // SAFETY: `req` is live.
    check(unsafe { TS_REQ_set_cert_req(req.ptr, 1) })?;
    Ok(req)
}

/// A verification context seeded from `req`'s imprint (and nonce) with `flags`.
fn verify_ctx(req: &Owned<TS_REQ>, flags: u32) -> CryptoResult<Owned<TS_VERIFY_CTX>> {
    // SAFETY: `req` is live; a null context makes OpenSSL allocate one.
    let ctx = Owned::new(
        unsafe { TS_REQ_to_TS_VERIFY_CTX(req.ptr, ptr::null_mut()) },
        TS_VERIFY_CTX_free,
    )?;
    let flags = c_int::try_from(flags).map_err(|e| crate::crypto_error!("invalid flags: {e}"))?;
    // SAFETY: `ctx` is live.
    check(unsafe { TS_VERIFY_CTX_set_flags(ctx.ptr, flags) })?;
    Ok(ctx)
}

/// DER `TimeStampReq` for `SHA-256(…) = imprint`, with `nonce` and `certReq = true`.
///
/// # Errors
/// Returns an error if OpenSSL cannot build or encode the request.
pub fn request_der(imprint: &[u8; 32], nonce: &[u8; 8]) -> CryptoResult<Vec<u8>> {
    let req = build_request(imprint, Some(nonce))?;
    der_of(req.ptr, i2d_TS_REQ)
}

/// Checks a `TimeStampResp` against the `TimeStampReq` it answers (status, version,
/// imprint, nonce) and returns the DER `TimeStampToken`. The token signature is not
/// verified here: do that with [`verify_token`] and the trusted CAs.
///
/// `request_der` must come from [`request_der`] (it carries a nonce).
///
/// # Errors
/// Returns an error if the response is malformed, was refused, or does not answer the request.
pub fn token_from_response(response_der: &[u8], request_der: &[u8]) -> CryptoResult<Vec<u8>> {
    let resp = from_der(response_der, d2i_TS_RESP, TS_RESP_free)?;
    let req = from_der(request_der, d2i_TS_REQ, TS_REQ_free)?;
    // SAFETY: `req` is live; a null context makes OpenSSL allocate one.
    let ctx = Owned::new(
        unsafe { TS_REQ_to_TS_VERIFY_CTX(req.ptr, ptr::null_mut()) },
        TS_VERIFY_CTX_free,
    )?;
    let flags = c_int::try_from(TS_VFY_VERSION | TS_VFY_IMPRINT | TS_VFY_NONCE)
        .map_err(|e| crate::crypto_error!("invalid flags: {e}"))?;
    // SAFETY: `ctx` and `resp` are live.
    check(unsafe { TS_VERIFY_CTX_set_flags(ctx.ptr, flags) })?;
    check(unsafe { TS_RESP_verify_response(ctx.ptr, resp.ptr) })?;
    // SAFETY: the token is owned by `resp`, which is still live while it is encoded.
    let token = unsafe { TS_RESP_get_token(resp.ptr) };
    if token.is_null() {
        return Err(ErrorStack::get().into());
    }
    der_of(token, openssl_sys::i2d_PKCS7)
}

/// Verifies a DER `TimeStampToken` over `imprint` (SHA-256) and returns its `genTime`
/// (`YYYYMMDDHHMMSSZ`).
///
/// With a non-empty `trusted_cas` the token signature and the TSA certificate chain are
/// verified against them (TSA purpose), **as of the token's `genTime`** so that a token
/// stays verifiable after the TSA certificate expires. Revocation is not checked.
///
/// With an empty slice only the version and the imprint are checked: the token is
/// **unauthenticated** and anyone could have forged it. Callers must make that visible.
///
/// # Errors
/// Returns an error if the token is malformed (or has trailing bytes), does not cover
/// `imprint`, or fails signature/chain verification.
pub fn verify_token(
    token_der: &[u8],
    imprint: &[u8; 32],
    trusted_cas: &[X509],
) -> CryptoResult<String> {
    let token = Pkcs7::from_der(token_der)?;
    let gen_time = gen_time(&token)?;
    let req = build_request(imprint, None)?;
    let mut flags = TS_VFY_VERSION | TS_VFY_IMPRINT;
    if !trusted_cas.is_empty() {
        flags |= TS_VFY_SIGNATURE | TS_VFY_SIGNER;
    }
    let ctx = verify_ctx(&req, flags)?;
    if !trusted_cas.is_empty() {
        let mut builder = X509StoreBuilder::new()?;
        for ca in trusted_cas {
            builder.add_cert(ca.clone())?;
        }
        // Validate the chain when the token was issued, not "now".
        let mut param = X509VerifyParam::new()?;
        param.set_time(unix_time(&gen_time)?);
        builder.set_param(&param)?;
        let store = builder.build();
        let store_ptr = store.as_ptr();
        // The context takes ownership of the store reference: do not drop it here.
        std::mem::forget(store);
        // `TS_VERIFY_CTX_set0_store` is OpenSSL 3.4+: the dynamic builds run against the
        // system libcrypto (3.0 on Ubuntu 24.04), so use the older equivalent, deprecated in 3.4.
        // SAFETY: `ctx` is live and now owns `store_ptr`.
        check(unsafe { !TS_VERIFY_CTX_set_store(ctx.ptr, store_ptr).is_null() }.into())?;
    }
    // SAFETY: `ctx` and `token` are live.
    check(unsafe { TS_RESP_verify_token(ctx.ptr, token.as_ptr()) })?;
    Ok(gen_time)
}

/// The `genTime` of a time-stamp token (`YYYYMMDDHHMMSS[.fff]Z`).
fn gen_time(token: &Pkcs7) -> CryptoResult<String> {
    // SAFETY: `token` is live.
    let tst: Owned<TS_TST_INFO> = Owned::new(
        unsafe { PKCS7_to_TS_TST_INFO(token.as_ptr()) },
        TS_TST_INFO_free,
    )?;
    // SAFETY: `tst` is live; the returned time is owned by it.
    let time = unsafe { TS_TST_INFO_get_time(tst.ptr) };
    if time.is_null() {
        return Err(ErrorStack::get().into());
    }
    // SAFETY: an `ASN1_GENERALIZEDTIME` is an `ASN1_STRING`; `tst` keeps it alive while the
    // bytes are copied out.
    let text = unsafe {
        let len = usize::try_from(openssl_sys::ASN1_STRING_length(time.cast())).unwrap_or(0);
        std::slice::from_raw_parts(openssl_sys::ASN1_STRING_get0_data(time.cast()), len).to_vec()
    };
    String::from_utf8(text).map_err(|e| crate::crypto_error!("invalid genTime: {e}"))
}

/// Seconds since the Unix epoch of a `YYYYMMDDHHMMSS[.fff]Z` time (fraction dropped).
fn unix_time(gen_time: &str) -> CryptoResult<i64> {
    let whole = gen_time.split('.').next().unwrap_or(gen_time);
    let whole = if whole.ends_with('Z') {
        whole.to_owned()
    } else {
        format!("{whole}Z")
    };
    let time = Asn1Time::from_str(&whole)?;
    let diff = Asn1Time::from_unix(0)?.diff(&time)?;
    Ok(i64::from(diff.days) * 86_400 + i64::from(diff.secs))
}

/// A minimal RFC 3161 time-stamp responder: answers `request_der` with a token signed by
/// `tsa_cert` / `tsa_key` (SHA-256) under `policy_oid`. For tests and test servers; it does
/// not implement a TSA policy of its own.
///
/// # Errors
/// Returns an error if the signer cannot be configured or the response cannot be encoded.
pub fn respond(
    request_der: &[u8],
    tsa_cert: &X509Ref,
    tsa_key: &PKeyRef<Private>,
    policy_oid: &str,
) -> CryptoResult<Vec<u8>> {
    respond_at(request_der, tsa_cert, tsa_key, policy_oid, None)
}

/// `TS_time_cb` (`long *sec`, as in the vendored `ts.h`) returning the `c_long` Unix time
/// `data` points to, so a test can issue a token at a chosen `genTime`.
unsafe extern "C" fn fixed_time_cb(
    _ctx: *mut TS_RESP_CTX,
    data: *mut std::ffi::c_void,
    sec: *mut c_long,
    usec: *mut c_long,
) -> c_int {
    // SAFETY: `data` is the `&c_long` registered by `respond_at`, live for the whole
    // `TS_RESP_create_response` call; `sec` and `usec` are valid out-pointers from OpenSSL.
    unsafe {
        *sec = *data.cast::<c_long>();
        *usec = 0;
    }
    1
}

/// [`respond`] with an optional fixed `genTime`: Unix seconds as a C `long` (the TSA clock
/// otherwise).
fn respond_at(
    request_der: &[u8],
    tsa_cert: &X509Ref,
    tsa_key: &PKeyRef<Private>,
    policy_oid: &str,
    gen_time: Option<c_long>,
) -> CryptoResult<Vec<u8>> {
    let policy = Asn1Object::from_str(policy_oid)?;
    let sha256 = MessageDigest::sha256();
    // SAFETY: `TS_RESP_CTX_new` has no preconditions; the result is null-checked and owned
    // by the guard.
    let ctx: Owned<TS_RESP_CTX> = Owned::new(unsafe { TS_RESP_CTX_new() }, TS_RESP_CTX_free)?;
    // SAFETY: `ctx` and `tsa_cert` are live; the context takes its own reference.
    check(unsafe { TS_RESP_CTX_set_signer_cert(ctx.ptr, tsa_cert.as_ptr()) })?;
    // SAFETY: `ctx` and `tsa_key` are live; the context takes its own reference.
    check(unsafe { TS_RESP_CTX_set_signer_key(ctx.ptr, tsa_key.as_ptr()) })?;
    // SAFETY: `ctx` is live; `sha256` is a static `EVP_MD`.
    check(unsafe { TS_RESP_CTX_set_signer_digest(ctx.ptr, sha256.as_ptr()) })?;
    // SAFETY: as above.
    check(unsafe { TS_RESP_CTX_set_ess_cert_id_digest(ctx.ptr, sha256.as_ptr()) })?;
    // SAFETY: `ctx` and `policy` are live; the context duplicates the policy OID.
    check(unsafe { TS_RESP_CTX_set_def_policy(ctx.ptr, policy.as_ptr()) })?;
    // SAFETY: as for the digests above.
    check(unsafe { TS_RESP_CTX_add_md(ctx.ptr, sha256.as_ptr()) })?;
    if let Some(time) = gen_time.as_ref() {
        // SAFETY: `ctx` is live; `time` outlives the `TS_RESP_create_response` call below,
        // the only user of the callback.
        unsafe {
            super::tsa_ffi::TS_RESP_CTX_set_time_cb(
                ctx.ptr,
                Some(fixed_time_cb),
                std::ptr::from_ref(time).cast_mut().cast(),
            );
        }
    }

    let bio = MemBio::over(request_der)?;
    // SAFETY: `ctx` and `bio` are live; `bio` reads `request_der`, which outlives the call.
    let resp: Owned<TS_RESP> = Owned::new(
        unsafe { TS_RESP_create_response(ctx.ptr, bio.0) },
        TS_RESP_free,
    )?;
    der_of(resp.ptr, i2d_TS_RESP)
}

#[cfg(test)]
mod tests {
    use openssl::{
        asn1::Asn1Time,
        ec::{EcGroup, EcKey},
        nid::Nid,
        pkey::PKey,
        x509::{
            X509Builder, X509NameBuilder,
            extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage},
        },
    };

    use super::*;

    const POLICY: &str = "1.2.3.4.1";
    const IMPRINT: [u8; 32] = [0x42; 32];
    const NONCE: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

    fn key() -> PKey<Private> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
    }

    fn certificate(cn: &str, key: &PKey<Private>, issuer: Option<(&X509, &PKey<Private>)>) -> X509 {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        certificate_from(cn, key, issuer, i64::try_from(now).unwrap() - 3600)
    }

    /// A certificate valid for one day starting at the Unix time `from`.
    fn certificate_from(
        cn: &str,
        key: &PKey<Private>,
        issuer: Option<(&X509, &PKey<Private>)>,
        from: i64,
    ) -> X509 {
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
        let name = name.build();
        let mut b = X509Builder::new().unwrap();
        b.set_version(2).unwrap();
        b.set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(1).unwrap()).unwrap())
            .unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(issuer.map_or(&name, |(ca, _)| ca.subject_name()))
            .unwrap();
        b.set_pubkey(key).unwrap();
        b.set_not_before(&Asn1Time::from_unix(from).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::from_unix(from + 86_400).unwrap())
            .unwrap();
        if issuer.is_none() {
            b.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
                .unwrap();
            b.append_extension(KeyUsage::new().key_cert_sign().build().unwrap())
                .unwrap();
        } else {
            b.append_extension(
                ExtendedKeyUsage::new()
                    .critical()
                    .time_stamping()
                    .build()
                    .unwrap(),
            )
            .unwrap();
        }
        b.sign(issuer.map_or(key, |(_, k)| k), MessageDigest::sha256())
            .unwrap();
        b.build()
    }

    struct Pki {
        ca: X509,
        tsa: X509,
        tsa_key: PKey<Private>,
    }

    fn pki() -> Pki {
        let ca_key = key();
        let ca = certificate("test CA", &ca_key, None);
        let tsa_key = key();
        let tsa = certificate("test TSA", &tsa_key, Some((&ca, &ca_key)));
        Pki { ca, tsa, tsa_key }
    }

    fn timestamp(pki: &Pki, imprint: &[u8; 32], nonce: [u8; 8]) -> (Vec<u8>, Vec<u8>) {
        let req = request_der(imprint, &nonce).unwrap();
        let resp = respond(&req, &pki.tsa, &pki.tsa_key, POLICY).unwrap();
        (req, resp)
    }

    #[test]
    fn token_round_trips_and_verifies_against_the_ca() {
        let pki = pki();
        let (req, resp) = timestamp(&pki, &IMPRINT, NONCE);

        let token = token_from_response(&resp, &req).unwrap();
        let gen_time = verify_token(&token, &IMPRINT, std::slice::from_ref(&pki.ca)).unwrap();

        assert!(
            gen_time.len() >= 15 && gen_time.ends_with('Z'),
            "{gen_time}"
        );
        // Without trust anchors only the imprint is checked.
        verify_token(&token, &IMPRINT, &[]).unwrap();
    }

    #[test]
    fn token_over_another_imprint_is_rejected() {
        let pki = pki();
        let (req, resp) = timestamp(&pki, &IMPRINT, NONCE);
        let token = token_from_response(&resp, &req).unwrap();

        verify_token(&token, &[0x43; 32], std::slice::from_ref(&pki.ca)).unwrap_err();
        verify_token(&token, &[0x43; 32], &[]).unwrap_err();
    }

    #[test]
    fn token_from_an_untrusted_ca_is_rejected() {
        let pki = pki();
        let other = self::pki();
        let (req, resp) = timestamp(&pki, &IMPRINT, NONCE);
        let token = token_from_response(&resp, &req).unwrap();

        verify_token(&token, &IMPRINT, std::slice::from_ref(&other.ca)).unwrap_err();
    }

    #[test]
    fn response_for_another_request_is_rejected() {
        let pki = pki();
        let (_req_a, resp_a) = timestamp(&pki, &IMPRINT, NONCE);
        let req_b = request_der(&IMPRINT, &[8, 7, 6, 5, 4, 3, 2, 1]).unwrap();

        token_from_response(&resp_a, &req_b).unwrap_err();
    }

    #[test]
    fn gen_time_converts_to_unix_time_with_or_without_fraction() {
        assert_eq!(unix_time("20240101000000Z").unwrap(), 1_704_067_200);
        assert_eq!(unix_time("20240101000000.512Z").unwrap(), 1_704_067_200);
    }

    #[test]
    fn token_gen_time_is_the_issue_time() {
        let pki = pki();
        let (req, resp) = timestamp(&pki, &IMPRINT, NONCE);
        let token = token_from_response(&resp, &req).unwrap();
        let gen_time = verify_token(&token, &IMPRINT, std::slice::from_ref(&pki.ca)).unwrap();

        let now = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap();
        assert!(
            (now - unix_time(&gen_time).unwrap()).abs() < 120,
            "{gen_time}"
        );
    }

    /// A token whose TSA certificate expired long ago but was valid at `genTime` must verify:
    /// the chain is checked as of `genTime`, not "now".
    #[test]
    fn token_from_a_since_expired_tsa_certificate_verifies_as_of_gen_time() {
        const ISSUED: c_long = 946_684_800 + 3600; // 2000-01-01T01:00:00Z, inside the 1-day validity
        let ca_key = key();
        let ca = certificate_from("old CA", &ca_key, None, 946_684_800);
        let tsa_key = key();
        let tsa = certificate_from("old TSA", &tsa_key, Some((&ca, &ca_key)), 946_684_800);
        let req = request_der(&IMPRINT, &NONCE).unwrap();
        let resp = respond_at(&req, &tsa, &tsa_key, POLICY, Some(ISSUED)).unwrap();
        let token = token_from_response(&resp, &req).unwrap();

        let gen_time = verify_token(&token, &IMPRINT, std::slice::from_ref(&ca)).unwrap();
        assert_eq!(gen_time, "20000101010000Z");
    }
}
