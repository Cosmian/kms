//! Raw FFI bindings for the OpenSSL RFC 3161 time-stamp (`TS_*`) API, which `openssl-sys`
//! 0.9.x does not declare. All names are checked against the vendored OpenSSL `ts.h`.
//!
//! # Safety policy
//! Every function here is `unsafe`; callers are responsible for passing live pointers,
//! freeing returned owned objects with the matching `_free` function, and keeping borrowed
//! objects alive for the call. Every `unsafe` call site in [`super::tsa`] carries a
//! `// SAFETY:` comment.
#![expect(
    unsafe_code,
    reason = "OpenSSL TS FFI boundary; opaque types keep their C names"
)]

use std::ffi::{c_int, c_long, c_uint};

use openssl_sys::{
    ASN1_GENERALIZEDTIME, ASN1_INTEGER, ASN1_OBJECT, BIO, EVP_MD, EVP_PKEY, PKCS7, X509,
    X509_ALGOR, X509_STORE,
};

/// `TS_REQ` (opaque).
#[repr(C)]
pub(crate) struct TS_REQ([u8; 0]);
/// `TS_RESP` (opaque).
#[repr(C)]
pub(crate) struct TS_RESP([u8; 0]);
/// `TS_MSG_IMPRINT` (opaque).
#[repr(C)]
pub(crate) struct TS_MSG_IMPRINT([u8; 0]);
/// `TS_VERIFY_CTX` (opaque).
#[repr(C)]
pub(crate) struct TS_VERIFY_CTX([u8; 0]);
/// `TS_TST_INFO` (opaque).
#[repr(C)]
pub(crate) struct TS_TST_INFO([u8; 0]);
/// `TS_RESP_CTX` (opaque).
#[repr(C)]
pub(crate) struct TS_RESP_CTX([u8; 0]);

/// Verify the token signature and its certificate chain.
pub(crate) const TS_VFY_SIGNATURE: c_uint = 1 << 0;
/// Check the `TSTInfo` version.
pub(crate) const TS_VFY_VERSION: c_uint = 1 << 1;
/// Check the message imprint.
pub(crate) const TS_VFY_IMPRINT: c_uint = 1 << 3;
/// Check the request nonce.
pub(crate) const TS_VFY_NONCE: c_uint = 1 << 5;
/// Check the signer against the `TSTInfo` `tsa` name.
pub(crate) const TS_VFY_SIGNER: c_uint = 1 << 6;

/// Put the TSA name (`TSTInfo.tsa`) in the token.
pub(crate) const TS_TSA_NAME: c_int = 0x01;

unsafe extern "C" {
    pub(crate) fn TS_REQ_new() -> *mut TS_REQ;
    pub(crate) fn TS_REQ_free(a: *mut TS_REQ);
    pub(crate) fn TS_REQ_set_version(a: *mut TS_REQ, version: c_long) -> c_int;
    pub(crate) fn TS_REQ_set_msg_imprint(a: *mut TS_REQ, imprint: *mut TS_MSG_IMPRINT) -> c_int;
    pub(crate) fn TS_REQ_set_nonce(a: *mut TS_REQ, nonce: *const ASN1_INTEGER) -> c_int;
    pub(crate) fn TS_REQ_set_cert_req(a: *mut TS_REQ, cert_req: c_int) -> c_int;
    pub(crate) fn i2d_TS_REQ(a: *const TS_REQ, pp: *mut *mut u8) -> c_int;
    pub(crate) fn d2i_TS_REQ(
        a: *mut *mut TS_REQ,
        pp: *mut *const u8,
        length: c_long,
    ) -> *mut TS_REQ;

    pub(crate) fn TS_MSG_IMPRINT_new() -> *mut TS_MSG_IMPRINT;
    pub(crate) fn TS_MSG_IMPRINT_free(a: *mut TS_MSG_IMPRINT);
    pub(crate) fn TS_MSG_IMPRINT_set_algo(a: *mut TS_MSG_IMPRINT, alg: *mut X509_ALGOR) -> c_int;
    pub(crate) fn TS_MSG_IMPRINT_set_msg(
        a: *mut TS_MSG_IMPRINT,
        data: *mut u8,
        len: c_int,
    ) -> c_int;

    pub(crate) fn X509_ALGOR_new() -> *mut X509_ALGOR;
    pub(crate) fn X509_ALGOR_free(a: *mut X509_ALGOR);
    pub(crate) fn X509_ALGOR_set_md(alg: *mut X509_ALGOR, md: *const EVP_MD);

    pub(crate) fn d2i_TS_RESP(
        a: *mut *mut TS_RESP,
        pp: *mut *const u8,
        length: c_long,
    ) -> *mut TS_RESP;
    pub(crate) fn i2d_TS_RESP(a: *const TS_RESP, pp: *mut *mut u8) -> c_int;
    pub(crate) fn TS_RESP_free(a: *mut TS_RESP);
    /// The token is owned by `resp`; do **not** free it.
    pub(crate) fn TS_RESP_get_token(resp: *mut TS_RESP) -> *mut PKCS7;

    /// Allocates a context when `ctx` is null; the imprint, digest and nonce of `req` are
    /// copied into it. The signature is **not** verified unless `TS_VFY_SIGNATURE` is added.
    pub(crate) fn TS_REQ_to_TS_VERIFY_CTX(
        req: *mut TS_REQ,
        ctx: *mut TS_VERIFY_CTX,
    ) -> *mut TS_VERIFY_CTX;
    pub(crate) fn TS_VERIFY_CTX_free(ctx: *mut TS_VERIFY_CTX);
    pub(crate) fn TS_VERIFY_CTX_set_flags(ctx: *mut TS_VERIFY_CTX, flags: c_int) -> c_int;
    /// Takes ownership of `store`.
    /// Returns `store`. Not `TS_VERIFY_CTX_set0_store`, which needs OpenSSL 3.4.
    pub(crate) fn TS_VERIFY_CTX_set_store(
        ctx: *mut TS_VERIFY_CTX,
        store: *mut X509_STORE,
    ) -> *mut X509_STORE;
    pub(crate) fn TS_RESP_verify_response(ctx: *mut TS_VERIFY_CTX, resp: *mut TS_RESP) -> c_int;
    pub(crate) fn TS_RESP_verify_token(ctx: *mut TS_VERIFY_CTX, token: *mut PKCS7) -> c_int;

    pub(crate) fn PKCS7_to_TS_TST_INFO(token: *mut PKCS7) -> *mut TS_TST_INFO;
    pub(crate) fn TS_TST_INFO_free(a: *mut TS_TST_INFO);
    /// Owned by `tst_info`.
    pub(crate) fn TS_TST_INFO_get_time(a: *const TS_TST_INFO) -> *const ASN1_GENERALIZEDTIME;

    pub(crate) fn TS_RESP_CTX_new() -> *mut TS_RESP_CTX;
    pub(crate) fn TS_RESP_CTX_free(ctx: *mut TS_RESP_CTX);
    pub(crate) fn TS_RESP_CTX_set_signer_cert(ctx: *mut TS_RESP_CTX, signer: *mut X509) -> c_int;
    pub(crate) fn TS_RESP_CTX_set_signer_key(ctx: *mut TS_RESP_CTX, key: *mut EVP_PKEY) -> c_int;
    pub(crate) fn TS_RESP_CTX_set_signer_digest(ctx: *mut TS_RESP_CTX, md: *const EVP_MD) -> c_int;
    pub(crate) fn TS_RESP_CTX_set_ess_cert_id_digest(
        ctx: *mut TS_RESP_CTX,
        md: *const EVP_MD,
    ) -> c_int;
    pub(crate) fn TS_RESP_CTX_set_def_policy(
        ctx: *mut TS_RESP_CTX,
        policy: *const ASN1_OBJECT,
    ) -> c_int;
    pub(crate) fn TS_RESP_CTX_set_time_cb(
        ctx: *mut TS_RESP_CTX,
        cb: Option<
            unsafe extern "C" fn(
                *mut TS_RESP_CTX,
                *mut std::ffi::c_void,
                *mut c_long,
                *mut c_long,
            ) -> c_int,
        >,
        data: *mut std::ffi::c_void,
    );
    pub(crate) fn TS_RESP_CTX_add_policy(
        ctx: *mut TS_RESP_CTX,
        policy: *const ASN1_OBJECT,
    ) -> c_int;
    pub(crate) fn TS_RESP_CTX_set_accuracy(
        ctx: *mut TS_RESP_CTX,
        secs: c_int,
        millis: c_int,
        micros: c_int,
    ) -> c_int;
    pub(crate) fn TS_RESP_CTX_add_flags(ctx: *mut TS_RESP_CTX, flags: c_int);
    /// `cb` returns a freshly allocated serial number that OpenSSL frees, or null on failure.
    pub(crate) fn TS_RESP_CTX_set_serial_cb(
        ctx: *mut TS_RESP_CTX,
        cb: Option<
            unsafe extern "C" fn(*mut TS_RESP_CTX, *mut std::ffi::c_void) -> *mut ASN1_INTEGER,
        >,
        data: *mut std::ffi::c_void,
    );
    pub(crate) fn TS_RESP_CTX_add_md(ctx: *mut TS_RESP_CTX, md: *const EVP_MD) -> c_int;
    pub(crate) fn TS_RESP_create_response(ctx: *mut TS_RESP_CTX, req_bio: *mut BIO)
    -> *mut TS_RESP;
}
