//! Owned OpenSSL objects and error helpers for the raw FFI call sites.
//!
//! Every failure path reads the thread's OpenSSL error queue (`ErrorStack::get`), so no error
//! is left behind for the next, unrelated OpenSSL call on the same worker thread.
//!
//! Every `unsafe` block carries a `// SAFETY:` comment.
#![expect(unsafe_code, reason = "OpenSSL FFI boundary")]

use std::{
    ffi::{c_int, c_void},
    fmt::Display,
    marker::PhantomData,
};

use openssl::error::ErrorStack;

use crate::error::{CryptoError, result::CryptoResult};

/// The error of a failed raw OpenSSL call: `context`, then the drained OpenSSL error queue.
pub(crate) fn ffi_error(context: impl Display) -> CryptoError {
    let errors = ErrorStack::get();
    CryptoError::Default(if errors.errors().is_empty() {
        context.to_string()
    } else {
        format!("{context}: {errors}")
    })
}

/// An OpenSSL object freed on drop.
pub(crate) struct Owned<T> {
    ptr: *mut T,
    free: unsafe extern "C" fn(*mut T),
}

impl<T> Owned<T> {
    /// Wraps a freshly allocated object; a null pointer is an OpenSSL error.
    pub(crate) fn new(ptr: *mut T, free: unsafe extern "C" fn(*mut T)) -> CryptoResult<Self> {
        if ptr.is_null() {
            return Err(ErrorStack::get().into());
        }
        Ok(Self { ptr, free })
    }

    /// The owned pointer, valid while `self` lives.
    pub(crate) const fn as_ptr(&self) -> *mut T {
        self.ptr
    }
}

impl<T> Drop for Owned<T> {
    fn drop(&mut self) {
        // SAFETY: `ptr` is non-null, owned by `self` and freed exactly once, with the
        // function that matches its allocator.
        unsafe { (self.free)(self.ptr) }
    }
}

/// OpenSSL functions that return 1 on success.
pub(crate) fn check(ret: c_int) -> CryptoResult<()> {
    if ret > 0 {
        Ok(())
    } else {
        Err(ErrorStack::get().into())
    }
}

/// Owned memory `BIO`; `'a` is the lifetime of the buffer a read-only BIO reads from.
pub(crate) struct MemBio<'a>(*mut openssl_sys::BIO, PhantomData<&'a [u8]>);

impl MemBio<'static> {
    /// An empty, writable memory BIO.
    pub(crate) fn new() -> CryptoResult<Self> {
        // SAFETY: `BIO_s_mem` returns a static method table; `BIO_new` takes it by pointer.
        let bio = unsafe { openssl_sys::BIO_new(openssl_sys::BIO_s_mem()) };
        if bio.is_null() {
            return Err(ErrorStack::get().into());
        }
        Ok(Self(bio, PhantomData))
    }
}

impl<'a> MemBio<'a> {
    /// The owned BIO pointer, valid while `self` lives.
    pub(crate) const fn as_ptr(&self) -> *mut openssl_sys::BIO {
        self.0
    }

    /// A read-only BIO over `data`.
    pub(crate) fn over(data: &'a [u8]) -> CryptoResult<Self> {
        let len = c_int::try_from(data.len())
            .map_err(|e| crate::crypto_error!("BIO input is too large: {e}"))?;
        // SAFETY: the BIO only reads `len` bytes from `data`, which outlives it (enforced by `'a`).
        let bio = unsafe { openssl_sys::BIO_new_mem_buf(data.as_ptr().cast::<c_void>(), len) };
        if bio.is_null() {
            return Err(ErrorStack::get().into());
        }
        Ok(Self(bio, PhantomData))
    }

    /// Reads everything left in the BIO.
    pub(crate) fn read_all(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = [0_u8; 4096];
        let chunk = c_int::try_from(buf.len()).unwrap_or(0);
        loop {
            // SAFETY: `self.0` is a valid BIO and `buf` is writable for `buf.len()` bytes.
            let n =
                unsafe { openssl_sys::BIO_read(self.0, buf.as_mut_ptr().cast::<c_void>(), chunk) };
            let Ok(n) = usize::try_from(n) else { break };
            if n == 0 {
                break;
            }
            if let Some(chunk) = buf.get(..n) {
                out.extend_from_slice(chunk);
            }
        }
        out
    }
}

impl Drop for MemBio<'_> {
    fn drop(&mut self) {
        // SAFETY: the pointer came from `BIO_new`/`BIO_new_mem_buf` and is freed exactly once.
        unsafe { openssl_sys::BIO_free_all(self.0) }
    }
}
