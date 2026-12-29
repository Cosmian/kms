//! Draining of the thread-local OpenSSL error queue.

use openssl::error::ErrorStack;

/// Clears the calling thread's OpenSSL error queue and returns `value` unchanged.
///
/// rust-openssl maps a `0` return of `X509_verify`, `X509_REQ_verify`, `X509_CRL_verify`,
/// `X509_verify_cert` and `ECDSA_do_verify` to `Ok(false)` without reading the queue; the
/// errors left there make the next, unrelated OpenSSL call on this thread (a TLS handshake
/// served by the same worker) fail. Wrap the verification call itself so the queue is drained
/// before any `.await`.
pub fn drain_error_queue<T>(value: T) -> T {
    drop(ErrorStack::get());
    value
}

/// Runs `f` on a clean error queue and asserts that it leaves the queue empty.
#[cfg(test)]
pub(crate) fn assert_leaves_error_queue_empty<R>(f: impl FnOnce() -> R) -> R {
    drop(ErrorStack::get());
    let result = f();
    let errors = ErrorStack::get();
    assert!(
        errors.errors().is_empty(),
        "OpenSSL error queue not drained: {errors}"
    );
    result
}

#[cfg(test)]
mod tests {
    use openssl::{
        error::ErrorStack,
        hash::MessageDigest,
        pkey::PKey,
        rsa::Rsa,
        x509::{X509, X509NameBuilder},
    };

    use super::drain_error_queue;

    fn self_signed() -> X509 {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "error queue").unwrap();
        let name = name.build();
        let mut builder = X509::builder().unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();
        builder.build()
    }

    #[test]
    fn bare_failed_verify_leaves_errors_and_the_helper_drains_them() {
        let cert = self_signed();
        let other = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        drop(ErrorStack::get());

        // premise: rust-openssl leaves the X509_verify errors on the queue
        assert!(!cert.verify(&other).unwrap());
        assert!(!ErrorStack::get().errors().is_empty());

        assert!(!drain_error_queue(cert.verify(&other)).unwrap());
        assert!(ErrorStack::get().errors().is_empty());
    }

    #[test]
    fn helper_passes_values_through() {
        drop(ErrorStack::get());
        assert!(drain_error_queue(Ok::<bool, ErrorStack>(true)).unwrap());
        assert!(ErrorStack::get().errors().is_empty());
        let err = drain_error_queue(Err::<bool, _>(ErrorStack::get())).unwrap_err();
        assert!(err.errors().is_empty());
    }
}
