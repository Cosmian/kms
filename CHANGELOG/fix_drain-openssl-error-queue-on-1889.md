## Bug Fixes

### Crypto

- Failed raw OpenSSL calls no longer leave errors on the worker thread's OpenSSL error queue, where they could make a later, unrelated OpenSSL operation such as another client's TLS handshake fail: ML-KEM and hybrid KEM Decrypt with a wrong-length ciphertext, an OCSP request whose `CertID` uses a digest OpenSSL cannot compute (for example SHAKE-128), a SCEP `PKIOperation` that is not a CMS SignedData, and the CRL, OCSP response and SCEP response builders. Error messages of these paths now carry the OpenSSL reason ([#1889](https://github.com/Cosmian/kms/issues/1889)).

## Testing

- Non-regression test vector `negative/decrypt/decrypt_ml_kem_truncated_ciphertext`: an ML-KEM-768 Decrypt with a 32-byte ciphertext fails with `Cryptographic_Failure`, and the same key then encapsulates and decapsulates normally ([#1889](https://github.com/Cosmian/kms/issues/1889)).

---

Fixes #1889
