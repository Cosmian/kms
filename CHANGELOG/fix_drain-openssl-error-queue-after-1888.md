## Security

- A failed certificate, CSR, CRL or prehashed ECDSA signature verification (KMIP Validate, SignatureVerify with an EC key on digested data, Certify with a PKCS#10 request, PKI mount, EST, ACME, enrollment and CMC CSR checks) no longer leaves errors on the worker thread's OpenSSL error queue, where they could make a later, unrelated OpenSSL operation such as another client's TLS handshake fail (COSMIAN-2026-094).

## Testing

- Non-regression test vectors `negative/validate/corrupted_signature` and `negative/signature_verify/ec_digested_wrong_signature`: a corrupted certificate signature and a wrong ECDSA signature over digested data are reported `Invalid` ([#1888](https://github.com/Cosmian/kms/issues/1888)).

---

Fixes #1888
