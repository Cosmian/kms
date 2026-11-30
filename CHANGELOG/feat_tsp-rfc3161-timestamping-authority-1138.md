## Features

### Server
- RFC 3161 Timestamping Authority: `POST /tsp` (`application/timestamp-query` in, `application/timestamp-reply` out) signs time-stamp tokens with an RSA or elliptic-curve key held by the KMS ([#1138](https://github.com/Cosmian/kms/issues/1138)). Disabled by default; enable it with `[tsp]` (`tsp_enabled`, `tsp_signing_key_uid`, `tsp_policy_oid`, `tsp_accuracy_seconds`, `tsp_include_tsa_name`; also in the configuration wizard). SHA-256, SHA-384 and SHA-512 imprints are accepted, SHA-1 is refused; every token has a unique serial number and an RFC 5816 `ESSCertIDv2`. The caller needs the `sign` right on the TSA key, whose certificate must carry the critical `timeStamping` extended key usage. While the TSA is enabled its private key (and the key behind its certificate) is reserved: KMIP `Sign` and `Decrypt`, unwrapping, JOSE and CSR use of it are refused whatever the caller's rights (RFC 3161 §2.1).
- The TSA private key is also refused to `Get`/`Export` (plain, wrapped, PKCS#12, PKCS#7 of the certificate) while the TSA is enabled, so it cannot be copied out and used to forge tokens; a CA-capable certificate (`cA`, `keyCertSign`, `cRLSign`) is refused as TSA certificate.

### Clients
- `ckms tsp timestamp` requests a time-stamp for a file (only its SHA-256 is sent) and `ckms tsp verify` checks a `TimeStampResp` against a file and the TSA CA certificate(s).
- Web UI: Certificates > Timestamp.

## Testing

- Server: `openssl ts -verify` of tokens issued by the endpoint; nonce, policy, hash algorithm, malformed request, content type, size, serial uniqueness, `sign` right, TSA key exclusivity and TSA certificate checks.
- `ckms`: `tsp timestamp` / `tsp verify` against a TSA-enabled server.

## Documentation

- New page "Timestamping Authority (RFC 3161)" under PKI Support.

---
Closes #1138
