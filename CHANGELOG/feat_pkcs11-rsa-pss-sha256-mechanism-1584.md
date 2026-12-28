## Features

### PKCS#11

- `libcosmian_pkcs11` advertises and implements the hash-and-sign RSA-PSS mechanisms `CKM_SHA256_RSA_PKCS_PSS`, `CKM_SHA384_RSA_PKCS_PSS` and `CKM_SHA512_RSA_PKCS_PSS` (sign and verify, single and multi-part): the input is the message, the KMS hashes it. `hashAlg` in `CK_RSA_PKCS_PSS_PARAMS` must match the mechanism's hash, otherwise `C_SignInit`/`C_VerifyInit` return `CKR_MECHANISM_INVALID`. nginx, HAProxy and stunnel with a KMS-held RSA key now complete TLS 1.3 handshakes (RSA-PSS) through `pkcs11-provider`; the "TLS 1.2 with RSA PKCS#1 v1.5 only" constraint is removed from their integration pages ([#1584](https://github.com/Cosmian/kms/issues/1584))

### CLI

- `ckms pkcs11 capabilities` round-trips the three hash-and-sign PSS mechanisms, and `ckms pkcs11 verify` requires `CKM_SHA256_RSA_PKCS_PSS` ([#1584](https://github.com/Cosmian/kms/issues/1584))

## Testing

- `test:pkcs11:nginx`, `test:pkcs11:haproxy` and `test:pkcs11:stunnel` check a TLS 1.2 (RSA PKCS#1 v1.5) and a TLS 1.3 (RSA-PSS) handshake with `curl` and `openssl s_client` (new `pkcs11_tls_check_handshake` helper); the nginx test also fails when `pkcs11-provider` falls back to its broken sign fallback. `test:pkcs11:conformance` runs the three hash-and-sign PSS mechanisms through every sign and verify function ([#1584](https://github.com/Cosmian/kms/issues/1584))
