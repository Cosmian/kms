## Features

- `libcosmian_pkcs11` advertises and implements `CKM_ECDSA_SHA256`, `CKM_ECDSA_SHA384` and `CKM_ECDSA_SHA512` (the KMS hashes the message). `pkcs11-provider` signs TLS ECDSA handshakes with them instead of its sign fallback, which made nginx abort the handshake; `ckms pkcs11 capabilities` round-trips them ([#1833](https://github.com/Cosmian/kms/issues/1833))

## Documentation

- The nginx integration page documents EC P-256 TLS keys held by the KMS (ECDSA through `pkcs11-provider`) ([#1833](https://github.com/Cosmian/kms/issues/1833))

## Testing

- `test:pkcs11:nginx` adds an EC P-256 leg: TLS 1.2 and TLS 1.3 handshakes signed with `ecdsa_secp256r1_sha256` by the KMS, and failing handshakes once the KMS is stopped ([#1833](https://github.com/Cosmian/kms/issues/1833))

---

Closes #1833
