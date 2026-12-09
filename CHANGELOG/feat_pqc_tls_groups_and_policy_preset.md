## Features

### Config

- Add `tls_groups` (`--tls-groups`, `KMS_TLS_GROUPS`, `[tls] tls_groups`) to set the TLS key-exchange groups of the HTTPS and KMIP socket listeners, e.g. `X25519MLKEM768:SecP256r1MLKEM768` for hybrid post-quantum key exchange in TLS 1.3 (TLS 1.2 DHE is not restricted by the list; list only TLS 1.3 `tls_cipher_suites` to close it). When unset, the OpenSSL default groups apply. An unknown group makes the server fail at startup ([#1670](https://github.com/Cosmian/kms/issues/1670))
- Add the matching `tls_groups` option to the `ckms` client configuration (`[http_config]`) and to the `ckms configure` wizard; an unknown group makes client creation fail ([#1670](https://github.com/Cosmian/kms/issues/1670))

### KMIP / Crypto

- Add the `PQC` KMIP policy preset (`kmip.policy_id = "PQC"`): refuses RSA, EC, ECDSA, ECDH and Ed25519 keys, AES below 256 bits and hashes below SHA-384, and allows ML-KEM-768/1024, X25519MLKEM768, ML-DSA-65/87 and SLH-DSA 192/256 parameter sets. The policy is enforced on every use, so stored classical keys are refused while it is active ([#1672](https://github.com/Cosmian/kms/issues/1672))

### Documentation

- Add the how-to "Migrating to post-quantum cryptography" and the supplier page "Post-quantum readiness"; document `tls_groups` and the `PQC` policy

## Bug Fixes

### KMIP / Crypto

- Allow SLH-DSA keys under the `DEFAULT` KMIP policy: all twelve SLH-DSA parameter sets were refused as "Algorithm out of policy scope" under every enforced policy. They are now in the `DEFAULT` allowlist, and SLH-DSA public keys are identified from their SubjectPublicKeyInfo, so Certify from an SLH-DSA key or CSR is judged by the policy instead of refused as unknown

### Documentation

- State the OpenSSL FIPS provider version (3.5.9) in the agent instructions, and correct the `pqc_tls.toml` fixture comment: an ML-DSA-44 TLS server certificate also works with the FIPS provider

---

Closes #1670
Closes #1672
