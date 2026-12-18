## Bug Fixes

### KMIP / Crypto
- Sign and Signature Verify honour the `Padding Method` and `Hashing Algorithm` of the Cryptographic Parameters (KMIP 2.1 §4.16) when no `Digital Signature Algorithm` is given: `PKCS1v15` signs RSASSA-PKCS1-v1_5 instead of RSASSA-PSS, and an ECDSA `Hashing Algorithm` (SHA-384, SHA-512) is no longer replaced by SHA-256 ([#1679](https://github.com/Cosmian/kms/issues/1679)).
- When a Sign or Signature Verify request sets any of `Digital Signature Algorithm`, `Padding Method` or `Hashing Algorithm`, none of the three is taken from the key's stored Cryptographic Parameters.
- Signature Verify of a prehashed RSASSA-PSS signature uses the request `Salt Length` instead of always the digest length.
- Contradictory signature parameters are refused with `Bad_Cryptographic_Parameters`. **Upgrade action:** clients that sent `Padding Method` `PSS` together with a `SHA*WithRSAEncryption` `Digital Signature Algorithm` must send `RSASSAPSS` (with the `Hashing Algorithm`) instead, or `PKCS1v15` for a PKCS#1 v1.5 signature.
- An RSA signature hash the server cannot sign with (for example MD5) is refused with `Unsupported_Cryptographic_Parameters` instead of being replaced by SHA-256. **Upgrade action:** send a SHA-1 (non-FIPS), SHA-2 or SHA-3 `Hashing Algorithm`.
- An RSA signature `Padding Method` other than `PSS` or `PKCS1v15` is refused with `Bad_Cryptographic_Parameters`, also when it comes from the key's stored Cryptographic Parameters. **Upgrade action:** a key registered with stored Cryptographic Parameters holding, for example, `OAEP` must be given `Padding Method` `PSS` or `PKCS1v15` (or a `Digital Signature Algorithm`) in each Sign and Signature Verify request.
- A `Hashing Algorithm` (request or stored) whose output length differs from the `Digested Data` length is refused with `Bad_Cryptographic_Parameters`, where the server used to sign with the hash the digest length implied. RSA `Digested Data` of a length that matches no hash (for example 16 bytes), with no `Hashing Algorithm`, is also refused with `Bad_Cryptographic_Parameters` instead of failing in OpenSSL. **Upgrade action:** send the `Hashing Algorithm` that produced the digest, or none.
- A Signature Verify request with only a `Hashing Algorithm` on an RSA key now verifies RSASSA-PSS, like Sign. **Upgrade action:** send `Padding Method` `PKCS1v15` to verify an RSASSA-PKCS1-v1_5 signature.

### HSM
- HSM keys take the request `Padding Method` and `Hashing Algorithm` when no `Cryptographic Algorithm` is given, and Signature Verify completes the request with the key's stored Cryptographic Parameters, like Sign.
- Contradictory signature parameters on an HSM key are refused with `Bad_Cryptographic_Parameters`, as for software keys, and `SHA224WithRSAEncryption` is refused instead of being signed with SHA-256.

### CLI
- `ckms rsa sign --digested` signs a SHA-384 or SHA-512 digest with that hash instead of forcing SHA-256, and `ckms ec sign --digested` no longer sends a `Hashing Algorithm` that the server would refuse for a digest of another length.

### CNG KSP
- The Windows CNG provider sends the CNG padding and hash as `Padding Method` and `Hashing Algorithm` instead of deriving a `Digital Signature Algorithm`.

### WASM
- The `rsassapss` signature algorithm of the WASM client sends `Padding Method` `PSS` instead of `None`, which the server refuses.
