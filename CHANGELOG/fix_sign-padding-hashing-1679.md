## Bug Fixes

### KMIP / Crypto
- Sign and Signature Verify honour the `Padding Method` and `Hashing Algorithm` of the Cryptographic Parameters (KMIP 2.1 §4.16) when no `Digital Signature Algorithm` is given: `PKCS1v15` signs RSASSA-PKCS1-v1_5 instead of RSASSA-PSS, and an ECDSA `Hashing Algorithm` (SHA-384, SHA-512) is no longer replaced by SHA-256. HSM keys follow the same parameters ([#1679](https://github.com/Cosmian/kms/issues/1679)).
- Contradictory signature parameters (a `Padding Method` or `Hashing Algorithm` that contradicts the `Digital Signature Algorithm`, a padding other than PSS or PKCS#1 v1.5 for RSA, or a `Hashing Algorithm` whose length differs from the `Digested Data`) are refused with `Bad_Cryptographic_Parameters`. An RSA hash the server cannot sign with (for example MD5) is refused with `Unsupported_Cryptographic_Parameters` instead of being replaced by SHA-256.
- When a Sign or Signature Verify request sets any of `Digital Signature Algorithm`, `Padding Method` or `Hashing Algorithm`, none of the three is taken from the key's stored Cryptographic Parameters.
- Signature Verify of a prehashed RSASSA-PSS signature uses the request `Salt Length` instead of always the digest length.
- A Signature Verify request with only a `Hashing Algorithm` on an RSA key now verifies RSASSA-PSS, like Sign; send `Padding Method` `PKCS1v15` to verify an RSASSA-PKCS1-v1_5 signature.
- RSA `Digested Data` of a length that matches no hash (for example 16 bytes), with no `Hashing Algorithm`, is refused with `Bad_Cryptographic_Parameters` instead of failing in OpenSSL. **Upgrade action:** clients that sent `Padding Method` `PSS` together with a `SHA*WithRSAEncryption` `Digital Signature Algorithm` must send `RSASSAPSS` (with the `Hashing Algorithm`) instead; that combination is now refused.

### CNG KSP
- The Windows CNG provider sends the CNG padding and hash as `Padding Method` and `Hashing Algorithm` instead of deriving a `Digital Signature Algorithm`.
