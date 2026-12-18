## Bug Fixes

### Server
- RSA Encrypt with parameters it cannot apply (an AES algorithm, an unsupported padding or public key type) fails with `Unsupported_Cryptographic_Parameters` instead of `General_Failure` (KMIP 2.1 §6.1.17) ([#1686](https://github.com/Cosmian/kms/issues/1686)).
- Get or Export with a Wrapping Method other than Encrypt (MAC/sign, Encrypt-then-MAC/sign, MAC/sign-then-Encrypt, TR-31) fails with `Feature_Not_Supported` before any key is read, instead of `Cryptographic_Failure` or, for a key stored wrapped or a sensitive HSM key, a response that ignored the requested method. A wrapping key of a type that cannot wrap (Secret Data, Opaque Object, ...) fails with `Invalid_Object_Type` (KMIP 2.1 §11.29) ([#1686](https://github.com/Cosmian/kms/issues/1686)).
- Signature Verify accepts the unique identifier of an X.509 certificate and verifies with its public key (no chain or trust validation), instead of failing with `Invalid_Object_Type` (KMIP 2.1 §2.1, §6.1.56) ([#1686](https://github.com/Cosmian/kms/issues/1686)).
