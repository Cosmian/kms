## Bug Fixes

### Server
- RSA Encrypt with parameters it cannot apply (an AES algorithm, an unsupported padding or public key type) fails with `Unsupported_Cryptographic_Parameters` instead of `General_Failure` (KMIP 2.1 §6.1.17) ([#1686](https://github.com/Cosmian/kms/issues/1686)).
