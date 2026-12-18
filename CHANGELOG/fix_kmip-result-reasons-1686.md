## Bug Fixes

### Server
- RSA Encrypt with parameters it cannot apply (an AES algorithm, an unsupported padding or public key type) fails with `Unsupported_Cryptographic_Parameters` instead of `General_Failure` (KMIP 2.1 §6.1.17) ([#1686](https://github.com/Cosmian/kms/issues/1686)).
- Get or Export with a Wrapping Method other than Encrypt (MAC/sign, Encrypt-then-MAC/sign, MAC/sign-then-Encrypt, TR-31) fails with `Feature_Not_Supported` before any key is read, instead of `Cryptographic_Failure` or, for a key stored wrapped or a sensitive HSM key, a response that ignored the requested method. A wrapping key of a type that cannot wrap (Secret Data, Opaque Object, ...) fails with `Invalid_Object_Type` (KMIP 2.1 §11.29) ([#1686](https://github.com/Cosmian/kms/issues/1686)).
- Signature Verify accepts the unique identifier of an X.509 certificate and verifies with its public key (no chain or trust validation), instead of failing with `Invalid_Object_Type` (KMIP 2.1 §2.1, §6.1.56) ([#1686](https://github.com/Cosmian/kms/issues/1686)).
- Add Attribute accepts `NISTKeyType` on an object that has none (KMIP 2.1 §4.34, "MAY be set by the client"); a second Add returns `Attribute_Single_Valued`, and Set, Modify and Delete stay refused ([#1686](https://github.com/Cosmian/kms/issues/1686)).
- The refusal of a read-only attribute edit now reads `DENIED: this attribute is read-only and cannot be <added|set|modified|deleted> by a client` (was `... is server-managed and cannot be ... by the user`); the result reasons are unchanged. Clients matching the old text must be updated.
