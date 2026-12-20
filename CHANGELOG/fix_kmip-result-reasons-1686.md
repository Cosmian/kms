## Bug Fixes

### Server
- RSA Encrypt with parameters it cannot apply (an AES algorithm, an unsupported padding or public key type) fails with `Unsupported_Cryptographic_Parameters` instead of `General_Failure` (KMIP 2.1 §6.1.17) ([#1686](https://github.com/Cosmian/kms/issues/1686)).
- Get or Export with a Wrapping Method other than Encrypt (MAC/sign, Encrypt-then-MAC/sign, MAC/sign-then-Encrypt, TR-31) fails with `Feature_Not_Supported` before any key is read, instead of `Cryptographic_Failure` or, for a key stored wrapped or a sensitive HSM key, a response that ignored the requested method. A wrapping key of a type that cannot wrap (Secret Data, Opaque Object, ...) fails with `Invalid_Object_Type` (KMIP 2.1 §11.62) ([#1686](https://github.com/Cosmian/kms/issues/1686)).
- Signature Verify accepts the unique identifier of an X.509 certificate and verifies with its public key (no chain or trust validation), instead of failing with `Invalid_Object_Type` (KMIP 2.1 §2.1, §6.1.56). A certificate whose Cryptographic Usage Mask lacks Verify fails with `Incompatible_Cryptographic_Usage_Mask` ([#1686](https://github.com/Cosmian/kms/issues/1686)).
- Add Attribute accepts `NISTKeyType` on an object that has none (KMIP 2.1 §4.34, "MAY be set by the client"); a second Add returns `Attribute_Single_Valued`, and Set, Modify and Delete stay refused ([#1686](https://github.com/Cosmian/kms/issues/1686)).
- The refusal of a read-only attribute edit now reads `DENIED: this attribute is read-only and cannot be <added|set|modified|deleted> by a client` (was `... is server-managed and cannot be ... by the user`); the result reasons are unchanged. Clients matching the old text must be updated.
- Get or Export of a split-key share with a key wrapping specification returns the share wrapped by the requested key, instead of `Sensitive` (shares are Sensitive by default; KMIP 2.1 §4.55 allows a sensitive object to leave wrapped) ([#1686](https://github.com/Cosmian/kms/issues/1686)).
- Get and Export of a key stored wrapped by the server KEK return its current State, Activation, Deactivation and Compromise dates and Revocation Reason in the key block, instead of the values it had when it was wrapped (a revoked key was returned with `State = Active`) ([#1686](https://github.com/Cosmian/kms/issues/1686)).
- Get of a Deactivated object returns it instead of `Permission_Denied`: KMIP 2.1 §6.1.19 does not forbid it (§4.57 only forbids applying protection with a Deactivated key). `ckms ... export` without `--allow-revoked` therefore exports a revoked (Deactivated) key; Destroyed objects still return `Object_Destroyed`. Azure EKM keeps refusing Deactivated keys with `KeyDisabled`, MS DKE does not publish a Deactivated public key, and Google CSE migration (rewrap) refuses a Deactivated CSE RSA key with `Wrong_Key_Lifecycle_State` ([#1686](https://github.com/Cosmian/kms/issues/1686)).

### CLI
- `ckms` refuses to protect new data with a key that is not Active, now that KMIP Get returns Deactivated keys (KMIP 2.1 §4.57): `keys wrap --wrap-key-id` with a revoked wrapping key, and `aws byok export`, `azure byok export` and `google key-pairs create --rsa-private-key-id` of a revoked key. Decryption and unwrapping with a revoked key still work ([#1686](https://github.com/Cosmian/kms/issues/1686)).
- `ckms attributes get` shows the object `State` ([#1686](https://github.com/Cosmian/kms/issues/1686)).

### Web UI
- The export form's checkbox, relabelled "Allow destroyed objects", is now sent with the request: without it the export uses KMIP Get (revoked keys export, destroyed ones fail with `Object_Destroyed`), with it KMIP Export. AWS and Azure BYOK exports refuse a key that is not Active, as `ckms` does ([#1686](https://github.com/Cosmian/kms/issues/1686)).

### PKCS#11
- The PKCS#11 provider no longer lists revoked (Deactivated or Compromised) certificates, secret data and disk-encryption keys, now that KMIP Get returns Deactivated objects (Compromised ones used to be listed), and no longer finds them by id either ([#1686](https://github.com/Cosmian/kms/issues/1686)).
