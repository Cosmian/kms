# test_kms_server — Vector Runner & Test Infrastructure

This crate provides the **vector runner** for TTLV-JSON regression tests and
utilities for starting isolated KMS server instances in tests.

## Running Vectors

```bash
# All vectors (non-FIPS mode includes both FIPS and non-FIPS vectors)
cargo test -p test_kms_server --features non-fips --lib vector_runner

# Single vector
cargo test -p test_kms_server --features non-fips --lib -- test_vec_fips_symmetric_aes_create_get

# Record responses (writes step*_response.json files)
RECORD_VECTORS=1 cargo test -p test_kms_server --features non-fips --lib vector_runner

# PostgreSQL backend (requires docker compose up -d)
KMS_TEST_DB=postgresql cargo test -p test_kms_server --features non-fips --lib vector_runner

# Multiple backends at once
KMS_TEST_BACKENDS=sqlite,postgresql cargo test -p test_kms_server --features non-fips --lib vector_runner
```

## Multi-Backend Testing

The vector runner supports testing against multiple database backends.

### How it works

1. Each vector runs against **all four backends** by default (`sqlite`,
   `postgresql`, `mysql`, `redis-findex`) — no per-manifest `backends` field needed.
2. The runner reads `KMS_TEST_BACKENDS` (comma-separated) or `KMS_TEST_DB` (single
   value, used by CI) to select which backends to test.
3. Backends without their required connection env var are **skipped gracefully**.
4. A **singleton server per backend** (`OnceCell`) is shared across all vectors in
   a test run — no per-test server start/stop overhead.
5. Vectors with a custom `server_config` (e.g. cert_auth, TLS) start a dedicated
   server instance instead of using the singleton.

### Backend → config mapping

| Backend        | Config TOML         | Required env var                |
| -------------- | ------------------- | ------------------------------- |
| `sqlite`       | `auth_plain.toml`   | — (always available)            |
| `postgresql`   | `postgres.toml`     | `KMS_POSTGRES_URL`              |
| `mysql`        | `mysql.toml`        | `KMS_MYSQL_URL`                 |
| `redis-findex` | `redis_findex.toml` | `KMS_REDIS_URL` or `REDIS_HOST` |

### CI integration

CI scripts set `KMS_TEST_DB` to select a single backend:

- `test_sqlite.sh` → (default, no env var)
- `test_psql.sh` → `KMS_TEST_DB=postgresql`
- `test_mysql.sh` → `KMS_TEST_DB=mysql`
- `test_redis.sh` → `KMS_TEST_DB=redis`

---

## Regression Test Vectors (TTLV-JSON)

All regression vectors use a uniform **TTLV-JSON** format. Each vector is a directory
under `test_vectors/` containing a `manifest.toml` and one JSON step file
per KMIP operation. The vector runner uses singleton shared servers and
replays the steps sequentially.

| Category | Vector Directory Name | KMIP Operations | Steps |
|----------|-----------------------|-----------------|-------|
| **Symmetric** | | | |
| Symmetric | `aes128_cbc_encrypt_decrypt` | Creates an AES-128 symmetric key, encrypts data with AES-CBC (PKCS5 padding), then decrypts and verifies | 3 |
| Symmetric | `aes128_ecb_encrypt_decrypt` | Creates an AES-128 symmetric key, encrypts block-aligned data with AES-ECB (no padding, no nonce), then decrypts and verifies | 3 |
| Symmetric | `aes128_encrypt_decrypt` | Creates an AES-128 key, encrypts data with AES-GCM, then decrypts | 5 |
| Symmetric | `aes128_gcm_siv_encrypt_decrypt` | Creates an AES-128 symmetric key, encrypts data with AES-GCM-SIV (nonce-misuse resistant AEAD), then decrypts and verifies | 3 |
| Symmetric | `aes128_xts_encrypt_decrypt` | Creates an AES-128-XTS key (32-byte, non-FIPS), encrypts a sector with a fixed tweak, then decrypts and verifies | 3 |
| Symmetric | `aes192_cbc_encrypt_decrypt` | Creates an AES-192 symmetric key, encrypts data with AES-CBC (PKCS5 padding), then decrypts and verifies | 3 |
| Symmetric | `aes192_ecb_encrypt_decrypt` | Creates an AES-192 symmetric key, encrypts block-aligned data with AES-ECB (no padding, no nonce), then decrypts and verifies | 3 |
| Symmetric | `aes192_gcm_encrypt_decrypt` | Creates an AES-192 symmetric key, encrypts data with AES-GCM (AEAD), then decrypts and verifies | 3 |
| Symmetric | `aes256_cbc_encrypt_decrypt` | Creates an AES-256 symmetric key, encrypts data with AES-CBC (PKCS5 padding), then decrypts and verifies | 3 |
| Symmetric | `aes256_cbc_no_padding_encrypt_decrypt` | Creates an AES-256 key, encrypts block-aligned data with CBC and no padding, then decrypts and verifies | 3 |
| Symmetric | `aes256_ecb_encrypt_decrypt` | Creates an AES-256 symmetric key, encrypts block-aligned data with AES-ECB (no padding, no nonce), then decrypts and verifies | 3 |
| Symmetric | `aes256_gcm_aad_encrypt_decrypt` | Creates an AES-256 symmetric key, encrypts data with AES-GCM and Additional Authenticated Data (AAD), then decrypts and verifies that AAD is authenticated | 3 |
| Symmetric | `aes256_gcm_siv_encrypt_decrypt` | Creates an AES-256 symmetric key, encrypts data with AES-GCM-SIV (nonce-misuse resistant AEAD), then decrypts and verifies | 3 |
| Symmetric | `aes256_xts_encrypt_decrypt` | Creates an AES-256-XTS key (64-byte, non-FIPS), encrypts a sector with a fixed tweak, then decrypts and verifies | 3 |
| Symmetric | `aes_create_get` | Creates an AES-256 symmetric key and retrieves it via Get | 2 |
| Symmetric | `aes_encrypt_decrypt` | Creates an AES-256 key, encrypts data with AES-GCM, then decrypts and verifies | 5 |
| Symmetric | `chacha20_encrypt_decrypt` | Creates a ChaCha20 key (non-FIPS), encrypts data with an 8-byte nonce, then decrypts and verifies | 3 |
| Symmetric | `chacha20_poly1305_encrypt_decrypt` | Creates a ChaCha20-Poly1305 key, encrypts data with AEAD mode, then decrypts and verifies | 3 |
| **Asymmetric** | | | |
| Asymmetric | `ec_k256_sign_verify` | Creates a secp256k1 ECDSA key pair (non-FIPS), signs data with SHA-256, verifies the signature | 3 |
| Asymmetric | `ec_p256_ecies_encrypt_decrypt` | Creates an ECDH P-256 key pair (non-FIPS), encrypts with ECIES using the public key, decrypts with the private key | 3 |
| Asymmetric | `ec_p256_register_import_keeps_algorithm` | KMIP 2.1 §4.13 (#1934, KMIPKit D34): Get returns the ECDSA algorithm a P-256 key pair was created with (not ECDH). The PKCS#8 private key registered with EC in its Key Block is stored as EC; the SPKI public key imported with ECDSA in its Attributes is stored as ECDSA; the registered and imported keys sign and verify. The private key registered with no algorithm keeps the ECDH default. | 11 |
| Asymmetric | `ec_p256_sign_verify` | Creates a NIST P-256 key pair, signs data, verifies the signature | 3 |
| Asymmetric | `ec_p384_hashing_algorithm_only_sign` | Creates a NIST P-384 key pair, signs with only HashingAlgorithm SHA-384 (KMIP 2.1 §4.16), and verifies the signature as ECDSAWithSHA384 | 3 |
| Asymmetric | `ec_p384_sign_verify` | Creates a NIST P-384 key pair, signs data, verifies the signature | 3 |
| Asymmetric | `ec_p521_sign_verify` | Creates a NIST P-521 key pair, signs data with ECDSA, verifies the signature | 3 |
| Asymmetric | `eddsa_ed25519_sign` | Creates an Ed25519 key pair, signs data with EdDSA, verifies the signature | 3 |
| Asymmetric | `eddsa_ed448_sign` | Creates an Ed448 key pair (non-FIPS), signs data, verifies the signature | 3 |
| Asymmetric | `hss_lms_import_rejected` | A FIPS build refuses the RFC 8554 Test Case 1 HSS public key with Feature_Not_Supported: the OpenSSL FIPS provider 3.5.9 has no LMS | 1 |
| Asymmetric | `ml_dsa_44_export_raw` | Creates a ML-DSA-44 key pair (PKCS8 format), exports both private and public keys as Raw format | 3 |
| Asymmetric | `ml_kem_768_export_raw` | Creates a ML-KEM-768 key pair (PKCS8 format), exports both private and public keys as Raw format | 3 |
| Asymmetric | `rsa2048_aes_key_wrap` | Creates an RSA-2048 key pair, wraps 32-byte AES key material with RSA-AES (PaddingMethod=None), then unwraps and verifies | 3 |
| Asymmetric | `rsa2048_oaep_sha384_encrypt_decrypt` | Creates an RSA-2048 key pair, encrypts data with OAEP/SHA-384, decrypts with the private key and verifies | 3 |
| Asymmetric | `rsa2048_oaep_sha512_encrypt_decrypt` | Creates an RSA-2048 key pair, encrypts data with OAEP/SHA-512, decrypts with the private key and verifies | 3 |
| Asymmetric | `rsa2048_pkcs1v15_encrypt_decrypt` | Creates an RSA-2048 key pair, encrypts data with PKCS#1 v1.5 padding (non-FIPS), decrypts with the private key and verifies | 3 |
| Asymmetric | `rsa2048_pkcs1v15_padding_only_sign` | Registers a fixed RSA-2048 key and signs with only PaddingMethod PKCS1v15 (KMIP 2.1 §4.16): the signature is the deterministic RSASSA-PKCS1-v1_5 SHA-256 signature, not RSASSA-PSS | 2 |
| Asymmetric | `rsa2048_pkcs1v15_sha256_sign` | Creates an RSA-2048 key pair, signs data with PKCS#1 v1.5 (SHA-256WithRSAEncryption), verifies the signature | 3 |
| Asymmetric | `rsa2048_pss_mgf1_sha1_refused` | A FIPS build signs with RSASSA-PSS (SHA-256) and MGF1-SHA-256, and refuses an explicit Mask Generator Hashing Algorithm SHA-1 instead of substituting the signature hash | 3 |
| Asymmetric | `rsa2048_pss_sha1_sign` | Creates an RSA-2048 key pair, signs data with PSS-SHA1 (non-FIPS: SHA-1 signing disallowed in FIPS mode), verifies the signature | 3 |
| Asymmetric | `rsa2048_pss_sha256_sign` | Creates an RSA-2048 key pair, signs data with RSASSA-PSS (SHA-256), verifies the signature | 3 |
| Asymmetric | `rsa2048_pss_sha384_sign` | Creates an RSA-2048 key pair, signs data with RSASSA-PSS (SHA-384), verifies the signature | 3 |
| Asymmetric | `rsa2048_pss_sha512_sign` | Creates an RSA-2048 key pair, signs data with RSASSA-PSS (SHA-512), verifies the signature | 3 |
| Asymmetric | `rsa2048_pss_verify_salt_length` | Signs data with RSASSA-PSS (SHA-256, salt length 32); SignatureVerify of Data is Valid with Salt Length 32 or none, Invalid with 20 or 0 (issue #1834) | 6 |
| Asymmetric | `rsa4096_encrypt_decrypt` | Creates an RSA-4096 key pair, encrypts data with the public key, decrypts with the private key | 3 |
| Asymmetric | `rsa4096_pss_sha256_sign` | Creates an RSA-4096 key pair, signs data with PSS-SHA256, verifies the signature | 3 |
| Asymmetric | `rsa_create_encrypt_decrypt` | Creates an RSA-2048 key pair, encrypts data with the public key, decrypts with the private key | 3 |
| **PQC** | | | |
| PQC | `ml_dsa_44_import_der_sign_verify` | Imports an ML-DSA-44 key pair from PKCS#8 / SPKI DER without a CryptographicAlgorithm: the algorithm is read from the key, the imported keys sign and verify, and altered data is rejected | 10 |
| PQC | `ml_dsa_44_sign_verify` | Creates a ML-DSA-44 key pair (non-FIPS), signs data, verifies the signature | 3 |
| PQC | `ml_dsa_65_sign_verify` | Creates a ML-DSA-65 key pair (non-FIPS), signs data, verifies the signature | 3 |
| PQC | `ml_dsa_87_sign_verify` | Creates a ML-DSA-87 key pair (non-FIPS), signs data, verifies the signature | 3 |
| PQC | `ml_kem_1024_encap_decap` | Creates a ML-KEM-1024 key pair, encapsulates to get ciphertext + shared secret, decapsulates and verifies shared secrets match | 3 |
| PQC | `ml_kem_512_encap_decap` | Creates a ML-KEM-512 key pair, encapsulates to get ciphertext + shared secret, decapsulates and verifies shared secrets match | 3 |
| PQC | `ml_kem_512_import_der_encap_decap` | Imports an ML-KEM-512 key pair from PKCS#8 / SPKI DER without a CryptographicAlgorithm: the algorithm is read from the key and the imported keys encapsulate and decapsulate | 9 |
| PQC | `ml_kem_768_encap_decap` | Creates a ML-KEM-768 key pair, encapsulates to get ciphertext + shared secret, decapsulates and verifies shared secrets match | 3 |
| PQC | `slh_dsa_sha2_128f_sign_verify` | Creates a SLH-DSA-SHA2-128f key pair (non-FIPS), signs data, verifies the signature | 3 |
| PQC | `slh_dsa_sha2_128s_sign_verify` | Creates a SLH-DSA-SHA2-128s key pair (non-FIPS), signs data, verifies the signature | 3 |
| PQC | `slh_dsa_sha2_192f_sign_verify` | Creates a SLH-DSA-SHA2-192f key pair (non-FIPS), signs data, verifies the signature | 3 |
| PQC | `slh_dsa_sha2_192s_sign_verify` | Creates a SLH-DSA-SHA2-192s key pair (non-FIPS), signs data, verifies the signature | 3 |
| PQC | `slh_dsa_sha2_256f_sign_verify` | Creates a SLH-DSA-SHA2-256f key pair (non-FIPS), signs data, verifies the signature | 3 |
| PQC | `slh_dsa_sha2_256s_sign_verify` | Creates a SLH-DSA-SHA2-256s key pair (non-FIPS), signs data, verifies the signature | 3 |
| PQC | `slh_dsa_shake_128f_sign_verify` | Creates a SLH-DSA-SHAKE-128f key pair (non-FIPS), signs data, verifies the signature | 3 |
| PQC | `slh_dsa_shake_128s_sign_verify` | Creates a SLH-DSA-SHAKE-128s key pair (non-FIPS), signs data, verifies the signature | 3 |
| PQC | `slh_dsa_shake_192f_sign_verify` | Creates a SLH-DSA-SHAKE-192f key pair (non-FIPS), signs data, verifies the signature | 3 |
| PQC | `slh_dsa_shake_192s_sign_verify` | Creates a SLH-DSA-SHAKE-192s key pair (non-FIPS), signs data, verifies the signature | 3 |
| PQC | `slh_dsa_shake_256f_sign_verify` | Creates a SLH-DSA-SHAKE-256f key pair (non-FIPS), signs data, verifies the signature | 3 |
| PQC | `slh_dsa_shake_256s_sign_verify` | Creates a SLH-DSA-SHAKE-256s key pair (non-FIPS), signs data, verifies the signature | 3 |
| **KMIP Operations** | | | |
| KMIP Operations | `activate` | Creates a pre-active key, verifies encrypt fails, activates it, encrypts successfully | 6 |
| KMIP Operations | `adjust_attribute` | Protection Period 100 incremented by Interval 5 gives 105; Decrement without a value subtracts 1; an absent Rotate Offset starts at 0; a read-only attribute and Negate on an interval are refused | 9 |
| KMIP Operations | `application_specific_information_instances` | Non-regression for #1858 (KMIP 2.1 §4.4, multiple instances permitted): Create accepts two Application Specific Information instances and Get Attributes returns both; Locate matches one stored instance per requested instance; Add Attribute adds an instance, Set Attribute refuses several (§6.1.51), Modify Attribute needs a Current Attribute to pick one (§6.1.34) and Delete Attribute removes the instance it names (§6.1.13). | 14 |
| KMIP Operations | `archive_locate_storage_mask` | Archive only sets the Archive Date: a default Locate still returns the archived key, a Storage Status Mask with only Archival Storage returns nothing, On-line plus Archival returns it, and Recover leaves it on-line | 8 |
| KMIP Operations | `archive_recover` | Archive records an Archive Date (record-only, the object stays usable); a second Archive is refused with Object_Archived; Recover deletes the Archive Date and is idempotent | 9 |
| KMIP Operations | `attribute_management` | Tests GetAttributes, SetAttribute, AddAttribute, DeleteAttribute, ModifyAttribute, GetAttributeList | 9 |
| KMIP Operations | `batch_create_get` | Sends a single JSON RequestMessage with BatchCount=2: first BatchItem creates an AES-256 key, second BatchItem gets it back. Both items must succeed. Exercises the JSON batch endpoint. | 2 |
| KMIP Operations | `batch_hash_query` | Sends a single binary KMIP RequestMessage with BatchCount=3: Hash(SHA-256), Hash(SHA-384), and Query in one binary request. All three BatchItems must succeed. Exercises the binary batch endpoint with BatchOrderOption=true and stateless independent operations. | 1 |
| KMIP Operations | `certify_chain` | Creates a 3-level X.509 chain: | 26 |
| KMIP Operations | `certify_csr_default_ca` | KMIP 2.1 §6.1.6 leaves the issuer of a Certify to the server. With | 7 |
| KMIP Operations | `certify_issuer_profile` | The server binds the tag `vector-profiled-ca` to the `web` issuance profile | 8 |
| KMIP Operations | `certify_revoke_validate` | Creates a self-signed certificate, validates it (valid), revokes it, then re-validates (invalid) | 10 |
| KMIP Operations | `certify_standard_subject_attributes` | Certify with the standard Certificate Subject CN/O/C attributes, then Get Attributes and a conflict. | 5 |
| KMIP Operations | `certify_validate` | Creates an EC key pair, self-signs a certificate, validates it, then cleans up | 9 |
| KMIP Operations | `check` | Creates a key, checks its usage mask, activates it, checks again | 4 |
| KMIP Operations | `cms_policy_aes_key_size` | Under a CUSTOM KMIP policy allowing only 256-bit AES keys, /v1/cms refuses an AES-128-CBC EnvelopedData, both requested by envelope and declared by an openssl cms message being opened (422), and still envelopes and opens with AES-256-CBC. | 6 |
| KMIP Operations | `cms_rest_endpoints` | Imports an RSA-2048 key and its self-signed certificate (digitalSignature, keyEncipherment), then drives /v1/cms: a SignedData round trip, an EnvelopedData round trip, an EnvelopedData made by openssl cms (RSAES-OAEP SHA-256, AES-256-CBC) opened by the KMS, and the refusals of malformed messages (400) and of SHA-1 and DES-EDE3-CBC (422). | 11 |
| KMIP Operations | `create_key_pair_ec_length_256_no_curve` | CreateKeyPair EC with CryptographicLength 256, Sign/Verify usage and no RecommendedCurve creates a P-256 key pair that signs and verifies (#1685, KMIPKit item 19) | 4 |
| KMIP Operations | `create_split_key_sensitive` | A share created with Sensitive=false reports Sensitive=false; with Sensitive omitted the share stays Sensitive=true (KMIP 2.1 section 4.55: initially set by Client or Server). | 6 |
| KMIP Operations | `create_split_key_sss` | Creates an AES-256 symmetric key, splits it into 2 shares using XOR-based split knowledge | 14 |
| KMIP Operations | `create_split_key_xor` | Creates an AES-256 symmetric key, splits it into 2 shares using XOR splitting (both shares | 12 |
| KMIP Operations | `crl_validation_lifecycle` | Full CRL validation: create CA+EE cert chain, generate empty CRL (valid), revoke EE cert, regenerate CRL, validate again (invalid due to revocation in CRL) | 16 |
| KMIP Operations | `deactivation_date_state_guard` | KMIP 2.1 section 4.18: Deactivation Date can be set on a Pre-Active or Active object only. SetAttribute succeeds while Active; after Revoke (Deactivated) SetAttribute and ModifyAttribute fail with Wrong_Key_Lifecycle_State. | 7 |
| KMIP Operations | `delete_attribute_wildcard_protected` | Non-regression for #1952: a DeleteAttribute with the attribute reference VendorExtension (delete every custom attribute) succeeds when the only custom attributes left are protected (here the user tags), and keeps them. It still fails with Attribute_Not_Found on an object that carries no custom attribute, and removes client custom attributes. | 10 |
| KMIP Operations | `delete_last_name` | Non-regression for #1574: deleting the only Name of an object drops the Name attribute (no empty Name list is left behind), and deleting it again reports a missing attribute. | 6 |
| KMIP Operations | `derive_key_hkdf` | Creates a base symmetric key, derives a new AES-128 key using HKDF-SHA256 | 3 |
| KMIP Operations | `derive_key_pbkdf2` | Creates a base symmetric key, derives a new AES-128 key using PBKDF2-SHA256, retrieves the derived key | 3 |
| KMIP Operations | `derive_key_pbkdf2_sha512` | Creates a base symmetric key, derives a new AES-128 key using PBKDF2-SHA512 | 3 |
| KMIP Operations | `destroy` | Creates a symmetric key, destroys it, then verifies Get fails | 4 |
| KMIP Operations | `destroy_key_pair_by_tags` | Revokes then destroys both keys of a key pair through their shared tag (the cascade from the private key already destroys the public key), checks both are Destroyed, then checks a second destroy by the same tags fails | 7 |
| KMIP Operations | `discover_versions` | Queries supported KMIP protocol versions from the server | 1 |
| KMIP Operations | `get_attribute_list` | Creates a key and retrieves the list of its attribute names | 4 |
| KMIP Operations | `get_attributes` | Creates a symmetric key, retrieves its attributes, then cleans up | 4 |
| KMIP Operations | `get_attributes_certificate_json_endpoints` | /kmip/2_1 leaves out the X.509 Certificate Issuer and Subject Structures; /kmip returns them unless json_spec_names = false. | 3 |
| KMIP Operations | `get_attributes_certificate_server_set` | Get Attributes of a registered certificate and opaque object returns the server-set metadata. | 4 |
| KMIP Operations | `get_deactivated_key` | KMIP 2.1 §6.1.19: Get does not forbid a Deactivated object (§4.57 only forbids applying protection with it). An active AES key revoked with reason Unspecified (Deactivated) is still returned by Get, with its key material and its current State. | 4 |
| KMIP Operations | `get_usage_allocation` | An active AES key with Usage Limits Object total 1000 grants an allocation of 10 (Count 990); an allocation above the remaining count, a non-positive count and a key without Usage Limits are refused | 11 |
| KMIP Operations | `get_x509_public_key` | Non-regression for #1702: Get of a public key with Key Format Type X509 returns the SubjectPublicKeyInfo DER instead of failing. | 4 |
| KMIP Operations | `hash_sha256` | Computes a SHA-256 hash of data | 1 |
| KMIP Operations | `hash_sha384` | Computes a SHA-384 hash of data | 1 |
| KMIP Operations | `hash_sha3_256` | Computes a SHA3_256 hash of data | 1 |
| KMIP Operations | `hash_sha3_384` | Computes a SHA3_384 hash of data | 1 |
| KMIP Operations | `hash_sha3_512` | Computes a SHA3_512 hash of data | 1 |
| KMIP Operations | `hash_sha512` | Computes a SHA512 hash of data | 1 |
| KMIP Operations | `hash_sha512_224` | Computes the SHA-512/224 hash of "abc" and checks the FIPS 180-4 known answer (#1851) | 1 |
| KMIP Operations | `hash_sha512_256` | Computes the SHA-512/256 hash of "abc" and checks the FIPS 180-4 known answer (#1851) | 1 |
| KMIP Operations | `import_key` | Imports an AES-256 key with explicit UID, gets it, revokes, and destroys | 4 |
| KMIP Operations | `interval_wire_types` | Protection Period, Rotate Interval and Rotate Offset are KMIP Intervals (KMIP 2.1 §4.43, | 6 |
| KMIP Operations | `join_split_key_ceremony_uid_taken` | Regression for issue #1785. A Crypto Officer stamps a key with the ceremony attribute and | 16 |
| KMIP Operations | `key_disable_enable` | Creates an AES-256 key, disables it with POST /keys/disable (every crypto operation is then refused with Wrong_Key_Lifecycle_State), enables it again with POST /keys/enable and encrypts with it. | 8 |
| KMIP Operations | `key_wrap_aes_gcm_iv_in_key_wrapping_data` | KMIP 2.1 §3.3 (#1935, KMIPKit D36): Get with an AES-GCM Key Wrapping Specification returns the 12-byte IV in IV/Counter/Nonce and ciphertext ‖ tag in the Key Value; a key wrapped that way round-trips through Register. A known-answer key wrapped by another implementation (Python cryptography AESGCM, IV in Key Wrapping Data) unwraps on Get and on Import with Key Wrap Type Not Wrapped, and Get As Registered returns its IV. The embedded layout of releases up to 5.31 (IV ‖ ciphertext ‖ tag, no IV/Counter/Nonce) still unwraps. | 12 |
| KMIP Operations | `locate` | Creates two AES keys with distinct names, then locates them by ObjectType and Name | 3 |
| KMIP Operations | `locate_by_deactivation_date` | Regression for #1680: Locate by a Deactivation Date (equality, then a two-instance range) returns the matching key only. | 6 |
| KMIP Operations | `locate_by_sensitive` | Regression for #1680: Locate by Sensitive = true returns the sensitive key only. | 5 |
| KMIP Operations | `locate_by_state` | Creates two keys (one activated, one pre-active), locates only the active one by state filter | 4 |
| KMIP Operations | `locate_by_tag` | Creates a key with a Cosmian vendor tag, then locates it using the tag filter | 3 |
| KMIP Operations | `locate_by_usage_mask` | Creates keys with different usage masks (encrypt-only vs sign-only), locates by CryptographicUsageMask | 3 |
| KMIP Operations | `locate_by_vendor_attribute` | Regression for #1680: Locate by a non-tag Vendor Attribute returns the matching key only; the PKCS#11-style tag filter is unchanged, and a filter tag that is no attribute is refused. | 8 |
| KMIP Operations | `locate_custom_attributes_date_range` | Non-regression for Locate on Vendor Attributes (KMIP 2.1 §6.1.28: every requested attribute must match; the value type is part of the match) and on an inclusive Date range given as two instances of OriginalCreationDate, which the server sets at Create (KMIP 1.4 §3.43). A third instance is rejected. | 10 |
| KMIP Operations | `mac_and_verify` | Creates an HMAC key, computes a MAC, verifies it, then verifies an invalid MAC fails | 6 |
| KMIP Operations | `mac_hmac_sha384` | Creates an HMACSHA384 HMAC key, computes a MAC over data | 2 |
| KMIP Operations | `mac_hmac_sha3_256` | Imports an HMACSHA3256 HMAC key, computes a MAC over data | 2 |
| KMIP Operations | `mac_hmac_sha512` | Creates an HMACSHA512 HMAC key, computes a MAC over data | 2 |
| KMIP Operations | `nist_key_type_creation_only` | KMIP 2.1 §4.34: NIST Key Type is set by the client at Create or Register; Add Attribute and Set Attribute return Read_Only_Attribute with a read-only (not server-managed) message (#1686) | 4 |
| KMIP Operations | `opaque_data` | Imports opaque data, retrieves it, then destroys | 4 |
| KMIP Operations | `opaque_register_last_change_date` | KMIP 2.1 §4.29: the Last Change Date SHALL always have a value and is implicitly set by Register. An Opaque Object has no Key Block, so Register sets it on the request attributes (#1851). | 3 |
| KMIP Operations | `process_window_encrypt_expired_fails` | Creates an Active symmetric key, then sets its ProtectStopDate to a date in the past via SetAttribute.  An Encrypt attempt must be rejected with Wrong_Key_Lifecycle_State even though the key state is still Active. | 5 |
| KMIP Operations | `process_window_encrypt_not_yet_active_fails` | Creates an Active symmetric key, then sets its ProcessStartDate to a date far in the future via SetAttribute.  An Encrypt attempt must be rejected with Wrong_Key_Lifecycle_State even though the key state is still Active. | 5 |
| KMIP Operations | `query` | Queries server information, supported operations, and supported object types | 1 |
| KMIP Operations | `query_validations` | A FIPS build returns the NIST CMVP certificate #5586 of the OpenSSL FIPS Provider 3.5.9 (FIPS 140-3, level 1, software) in Validation Information (#1853) | 1 |
| KMIP Operations | `recertify_chain` | Creates a root CA (self-signed) and a leaf certificate signed by the root, then performs ReCertify on the leaf certificate. Verifies the new leaf cert has proper replacement links and Active state. | 17 |
| KMIP Operations | `recertify_old_cert_stays_active` | After ReCertify, the old certificate transitions to Deactivated state per KMIP §4.57 transition 6 (same path as ReKey). The new certificate is Active. | 12 |
| KMIP Operations | `recertify_self_signed` | Creates a self-signed certificate, performs ReCertify to rotate it, and verifies the new certificate has a fresh UID and Active state. | 11 |
| KMIP Operations | `recertify_with_links` | Verifies that ReCertify properly sets ReplacementObjectLink on the old certificate and ReplacedObjectLink on the new certificate, forming a bidirectional chain. Also verifies that the new certificate is in Active state. | 12 |
| KMIP Operations | `recertify_with_offset` | Verifies that ReCertify with Offset=0 produces an Active certificate, and ReCertify with Offset=86400 (24h future) produces a PreActive certificate. | 21 |
| KMIP Operations | `register_certificate_derives_metadata` | Register with a supplied CertificateSubjectCN stores the CN of the certificate, not the supplied one. | 4 |
| KMIP Operations | `register_export` | Registers a pre-existing AES key, retrieves it with Get, exports it, then destroys | 5 |
| KMIP Operations | `register_transparent_symmetric_key_digest` | KMIP 2.1 §4.21: the mandatory Digest is the SHA-256 of the key in its default Key Format Type | 3 |
| KMIP Operations | `rekey` | Creates an AES key, re-keys it, and verifies the new key works for encryption | 5 |
| KMIP Operations | `rekey_change_length` | Re-key of an AES-128 key with Cryptographic Length 256 generates a 256-bit replacement (KMIP 2.1 §6.1.44); changing the algorithm is still refused | 9 |
| KMIP Operations | `rekey_change_length_policy` | Under a CUSTOM KMIP policy allowing only 256-bit AES keys, Re-key of an AES-256 key to Cryptographic Length 128 is refused | 4 |
| KMIP Operations | `rekey_compromised_succeeds` | Verifies that ReKey on a Compromised key succeeds. Per the spec, Active, Deactivated, and Compromised keys can be rotated. Only PreActive and Destroyed states are rejected. | 8 |
| KMIP Operations | `rekey_deactivated_fails` | Verifies that ReKey on a Destroyed symmetric key fails: a Destroyed key behaves as not found. | 4 |
| KMIP Operations | `rekey_deactivated_succeeds` | Verifies that ReKey on a Deactivated key succeeds. Per KMIP §6.1.46, Wrong_Key_Lifecycle_State is NOT listed in the Re-Key error table, meaning Deactivated keys are eligible for rotation. | 9 |
| KMIP Operations | `rekey_double_chain` | Verifies that re-keying twice creates a proper chain: K1→K2→K3. K1.ReplacementObjectLink=K2, K2.ReplacedObjectLink=K1, K2.ReplacementObjectLink=K3, K3.ReplacedObjectLink=K2. | 12 |
| KMIP Operations | `rekey_keeps_user_tags` | Non-regression for #1632: the user tags of a key move to the key produced by ReKey, so a Locate by tag finds the replacement and no longer the replaced key. | 5 |
| KMIP Operations | `rekey_keypair_change_algo_fails` | Verifies that ReKeyKeyPair rejects a request that tries to change the cryptographic algorithm (from EC to RSA). | 4 |
| KMIP Operations | `rekey_keypair_deactivated_fails` | Verifies that ReKeyKeyPair on a Destroyed private key fails. | 6 |
| KMIP Operations | `rekey_keypair_deactivated_succeeds` | Verifies that ReKeyKeyPair on a revoked/deactivated private key succeeds. Per KMIP §6.1.47, Wrong_Key_Lifecycle_State is NOT listed in the Re-Key Key Pair error table, meaning Deactivated keys are eligible for rotation. | 10 |
| KMIP Operations | `rekey_keypair_double_chain` | Verifies that re-keying a key pair twice creates a proper chain. KP1 -> KP2 -> KP3 with correct link attributes. | 12 |
| KMIP Operations | `rekey_keypair_ec` | Verifies that ReKeyKeyPair succeeds for an EC P-256 key pair, returning new private and public key UIDs. | 7 |
| KMIP Operations | `rekey_keypair_ec_locate_by_name` | Verifies that after ReKeyKeyPair, the replacement private key inherits the Name attribute and can be found via Locate by name. | 8 |
| KMIP Operations | `rekey_keypair_ec_sign_verify` | Verifies that after ReKeyKeyPair, the new private key can sign and the new public key can verify the signature. | 8 |
| KMIP Operations | `rekey_keypair_ec_with_links` | Verifies that ReKeyKeyPair on an EC P-256 key pair properly sets ReplacementObjectLink on both old keys and ReplacedObjectLink on both new keys. | 10 |
| KMIP Operations | `rekey_keypair_ed25519` | Verifies that ReKeyKeyPair succeeds for ed25519. | 6 |
| KMIP Operations | `rekey_keypair_kmip14` | Exercises the ReKeyKeyPair operation through the KMIP 1.4 protocol path, verifying that the V14→V21 request conversion (PrivateKeyUniqueIdentifier as required String, CommonTemplateAttribute→CommonAttributes) and V21→V14 response conversion (UniqueIdentifier→String) work correctly. This test was previously impossible because the ReKeyKeyPair V14↔V21 conversion was not implemented. | 6 |
| KMIP Operations | `rekey_keypair_kmip14_binary` | Exercises ReKeyKeyPair through the binary TTLV wire format with KMIP 1.4 protocol version. This mimics how real clients (VAST Data, Synology, FortiGate, etc.) communicate with the KMS — sending binary TTLV over HTTP. Verifies the full path: JSON→TTLV binary serialization→server parse→V14→V21 conversion→operation→V21→V14 response conversion→binary serialization→JSON assertion. | 6 |
| KMIP Operations | `rekey_keypair_ml_dsa_44` | Verifies that ReKeyKeyPair succeeds for ML-DSA-44, completing the ML-DSA trilogy (44/65/87). | 10 |
| KMIP Operations | `rekey_keypair_ml_dsa_65` | Verifies that ReKeyKeyPair succeeds for ML-DSA-65. | 6 |
| KMIP Operations | `rekey_keypair_ml_dsa_87` | Verifies that ReKeyKeyPair succeeds for ML-DSA-87. | 6 |
| KMIP Operations | `rekey_keypair_ml_kem_1024` | Verifies that ReKeyKeyPair succeeds for ML-KEM-1024. | 6 |
| KMIP Operations | `rekey_keypair_ml_kem_512` | Verifies that ReKeyKeyPair succeeds for ML-KEM-512, completing the ML-KEM trilogy (512/768/1024). | 10 |
| KMIP Operations | `rekey_keypair_ml_kem_768` | Verifies that ReKeyKeyPair succeeds for ML-KEM-768. | 6 |
| KMIP Operations | `rekey_keypair_name_removed_from_old` | Verifies that after ReKeyKeyPair, the old private key no longer has the Name attribute. | 7 |
| KMIP Operations | `rekey_keypair_no_public_link_fails` | Verifies that ReKeyKeyPair fails when the private key has no PublicKeyLink. | 5 |
| KMIP Operations | `rekey_keypair_old_key_still_active` | Verifies that after ReKeyKeyPair, the old private key transitions to Deactivated | 7 |
| KMIP Operations | `rekey_keypair_p384` | Verifies that ReKeyKeyPair succeeds for this key type. | 6 |
| KMIP Operations | `rekey_keypair_p521` | Verifies that ReKeyKeyPair succeeds for this key type. | 6 |
| KMIP Operations | `rekey_keypair_rsa` | Verifies that ReKeyKeyPair succeeds for an RSA-2048 key pair, returning new private and public key UIDs. | 7 |
| KMIP Operations | `rekey_keypair_rsa4096` | Verifies that ReKeyKeyPair succeeds for this key type. | 6 |
| KMIP Operations | `rekey_keypair_rsa_encrypt_decrypt` | Verifies that after ReKeyKeyPair, the new public key can encrypt and the new private key can decrypt. | 8 |
| KMIP Operations | `rekey_keypair_rsa_old_decrypts` | After ReKeyKeyPair, the old private key is Deactivated but can still decrypt ciphertext encrypted with the old public key. Processing operations (Decrypt) accept Deactivated state per KMIP §3.31. | 8 |
| KMIP Operations | `rekey_keypair_rsa_sign_verify` | Verifies that after ReKeyKeyPair on an RSA-2048 key pair, the new private key can sign and the new public key can verify the signature (RSA-PSS SHA-256). | 12 |
| KMIP Operations | `rekey_keypair_rsa_with_links` | Verifies that ReKeyKeyPair on an RSA-2048 key pair properly sets ReplacementObjectLink and ReplacedObjectLink. | 8 |
| KMIP Operations | `rekey_keypair_slh_dsa_sha2_128f` | Verifies that ReKeyKeyPair succeeds for SLH-DSA-SHA2-128F. | 6 |
| KMIP Operations | `rekey_keypair_with_offset` | Verifies that ReKeyKeyPair with an Offset parameter correctly applies date computation on the replacement key pair. | 7 |
| KMIP Operations | `rekey_keypair_with_offset_state` | Verifies that ReKeyKeyPair with Offset=0 produces Active keys, and ReKeyKeyPair with Offset=86400 (24h future) produces PreActive keys. | 20 |
| KMIP Operations | `rekey_kmip14` | Exercises the ReKey operation through the KMIP 1.4 protocol path, verifying that the V14→V21 request conversion and V21→V14 response conversion work correctly. KMIP 1.4 uses TemplateAttribute containers and a required (non-optional) UniqueIdentifier. The ReKey response must return a new UniqueIdentifier as a plain String (not wrapped in UniqueIdentifier enum). | 7 |
| KMIP Operations | `rekey_locate_by_name` | Verifies that after ReKey, the replacement key inherits the Name attribute and can be found via Locate by name. This is the critical behavior for VAST Data and similar EKM integrations that poll by name after rotation. | 9 |
| KMIP Operations | `rekey_mac_keyset` | Complex MAC key rotation test: | 10 |
| KMIP Operations | `rekey_manual_clears_interval` | After a manual ReKey, x-rotate-interval must be set to 0 on the new key. This forces the operator to re-arm the rotation policy explicitly, preventing accidental automatic rotation of the new key. | 9 |
| KMIP Operations | `rekey_manual_clears_offset` | After a manual ReKey, x-rotate-offset must NOT be inherited by the new key. The spec states the value is 'None (not inherited for manual rekey)'. | 8 |
| KMIP Operations | `rekey_name_removed_from_old` | Verifies that after ReKey, the old key no longer has the Name attribute (it was transferred to the replacement key). | 7 |
| KMIP Operations | `rekey_old_key_decrypt_succeeds` | After ReKey, the old key is Deactivated. Per KMIP §3.31 the old key can still be used for Decrypt (processing operations accept Deactivated state). This test encrypts before rotation, then decrypts with the OLD key UID after rotation. | 8 |
| KMIP Operations | `rekey_old_key_still_decrypts` | Verifies that after ReKey, the old key is Deactivated (KMIP §4.57 transition 6) and can no longer be used for encryption. | 7 |
| KMIP Operations | `rekey_with_links` | Verifies that ReKey properly sets ReplacementObjectLink on the old key and ReplacedObjectLink on the new key, forming a bidirectional chain. | 8 |
| KMIP Operations | `rekey_with_offset` | Verifies that ReKey with an Offset parameter correctly computes the replacement key's Activation Date as InitializationDate + Offset. | 7 |
| KMIP Operations | `rekey_with_offset_state` | Verifies that ReKey with Offset=0 produces an Active key, and ReKey with Offset=86400 (24h future) produces a PreActive key. | 13 |
| KMIP Operations | `rekey_wrapped_deactivated_succeeds` | Creates a wrapping key and a wrapped dependent key, verifies wrapping, revokes the dependent, then verifies that ReKey on the deactivated wrapped key succeeds per KMIP §6.1.46. | 10 |
| KMIP Operations | `rekey_wrapped_fails` | Verifies that ReKey on a wrapped key fails with an appropriate error. The server cannot safely rekey a wrapped object. | 6 |
| KMIP Operations | `rekey_wrapped_key` | Creates a wrapping key and a wrapped dependent key, then re-keys the wrapped key. Verifies the new key has fresh material, is still wrapped, and works for encryption. | 13 |
| KMIP Operations | `rekey_wrapping_key` | Creates a wrapping key, creates a dependent key wrapped by it, then re-keys the wrapping key and verifies the dependent key was automatically re-wrapped and still works for encryption. | 13 |
| KMIP Operations | `rekey_wrapping_key_double_chain` | Creates a wrapping key K0 with two wrapped dependants. Rotates K0 → K1, then K1 → K2. Verifies the full link chain (K0 → K1 → K2) and that both dependants are re-wrapped each time and still work for encryption. | 24 |
| KMIP Operations | `rekey_wrapping_key_with_links` | Creates a wrapping key and two dependent wrapped keys. Re-keys the wrapping key and verifies: (1) dependants are actually wrapped, (2) bidirectional replacement links on the wrapping keys, (3) both dependants are re-wrapped and still work for encryption. | 18 |
| KMIP Operations | `rng_retrieve` | Retrieves 32 random bytes from the server RNG | 1 |
| KMIP Operations | `rng_seed` | Seeds the server RNG with entropy and verifies the response | 1 |
| KMIP Operations | `secret_data` | Registers a password as SecretData, retrieves it with Get, then destroys | 5 |
| KMIP Operations | `set_defaults` | A Crypto Officer sets a Symmetric Key default Cryptographic Length of 128: Query Defaults Information returns it and Create AES without a length gets 128; an attribute outside the allowlist is refused; clearing the defaults restores the server default (256) | 10 |
| KMIP Operations | `short_unique_identifier_bytes` | KMIP 2.1 §4.56: the Short Unique Identifier SHALL be a 32 byte Byte String. The server | 3 |
| KMIP Operations | `signature_verify_with_certificate` | KMIP 2.1 §2.1 / §6.1.56: a Certificate is a Managed Cryptographic Object; Signature Verify with a self-signed certificate's UID verifies a signature of its key pair (Valid) and rejects tampered data (Invalid) (#1686, KMIPKit item 21f) | 5 |
| KMIP Operations | `validate_norevavail_with_crldp` | RFC 9608 section 3: a certificate carrying id-ce-noRevAvail MUST NOT carry CRL Distribution Points; the relying party MUST consider it invalid. The imported self-signed certificate has both extensions, so Validate must report it Invalid (not skip the CRL check). | 3 |
| KMIP Operations (non-FIPS) | `non-fips/rekey_keypair_covercrypt` | Verifies that ReKeyKeyPair on a Covercrypt master secret key with a RekeyAccessPolicy action performs an in-place attribute-level rekey, returning the same UIDs (no new key pair is created). | 6 |
| KMIP Operations (non-FIPS) | `non-fips/rekey_keypair_covercrypt_deactivated_fails` | Verifies that ReKeyKeyPair on a revoked (Deactivated) Covercrypt master secret key fails with Wrong_Key_Lifecycle_State: the in-place attribute rekey would keep a retired master key pair in use (#1686). | 6 |
| KMIP Operations (non-FIPS) | `non-fips/rekey_keypair_secp256k1` | Verifies that ReKeyKeyPair succeeds for secp256k1. | 6 |
| KMIP Operations (non-FIPS) | `non-fips/rekey_keypair_x25519` | Verifies that ReKeyKeyPair succeeds for x25519. | 6 |
| **Serialization** | | | |
| Serialization | `attributes_preservation` | Creates an AES key with multiple attributes (name, algorithm, length, usage mask), retrieves it with Get, and verifies all attributes are preserved through DB serialization | 3 |
| Serialization | `create_encrypt_decrypt_roundtrip` | Creates an AES-256 key, encrypts data, then decrypts — verifies key material survives DB serialization through KMIP3: prefixed object storage | 3 |
| Serialization | `create_locate_roundtrip` | Creates an AES key with a unique name, then Locates it by name — verifies attributes survive DB serialization (kmip_3_0 JSON format) and json_extract queries work | 2 |
| Serialization | `import_destroy_reimport` | Imports a key with explicit UID, destroys it, then re-imports with the same UID — verifies lifecycle state transitions work correctly with the new serialization format | 6 |
| Serialization | `rsa_sign_verify_roundtrip` | Creates an RSA-2048 key pair, signs data with private key, verifies with public key — verifies asymmetric key material and attributes survive DB serialization | 3 |
| **K8s Plugin** | | | |
| K8s Plugin | `dek_wrap_unwrap` | Simulates the exact sequence performed by kubernetes-kms-plugin when kube-apiserver | 5 |
| **Access Control** | | | |
| Access Control | `crypto_officer_role_allowed_ops` | CryptoOfficer can perform lifecycle operations: Create, Locate, GetAttributes, Destroy. | 4 |
| Access Control | `grant_access_aes` | Owner creates AES key, grants user access, user can Get/Encrypt/Decrypt, owner destroys key | 7 |
| Access Control | `grant_partial_permissions` | Owner grants only Get; user Get succeeds and Encrypt is denied | 6 |
| Access Control | `jwt_subject_identity` | Issue #1817: with `jwt_subject_auth = true`, a Kubernetes projected ServiceAccount token (no `email`, | 7 |
| Access Control | `operator_role_blocked_lifecycle` | Operator role cannot perform lifecycle operations (Create, CreateKeyPair) without explicit Create grant. | 2 |
| Access Control | `owner_full_permissions` | Owner performs Get/Encrypt/Decrypt/Revoke/Destroy without grants | 6 |
| Access Control | `privilege_escalation_activate_without_permission` | Owner creates a PreActive AES key, grants user only Encrypt. User's Activate attempt is denied because Encrypt grant does not imply Activate permission. | 6 |
| Access Control | `privilege_escalation_destroy_without_permission` | Owner creates AES key, grants user only Get. Get acts as wildcard for crypto ops but NOT for Destroy — user's Destroy attempt is denied. | 7 |
| Access Control | `privilege_escalation_non_owner_grant` | Owner creates AES key, user (non-owner) attempts to grant themselves access — must be denied because user does not own the key | 5 |
| Access Control | `privilege_escalation_rekey_without_permission` | Owner creates AES key, grants user only Get. User's ReKey attempt is denied because Get wildcard does NOT apply to lifecycle-mutating operations like ReKey. | 7 |
| Access Control | `privilege_escalation_self_grant` | Owner creates AES key, then attempts to grant themselves additional permissions — which must be denied | 4 |
| Access Control | `revoke_access` | Owner grants user Get, revokes it, user can no longer Get | 7 |
| Access Control | `revoke_key_lifecycle` | Creates a symmetric key, revokes it, then verifies it cannot be used for encryption | 3 |
| Access Control | `unauthorized_access` | Owner creates AES key and ungranted user cannot Get it | 4 |
| **HSM (requires SoftHSM2 + `HSM_SLOT_ID`)** | | | |
| HSM / KEK Baseline | `hsm/hsm_resident_encrypt` | Creates a new AES-256 key on a KMS server with SoftHSM2 KEK enabled. | 3 |
| HSM / KEK Baseline | `hsm/hsm_resident_sign` | Creates an EC P-256 key pair on a KMS server with SoftHSM2 KEK enabled. | 2 |
| HSM / KEK Create | `hsm/kek_aes256_create_encrypt` | Creates a new AES-256 key on a KMS server with SoftHSM2 KEK enabled. | 3 |
| HSM / KEK Bootstrap | `hsm/kek_bootstrap_self_create` | Regression test for the self-wrap bug introduced by PR #968. | 6 |
| HSM / KEK Create | `hsm/kek_ec_p256_create_sign` | Creates an EC P-256 keypair on a KMS server with SoftHSM2 KEK enabled. | 2 |
| HSM / KEK Create | `hsm/kek_ed25519_create_sign` | Creates an Ed25519 keypair on a KMS server with SoftHSM2 KEK enabled. | 2 |
| HSM / KEK | `hsm/kek_encrypt_decrypt` | Imports an AES-256 key into a KMS server backed by a SoftHSM2 KEK. | 3 |
| HSM / KEK | `hsm/kek_get_deactivated_key` | An AES-256 key created on a KMS server with the SoftHSM2 KEK enabled is stored wrapped at rest, so Revoke cannot update the attributes inside its key block. KMIP 2.1 §6.1.19: Get still returns the key with its current State (Deactivated), not the State it was wrapped with (Active). The same holds when the server unwraps the key and wraps it again for the client with TTLVEncoding (KMIP 2.1 §3.3), which seals the whole Key Value, attributes included: the deterministic AES key wrap (RFC 5649) of the same request then differs before and after Revoke. | 6 |
| HSM / KEK | `hsm/kek_import_ed25519` | Imports an Ed25519 private key into a KMS server backed by a SoftHSM2 KEK. | 1 |
| HSM / KEK ReKey | `hsm/kek_rekey_kek` | Creates a dedicated HSM KEK ('hsm::<slot>::vec_kek_rekey') and a DB AES DEK that is explicitly wrapped at rest by that KEK. Re-keys the KEK itself — the HSM rotation generates new key material and a new UID, then automatically re-wraps all dependent DB keys (rewrap_dependants). Verifies via GetAttributes that the DEK's WrappingKeyLink now points to the new KEK UID, and confirms encrypt still works after the rotation. Fully cleans up (DEK + both KEK generations) for idempotent reruns. | 12 |
| HSM / KEK ReKey | `hsm/kek_rekey_wrapped` | Creates an AES-256 key in a KMS server backed by a SoftHSM2 KEK. The key is auto-wrapped by the HSM-resident KEK at rest. Re-keys the wrapped key (unwrap from KEK, generate new material, re-wrap). Verifies the new key works for encryption. | 9 |
| HSM / KEK Negative | `hsm/kek_rsa1024_rejected` | Attempts to create an RSA-1024 keypair on a server with KEK enabled. | 1 |
| HSM / KEK Create | `hsm/kek_rsa2048_create_sign` | Creates an RSA-2048 keypair on a KMS server with SoftHSM2 KEK enabled. | 2 |
| HSM / KEK Create | `hsm/kek_sign_verify` | Imports an Ed25519 private key into a KMS server backed by a SoftHSM2 KEK. | 2 |
| HSM / Negative | `hsm/no_kek_baseline` | Imports the same AES-256 key as kek_encrypt_decrypt scenario but on a plain SQLite | 3 |
| HSM / Permissions | `hsm/permissions/admin_create_encrypt_destroy` | HSM admin (<o<wner.client@acme.co>m>) creates an AES-256 key directly in the HSM, | 5 |
| HSM / Permissions | `hsm/permissions/admin_grant_encrypt_decrypt` | HSM admin creates an AES-256 key in the HSM, grants Encrypt and Decrypt | 6 |
| HSM / Permissions | `hsm/permissions/admin_grant_revoke` | HSM admin creates an AES key, grants Encrypt to user, user can encrypt, | 7 |
| HSM / Permissions | `hsm/permissions/cannot_grant_destroy` | HSM admin creates an AES key in the HSM, then attempts to grant Destroy to | 4 |
| HSM / Permissions | `hsm/permissions/get_not_wildcard` | HSM admin creates an AES-256 key in the HSM, grants only Get to | 6 |
| HSM / Permissions | `hsm/permissions/locate_visibility` | HSM admin creates two AES keys in the HSM. Grants user Encrypt on only the | 10 |
| HSM / Permissions | `hsm/permissions/user_cannot_create` | Non-admin user (<u<ser.client@acme.co>m>) attempts to create an AES key directly | 1 |
| HSM / Permissions | `hsm/permissions/user_cannot_destroy` | HSM admin creates an AES key, then non-admin user (<u<ser.client@acme.co>m>) | 4 |
| HSM / Permissions | `hsm/permissions/user_cannot_encrypt` | HSM admin creates an AES key in the HSM. Non-admin user (<u<ser.client@acme.co>m>) | 4 |
| HSM / Permissions | `hsm/permissions/user_cannot_grant` | HSM admin creates an AES key in the HSM. Non-admin user (<u<ser.client@acme.co>m>) | 4 |
| HSM / Resident Encrypt | `hsm/resident_aes128_create_encrypt` | Creates an AES-128 key directly on the HSM (key material lives in the HSM token). | 5 |
| HSM / Resident Encrypt | `hsm/resident_aes256_create_encrypt` | Creates an AES-256 key directly on the HSM (key material lives in the HSM token). | 5 |
| HSM / Resident Encrypt | `hsm/resident_aes256_encrypt_cbc` | Creates an AES-256 key on the HSM, then encrypts and decrypts with AES-CBC mode. | 5 |
| HSM / Resident Negative | `hsm/resident_aes256_encrypt_ecb_rejected` | Creates an AES-256 key on the HSM, then attempts to encrypt with ECB mode. | 4 |
| HSM / Resident Create | `hsm/resident_aes256_get_hsm_label` | Creates an AES-256 key directly on the HSM, then calls GetAttributes without an attribute | 4 |
| HSM / Resident Create | `hsm/resident_ec_p256_created` | Creates an EC P-256 keypair with an HSM-resident UID. | 5 |
| HSM / Resident Create | `hsm/resident_ec_p384_created` | Creates an EC P-384 keypair with an HSM-resident UID. | 5 |
| HSM / Resident Create | `hsm/resident_ed25519_created` | Creates an Ed25519 keypair with an HSM-resident UID. | 5 |
| HSM / Resident Keyset | `hsm/resident_keyset_double_rotation` | Tests HSM keyset traversal across a 3-generation chain: | 12 |
| HSM / Resident Keyset | `hsm/resident_keyset_full_lifecycle` | Full HSM keyset lifecycle test covering all three decrypt-addressing variants: | 12 |
| HSM / Resident Keyset | `hsm/resident_keyset_no_kek_addressing` | Creates an HSM-resident key, assigns a keyset name (rotate_name = "ks-addr"), | 15 |
| HSM / Resident Keyset | `hsm/resident_keyset_no_kek_basic` | Creates an HSM-resident AES-256 key without a keyset (no rotate_name), encrypts | 9 |
| HSM / Resident Keyset | `hsm/resident_keyset_no_kek_consecutive` | Creates gen-0 key, rekeys twice (gen-1, gen-2), encrypts once per generation, | 17 |
| HSM / Resident Keyset | `hsm/resident_keyset_no_kek_duplicate_rekey` | Creates an HSM-resident key WITHOUT a keyset name (no rotate_name). The first | 9 |
| HSM / Resident Keyset | `hsm/resident_keyset_no_kek_encrypt_gen_select` | Encrypts with the keyset base UID before rotation (targets gen-0, the only/latest key) | 15 |
| HSM / Resident Keyset | `hsm/resident_keyset_no_kek_rekey_by_hsm_uid` | Verifies that an HSM-resident keyset can be rotated 3 consecutive times using the | 13 |
| HSM / Resident Keyset | `hsm/resident_keyset_no_kek_rekey_by_keyset_name` | Verifies that an HSM-resident keyset can be rotated 3 consecutive times using the | 13 |
| HSM / Resident Keyset | `hsm/resident_keyset_no_kek_rekey_by_name` | Verifies that ReKey can be addressed via the keyset name (not just the direct UID). | 10 |
| HSM / Resident Keyset | `hsm/resident_keyset_no_kek_rekey_non_latest` | Verifies that re-keying a non-latest keyset member is transparently redirected to | 13 |
| HSM / Resident Keyset | `hsm/resident_keyset_no_kek_uid_lifecycle` | Creates a resident AES-256 HSM key, assigns a rotate_name, rekeys the latest | 18 |
| HSM / Resident Keyset | `hsm/resident_keyset_rekey_and_decrypt` | Full HSM keyset rotation test: | 9 |
| HSM / Resident Negative | `hsm/resident_keyset_rotate_name_bare_rejected` | For HSM keys, the keyset name (rotate_name) must be the key's full base UID (hsm::<model>::<slot>::<key_id>). A bare name without the hsm:: prefix is rejected because it would be ambiguous across HSM slots. | 4 |
| HSM / Resident Negative | `hsm/resident_keyset_rotate_name_gen_suffix_rejected` | For HSM keys, the keyset name must be the base UID without any @N generation suffix. Setting rotate_name to 'hsm::slot::key@1' must be rejected. | 4 |
| HSM / Resident Keyset | `hsm/resident_keyset_set_rotate_name` | Creates an AES-256 key directly on the HSM, assigns a rotate_name via SetAttribute | 6 |
| HSM / Resident Negative | `hsm/resident_non_aes_rejected` | Attempts to create a 3DES symmetric key directly on the HSM. | 1 |
| HSM / Resident Negative | `hsm/resident_rsa1024_rejected` | Attempts to create an RSA-1024 keypair with an HSM-resident UID. | 1 |
| HSM / Resident Encrypt | `hsm/resident_rsa2048_encrypt_oaep_sha1` | Creates an RSA-2048 keypair on the HSM, then attempts to encrypt with RSA-OAEP-SHA1. | 6 |
| HSM / Resident Encrypt | `hsm/resident_rsa2048_encrypt_oaep_sha256` | Creates an RSA-2048 keypair on the HSM, then attempts to encrypt with RSA-OAEP-SHA256. | 6 |
| HSM / Resident Encrypt | `hsm/resident_rsa2048_encrypt_pkcs1v15` | Creates an RSA-2048 keypair on the HSM, then encrypts with RSA-PKCS#1v1.5 | 7 |
| HSM / Resident Encrypt | `hsm/resident_rsa2048_encrypt_pkcs1v15_fips_simulator` | Counterpart of resident_rsa2048_encrypt_pkcs1v15 for the Idemia simulator in SECURITY_LEVEL=FIPS | 6 |
| HSM / Resident Negative | `hsm/resident_rsa2048_sign_dsa_rejected` | Creates an RSA-2048 keypair on the HSM then attempts to sign using DSAWithSHA256. | 6 |
| HSM / Resident Negative | `hsm/resident_rsa2048_sign_ecdsa_rejected` | Creates an RSA-2048 keypair on the HSM then attempts to sign using ECDSAWithSHA256. | 6 |
| HSM / Resident Sign | `hsm/resident_rsa2048_sign_pkcs1v15` | Creates an RSA-2048 keypair on the HSM and signs with raw PKCS#1 v1.5 | 6 |
| HSM / Resident Sign | `hsm/resident_rsa2048_sign_sha1` | Creates an RSA-2048 keypair on the HSM and signs with SHA1WithRSA (CKM_SHA1_RSA_PKCS). | 6 |
| HSM / Resident Sign | `hsm/resident_rsa2048_sign_sha1_fips_simulator` | Counterpart of resident_rsa2048_sign_sha1 for the Idemia simulator in SECURITY_LEVEL=FIPS | 6 |
| HSM / Resident Sign | `hsm/resident_rsa2048_sign_sha256` | Creates an RSA-2048 keypair on the HSM and signs with SHA256WithRSA (CKM_SHA256_RSA_PKCS). | 6 |
| HSM / Resident Sign | `hsm/resident_rsa2048_sign_sha384` | Creates an RSA-2048 keypair on the HSM and signs with SHA384WithRSA (CKM_SHA384_RSA_PKCS). | 6 |
| HSM / Resident Sign | `hsm/resident_rsa2048_sign_sha512` | Creates an RSA-2048 keypair on the HSM and signs with SHA512WithRSA (CKM_SHA512_RSA_PKCS). | 6 |
| HSM / Resident Sign | `hsm/resident_rsa4096_create_sign` | Creates an RSA-4096 keypair directly on the HSM via CreateKeyPair. | 6 |
| HSM / Resident Negative | `hsm/resident_validity_dates_rejected` | On an HSM that cannot store CKA_START_DATE / CKA_END_DATE (SoftHSM2 and the other models listed in requires_hsm_models) an HSM key is always Active, so an Activation or Deactivation Date set on it (Deactivation Date: Feature_Not_Supported; Activation Date: Wrong_Key_Lifecycle_State), or a Deactivation Date requested at creation (Feature_Not_Supported), is refused instead of being accepted and never enforced. Tokens that store dates enforce them: that is covered by the fake-HSM tests and the real-HSM rotation tests. | 6 |
| HSM / Negative | `hsm/wrong_prefix` | Attempts to encrypt using a key ID with an invalid HSM slot prefix (hsm::99::nonexistent). | 1 |
| **Integrations** | | | |
| Integrations | `fips/integrations/db2_luw` | Simulates IBM Db2 LUW 11.1+ native encryption KMIP 1.1 protocol: Create named AES-256 Database Encryption Master Key (DEMK) → Activate → Get → Revoke → Destroy. | 5 |
| Integrations | `fips/integrations/dell_data_domain` | Derived from Dell PowerProtect DD / Data Domain (DDOS 7.x/8.x) documentation; NOT a production wire capture. Models `filesys encryption key-manager set ... server-type gklm|dsm`: DD authenticates with mTLS, sends a KMIP Username credential (kmip-user, no password), and creates its own AES-256 keys tagged with Application Specific Information (namespace DD_DARE_KEYS, data = key-class). Sequence: DiscoverVersions → Query → Create (with ASI) → Activate → Locate by ASI → Get → GetAttributes (State + ASI round trip) → Create + Activate rotated key → Revoke old (Superseded → Deactivated) → Locate → GetAttributes → Revoke rotated (KeyCompromise → Compromised) → GetAttributes → admin cleanup Destroy. DD itself never sends Destroy (Dell FAQ); the Destroy steps are test cleanup. KMIP protocol 1.2 is an assumption: Dell does not publish the client version. | 16 |
| Integrations | `fips/integrations/dell_san_ktp` | Derived from Dell KTP log excerpts and D@RE white papers; NOT a production wire capture. It does NOT prove acceptance by KTP's vendor allow-list: KTP compares the Query Vendor Identification (Eviden KMS answers "cosmian") against Dell's list and refuses unknown vendors, so Dell E-Lab qualification is still required. Models the array KEK ("ignition key") push and boot-time fetch, and PowerMax per-drive DEKs: Query (server information) → Register AES-256 KEK → Activate → Locate by Name → Get (byte-identical key material) → Create DEK → Activate → Get → Revoke (CessationOfOperation) → Destroy (drive replaced) → Revoke + Destroy KEK. Every request carries Username and Password credentials, as KTP always sends both. KMIP protocol 1.2 is an assumption: Dell does not publish the client version. | 12 |
| Integrations | `fips/integrations/fortigate` | Simulates FortiOS KMIP 1.0 batched key lookup: Register named AES-128 and HMAC-SHA1 keys → Activate → Batched Locate×4 with UsernamePassword Authentication → Revoke → Destroy. Matches real FortiOS TRACES_40F_1.txt traces (BatchCount=4, BatchOrderOption=true, MaximumItems=1 per Locate, KMIP 1.0 TemplateAttribute). | 17 |
| Integrations | `fips/integrations/fortigate_credential_type` | Non-regression for GitHub issue #824 (FortiOS 7.6.0 / FortiGate 40F support). FortiGate sends CredentialType as a raw numeric enumeration (0x00000001) rather than the symbolic name "UsernameAndPassword". The server previously failed with "missing field `CredentialType`" because the Authentication/Credential structure was not being deserialized correctly. This test sends a KMIP 1.0 Locate request with Authentication containing the numeric CredentialType value and verifies the server processes it successfully. | 5 |
| Integrations | `fips/integrations/fortigate_locate_filter` | Non-regression for GitHub issue #824 comment (FortiOS 7.6 / FortiGate 40F). FortiGate sends KMIP 1.0 Locate requests filtered on the Name attribute to resolve IPsec keys (ENC and AUTH, both directions). The bug caused the server to return the same UniqueIdentifier for all Locate requests regardless of the requested NameValue. This test creates two keys with different names matching the FortiGate naming pattern, locates each by name using KMIP 1.0 TemplateAttribute, and verifies each Locate returns the correct (distinct) key. | 10 |
| Integrations | `fips/integrations/fortigate_locate_get` | Simulates the real FortiOS KMIP 1.0 IPsec key retrieval flow observed in production traces (assii4.txt): Register named AES-128 (ENC) and HMAC-SHA1-160 (AUTH) symmetric keys from the same tunnel pair (FORTIGATE1-FORTIGATE2) → Activate → Batched Locate×2 with UsernamePassword Authentication → Batched Get×2 to retrieve full key material → Revoke → Destroy. Covers the two-phase lookup pattern: first Locate by name to resolve UIDs, then Get by UID to retrieve raw key blocks (FortiOS 7.6 / FortiGate 40F). Key material extracted from assii4.txt production traces. | 10 |
| Integrations | `fips/integrations/fortigate_locate_many_similar_names` | Non-regression for strict name filtering under FortiGate IPsec key patterns. Creates 8 keys with names that share a very long common prefix and differ only in the last few characters (ENC/AUTH, algorithm, key length, tunnel direction). Locates each individually with MaximumItems=1 and verifies that ONLY the exact-match key is returned — proving no aggregation or truncation occurs. assert_count=1 combined with assert_any_field proves exactly one result was returned and it matches the expected key. | 40 |
| Integrations | `fips/integrations/fortigate_locate_multi_tunnel` | Non-regression verifying that keys from different IPsec tunnels are strictly isolated during Locate. Creates 6 keys across 3 tunnel configurations (alpha forward, beta forward, alpha reverse) and verifies each Locate returns only the key for its specific tunnel — no cross-tunnel contamination. Tests that: (1) different tunnel names (alpha vs beta) don't interfere, (2) same tunnel name in different direction (fw1-fw2 vs fw2-fw1) stays isolated, (3) same direction but different type (ENC vs AUTH) returns the correct type. | 30 |
| Integrations | `fips/integrations/fortigate_locate_no_match` | Non-regression proving the server uses EXACT name matching (not substring, prefix, or LIKE). Registers two keys with FortiGate naming patterns, then attempts Locate with: (1) a substring of an existing name, (2) a superstring of an existing name, (3) a completely non-existent name. All three must return success with zero UniqueIdentifiers — proving no partial/fuzzy matching occurs. | 11 |
| Integrations | `fips/integrations/ibm_ts4300` | Replays the IBM TS4300 tape library KMIP 2.0 binary connection check (DiscoverVersions → Query incl. Query RNGs); guards #1641 (RNGParameters tag serialization). | 2 |
| Integrations | `fips/integrations/kmip_1_3_asymmetric` | Tests KMIP 1.3 binary wire format with an RSA key pair lifecycle: CreateKeyPair (RSA-2048, Sign/Verify) → Get (public) → Get (private) → Destroy private → Destroy public. KMIP 1.3 is processed identically to 1.4 (no special tweaks unlike 1.0/1.1/1.2). | 5 |
| Integrations | `fips/integrations/kmip_1_3_symmetric` | Tests KMIP 1.3 binary wire format with a full symmetric key lifecycle: Create AES-256 key → Activate → Get → Locate (by name) → Revoke → Destroy. KMIP 1.3 is processed identically to 1.4 (no special tweaks unlike 1.0/1.1/1.2). | 6 |
| Integrations | `fips/integrations/kmip_3_0_asymmetric` | Creates EC P-256 key pair, signs, and verifies using KMIP 3.0 binary wire format | 7 |
| Integrations | `fips/integrations/kmip_3_0_discover_versions` | Queries supported KMIP protocol versions using KMIP 3.0 binary wire format | 1 |
| Integrations | `fips/integrations/kmip_3_0_hash` | Computes SHA-256 hash using KMIP 3.0 binary wire format | 1 |
| Integrations | `fips/integrations/kmip_3_0_locate_get` | Creates a symmetric key, locates it by attributes, and retrieves it using KMIP 3.0 JSON wire format | 4 |
| Integrations | `fips/integrations/kmip_3_0_mac` | Creates HMAC-SHA256 key, computes MAC, and verifies it using KMIP 3.0 binary wire format | 6 |
| Integrations | `fips/integrations/kmip_3_0_query` | Queries server operations and objects using KMIP 3.0 JSON wire format | 1 |
| Integrations | `fips/integrations/kmip_3_0_symmetric` | Creates AES-256 key, encrypts, decrypts, and destroys using KMIP 3.0 binary wire format | 6 |
| Integrations | `fips/integrations/kmipkit_register_ec_keeps_algorithm` | Replays the KMIPKit report D34 (#1934, KMIP 2.1 §4.13), seen over KMIP 2.1 binary TTLV: Register a P-256 private key in PKCS#8 with Cryptographic Algorithm EC in its Key Block and Usage Mask Sign, then Get Attributes (Cryptographic Algorithm) returns EC, not ECDH. The matching SPKI public key registered with ECDSA in its Key Block reads back as ECDSA, and Get of the private key (the "transfer" read-back) returns EC. Both Pre-Active keys are then destroyed. The key material is a fixed test-only P-256 key. | 7 |
| Integrations | `fips/integrations/mysql` | Simulates MySQL Enterprise Transparent Data Encryption (TDE) KMIP 1.1 protocol: Create AES-256 key → Activate → Get → Revoke → Destroy. | 5 |
| Integrations | `fips/integrations/percona` | Simulates the Percona PostgreSQL TDE KMIP 1.4 protocol: Register (AES-128 symmetric key) → Locate (by ObjectType + Name) → Get. Mirrors crate/server/src/tests/ttlv_tests/integrations/postgres.rs exactly. | 5 |
| Integrations | `fips/integrations/sybase_ase` | Simulates SAP Sybase ASE 16.x Transparent Data Encryption (TDE) KMIP 1.1 protocol: Create named AES-256 master key → Activate → Get → Revoke → Destroy. | 5 |
| Integrations | `fips/integrations/synology_dsm` | Replays the exact KMIP 1.2 operation sequence observed from Synology DSM 7.x during encrypted volume creation: Query ×4 → Locate (empty) → Register (SecretData/Password with OperationPolicyName) → ModifyAttribute (rename to volume UUID) → Locate (find) → Activate → GetAttributeList → GetAttributes → Get → Revoke → Destroy. Mirrors crate/server/src/tests/ttlv_tests/integrations/synology_dsm.rs exactly. | 14 |
| Integrations | `fips/integrations/vast_data` | Replays the exact KMIP 1.4 operation sequence observed in VAST Data production logs (June 2026): DiscoverVersions → Create AES-256 (with OperationPolicyName) → AddAttribute (Name) → AddAttribute (ObjectGroup) → AddAttribute (OperationPolicyName) → Activate → Locate by name → Get (plaintext) → GetAttributes (State + ActivationDate) → ReKey → Locate (find rotated key) → Get (new key material) → GetAttributes (verify Active + OperationPolicyName preserved after rotation) → Revoke old → Destroy old → Revoke new → Destroy new. VAST uses HTTP POST to /kmip with KMIP 1.4 binary TTLV and mTLS authentication. Covers the ReKey bug fix (issue #845): VAST sends ReKey and expects a new UUID returned. Covers the OperationPolicyName persistence fix: OPN must survive AddAttribute and ReKey. | 17 |
| Integrations | `fips/integrations/vast_data_5_6` | Replays the KMIP 1.4 binary sequence of VAST Data 5.6.0.2 (December 2026) and asserts Get Key Values never embed Random Number Generator (PyKMIP-based client). DiscoverVersions → 2 x (Create AES-256 with Name → AddAttribute x-VAST-CRN / x-VAST-Version / x-VAST-Encryption-Group-GUID → Activate) → Locate(MaximumItems=1, Name) + Get for each key → GetAttributes → Revoke/Destroy. Names are unique to this vector. | 20 |
| Integrations | `fips/integrations/veeam` | Replays the KMIP 1.4 operation sequence from Veeam Backup & Replication: CreateKeyPair (RSA-2048, Sign/Verify) → Get (public key) → Get (private key) → Destroy private → Destroy public. Mirrors crate/server/src/tests/ttlv_tests/integrations/veeam.rs exactly. | 5 |
| Integrations | `fips/integrations/vmware_vcenter` | Simulates the VMware vCenter KMIP 1.1 protocol for VM encryption key management: DiscoverVersions → Query → Create (AES-256) → GetAttributes → AddAttribute (x-Product_Version, x-Vendor, x-Product) → GetAttributes → Get. Mirrors crate/server/src/tests/ttlv_tests/integrations/vmware.rs exactly. | 9 |
| Integrations | `non-fips/integrations/edb_tde_key_rotation` | Simulates EDB Postgres TDE master key rotation: | 12 |
| Integrations | `non-fips/integrations/edb_tde_pykmip_variant` | Simulates the EDB Postgres TDE workflow using the pykmip variant: | 6 |
| Integrations | `non-fips/integrations/edb_tde_thales_variant` | Simulates the EDB Postgres TDE workflow using AES-256-CBC KMIP Encrypt/Decrypt: | 6 |
| Integrations | `non-fips/integrations/mongodb` | Simulates MongoDB Queryable Encryption KMIP 1.0 key management: Create AES-256 → Locate → Get → Destroy. Mirrors crate/server/src/tests/ttlv_tests/get_1_0.rs (Percona Server for MongoDB KMIP 1.0). | 4 |
| Integrations | `non-fips/integrations/pykmip` | Simulates the PyKMIP client KMIP 1.2 protocol sequence: DiscoverVersions → Create (AES-256) → CreateKeyPair (RSA-2048) → GetAttributes → Locate → Activate → Revoke → Destroy (symmetric + RSA pair). | 11 |
| **TLS Transport** | | | |
| TLS | `tls/mtls` | Verifies the KMS can be reached over HTTPS with mutual TLS (client certificate required) | 3 |
| TLS | `tls/server_tls` | Verifies the KMS can be reached over HTTPS with server-TLS only (self-signed cert, no mTLS) | 3 |
| **OPA Policy Engine** | | | |
| OPA | `opa/mode_disabled` | OPA not configured; KMS legacy permission logic applies. Creates an AES key, retrieves it, and destroys it. | 3 |
| OPA | `opa/mode_enforcing_allowed` | OPA enforcing mode; JWT with CryptoOfficer role from auth server; Create then Get allowed by is_owner=true (OPA + KMS both pass). | 3 |
| OPA | `opa/mode_enforcing_auditor_create_denied` | OPA enforcing mode. A user holding the `Auditor` role attempts to create a | 1 |
| OPA | `opa/mode_enforcing_co_get_attributes_allowed` | OPA enforcing mode. A `CryptoOfficer` in realm `kms-opa-test` (the default owner / JWT | 3 |
| OPA | `opa/mode_enforcing_denied` | OPA enforcing mode; owner (mTLS cert) creates AES key; ungranted user (different cert, no roles) is denied Get. | 3 |
| OPA | `opa/mode_enforcing_empty_roles_denied` | OPA enforcing mode. A bearer token with an empty `roles` claim (and no domain) | 1 |
| OPA | `opa/mode_enforcing_native_co_cert_allowed` | OPA enforcing mode. A client authenticated via mTLS (cert CN = <owner.client@acme.com>) | 2 |
| OPA | `opa/mode_enforcing_unknown_role_denied` | OPA enforcing mode. A bearer token carrying an unrecognised role `Hacker` | 1 |
| OPA | `opa/mode_enforcing_wrong_domain` | OPA enforcing (dual-gate) mode — multi-tenant isolation. | 3 |
| OPA | `opa/mode_exclusive_allowed` | OPA exclusive mode; JWT with CryptoOfficer role from auth server; Create then Get allowed by is_owner=true. | 3 |
| OPA | `opa/mode_exclusive_auditor_destroy_denied` | OPA exclusive mode. The CryptoOfficer (default JWT client, owner) creates an AES key. | 3 |
| OPA | `opa/mode_exclusive_auditor_get_attributes_allowed` | OPA exclusive mode. The CryptoOfficer (default JWT client, owner) creates an AES key. | 3 |
| OPA | `opa/mode_exclusive_auditor_wrong_domain` | OPA exclusive mode — multi-tenant isolation. | 3 |
| OPA | `opa/mode_exclusive_denied` | OPA exclusive mode; owner (mTLS cert) creates AES key; ungranted user (different cert, no roles) is denied Get. | 3 |
| OPA | `opa/mode_exclusive_domain_admin_wrong_domain` | OPA exclusive mode. The CryptoOfficer from realm `kms-opa-test` (default JWT client, | 3 |
| OPA | `opa/mode_exclusive_native_co_cert_denied` | OPA exclusive mode. A client authenticated via mTLS (cert CN = <owner.client@acme.com>) | 1 |
| OPA | `opa/mode_exclusive_other_domain_allowed` | OPA exclusive mode. A CryptoOfficer from realm `kms-opa-other` (domain=kms-opa-other) | 3 |
| OPA | `opa/mode_exclusive_super_admin_cross_domain` | OPA exclusive mode — SuperAdmin cross-domain positive test. | 3 |
| OPA | `opa/mode_exclusive_user_encrypt_allowed` | OPA exclusive mode. The CryptoOfficer (default JWT client, owner) creates an AES key in | 3 |
| OPA | `opa/mode_exclusive_user_role_denied` | OPA exclusive mode. The CryptoOfficer (default JWT client, owner) creates an AES key. | 3 |
| OPA | `opa/mode_exclusive_user_wrong_domain` | OPA exclusive mode — multi-tenant isolation. | 3 |
| OPA | `opa/mode_exclusive_wrong_domain` | OPA exclusive mode. The CryptoOfficer from realm `kms-opa-test` (default JWT client, | 3 |
| **Negative** | | | |
| Negative / Activate | `negative/activate/item_not_found` | Tests that Activate expects Object_Not_Found | 1 |
| Negative / Activate | `negative/activate/wrong_key_lifecycle_state` | Tests that Activate expects Wrong_Key_Lifecycle_State | 3 |
| Negative / AddAttribute | `negative/add_attribute/item_not_found` | Tests that Add Attribute expects Object_Not_Found | 1 |
| Negative / AddAttribute | `negative/add_attribute/read_only_attribute` | Tests that Add Attribute expects Read_Only_Attribute | 2 |
| Negative / Certify | `negative/certify/client_attribute_validation` | Non-regression for #1784: Certify validates the client attributes with the same check as Create, | 6 |
| Negative / Certify | `negative/certify/csr_without_issuer` | Without `[kmip] certify_default_ca_uid`, a Certify of a PKCS#10 request that names no issuer (no CertificateLink, no PrivateKeyLink) is refused with Feature_Not_Supported, and the message names the setting. | 1 |
| Negative / Certify | `negative/certify/invalid_object_type` | Tests that Certify expects Invalid_Object_Type | 2 |
| Negative / Certify | `negative/certify/item_not_found` | Tests that Certify expects Item_Not_Found | 1 |
| Negative / Certify | `negative/certify/policy_oid_two_arcs` | A certificatePolicies extension whose policy OID has fewer than 3 arcs is refused instead of | 3 |
| Negative / Protocol | `negative/chacha20_invalid_iv_length_at_creation` | Create, Register, Import and ReKey refuse a ChaCha20 key whose IV Length is not 64 or 96 bits with Invalid_Attribute_Value (every Encrypt would fail and the IV Length is fixed at creation); a key with IV Length 96 is accepted | 5 |
| Negative / Protocol | `negative/chacha20_nonce_mode_mismatch` | A 12-byte ChaCha20 nonce whose first 4 bytes are zero is refused on a key without IV Length 96 (it would replay the 8-byte-nonce keystream), and a 12-byte nonce is refused on a key pinned to IV Length 64; both with Invalid_Field; changing the IV Length of a ChaCha20 key with SetAttribute is refused with Invalid_Attribute_Value | 5 |
| Negative / Check | `negative/check/item_not_found` | Tests that Check expects Object_Not_Found | 1 |
| Negative / Create | `negative/create/feature_not_supported` | Tests that Create rejects an unsupported algorithm (Blowfish) with Feature_Not_Supported, listed in the KMIP 2.1 Create error table | 1 |
| Negative / Create | `negative/create/invalid_attribute` | Tests that Create rejects an attribute that does not apply to the requested object type (Cryptographic Domain Parameters on a Symmetric Key, KMIP 2.1 §4.14) with Invalid_Attribute | 1 |
| Negative / Create | `negative/create/invalid_attribute_value` | Tests that Create expects Invalid_Attribute_Value | 1 |
| Negative / Create | `negative/create/invalid_message` | Tests that Create expects Invalid_Message | 1 |
| Negative / Create | `negative/create/non_fips_symmetric_in_fips` | Tests that a FIPS build refuses to create Camellia, ARIA and SM4 symmetric keys with Feature_Not_Supported | 3 |
| Negative / Create | `negative/create/sm4_invalid_length` | Tests that Create rejects an SM4 key of 256 bits (SM4 keys are 128 bits) with Invalid_Attribute_Value (non-FIPS) | 1 |
| Negative / CreateKeyPair | `negative/create_key_pair/dh_invalid_length` | Tests that Create Key Pair rejects a 1024-bit DH key pair (the server offers the 2048, 3072 and 4096-bit RFC 3526 MODP groups) with Invalid_Attribute_Value (non-FIPS) | 1 |
| Negative / CreateKeyPair | `negative/create_key_pair/hss_lms_software_key_rejected` | HSS/LMS private keys are stateful (NIST SP 800-208): the KMS creates them only in an HSM with CKM_HSS (hsm:: private key id). A software CreateKeyPair, or any in a FIPS build, fails with Feature_Not_Supported | 1 |
| Negative / CreateKeyPair | `negative/create_key_pair/invalid_attribute` | Tests that Create Key Pair rejects different Cryptographic Algorithms for the private and public key (KMIP 2.1 Table 191) with Invalid_Attribute | 1 |
| Negative / CreateKeyPair | `negative/create_key_pair/invalid_attribute_value` | Tests that Create Key Pair rejects an RSA Cryptographic Length of 0 with Invalid_Attribute_Value (KMIP 2.1 Table 192) | 1 |
| Negative / CreateKeyPair | `negative/create_key_pair/invalid_field` | Tests that Create Key Pair rejects a request without a Cryptographic Algorithm with Invalid_Field (KMIP 2.1 Table 192) | 1 |
| Negative / CreateKeyPair | `negative/create_key_pair/non_fips_algorithms_in_fips` | Tests that a FIPS build refuses to create DSA, DH and EC brainpoolP256r1 key pairs with Feature_Not_Supported | 3 |
| Negative / Protocol | `negative/create_split_key_item_not_found` | A CreateSplitKey request for a Unique Identifier that does not exist fails with Item_Not_Found (KMIP 2.1 Table 195) | 1 |
| Negative / Protocol | `negative/create_split_key_no_unique_identifier` | A CreateSplitKey request without a Unique Identifier asks the server to generate the key to split; without a Cryptographic Algorithm attribute it fails with Invalid_Field (KMIP 2.1 §6.1.12) | 1 |
| Negative / Protocol | `negative/create_split_key_object_type_mismatch` | A CreateSplitKey request whose Object Type is neither Split Key nor the type of the key to split fails with Invalid_Object_Type (KMIP 2.1 Table 195) | 2 |
| Negative / Protocol | `negative/create_split_key_parts_less_than_threshold` | A CreateSplitKey request where split_key_parts < split_key_threshold must be rejected. | 3 |
| Negative / Protocol | `negative/create_split_key_threshold_too_low` | A CreateSplitKey request with split_key_threshold = 1 must be rejected by the server. | 3 |
| Negative / CryptoParams | `negative/crypto_params/create_chacha20_fips` | A FIPS build refuses to create ChaCha20-Poly1305 and pure ChaCha20 symmetric keys (not FIPS-approved) instead of creating keys that could never be used | 2 |
| Negative / CryptoParams | `negative/crypto_params/decrypt_wrong_mode` | Tests that decryption fails when using CBC mode to decrypt data that was encrypted with GCM | 3 |
| Negative / CryptoParams | `negative/crypto_params/encrypt_aes_ccm_invalid_parameters` | AES-CCM only takes a 96-bit nonce and a 128-bit tag, AES-CTR only a 16-byte initial counter block and no tag: Tag Length 12 on CCM, a 13-byte CCM nonce, a 12-byte CTR IV and a Tag Length on CTR are refused | 5 |
| Negative / CryptoParams | `negative/crypto_params/encrypt_aes_ctr_cfb_ofb_ccm_fips` | The four modes are non-FIPS only: in a FIPS build each Encrypt and Decrypt fails with Unsupported_Cryptographic_Parameters | 9 |
| Negative / CryptoParams | `negative/crypto_params/encrypt_chacha20_with_aes_key` | Encrypt and Decrypt naming pure ChaCha20 in their CryptographicParameters are refused on an AES-256 key: pure ChaCha20 runs only under a ChaCha20 key (key-usage separation, and the IV Length lock only covers ChaCha20 keys) | 3 |
| Negative / CryptoParams | `negative/crypto_params/encrypt_chacha20_with_gcm_mode` | Documents that ChaCha20Poly1305 key with BlockCipherMode GCM succeeds — server routes to AES-256-GCM since GCM mode overrides the key's algorithm | 2 |
| Negative / CryptoParams | `negative/crypto_params/encrypt_gcm_caller_iv_fips` | A FIPS build generates every AES-GCM IV inside the FIPS module (SP 800-38D 9.1, FIPS 140-3 IG C.H) and refuses an IV supplied by the caller | 2 |
| Negative / CryptoParams | `negative/crypto_params/encrypt_gcm_invalid_tag_length` | Tests that AES-GCM encryption fails with an invalid authentication tag length | 2 |
| Negative / CryptoParams | `negative/crypto_params/encrypt_gcm_tag_length_12_fips` | A FIPS build seals AES-GCM with the full 16-byte tag only (SP 800-38D 5.2.1.2) | 2 |
| Negative / CryptoParams | `negative/crypto_params/encrypt_hmac_key_with_aes` | An HMAC-SHA256 key created with the Encrypt and Decrypt usage mask is still bound to HMAC: Encrypt and Decrypt naming AES-GCM are refused with Bad_Cryptographic_Parameters instead of running AES under the HMAC key (#1887, key separation) | 3 |
| Negative / CryptoParams | `negative/crypto_params/encrypt_mode_algo_mismatch` | An Encrypt naming AES in its CryptographicParameters is refused on a ChaCha20-Poly1305 key with Bad_Cryptographic_Parameters: a symmetric key is bound to its own Cryptographic Algorithm (#1887) | 2 |
| Negative / CryptoParams | `negative/crypto_params/encrypt_unsupported_mode` | Tests that AES encryption fails with an unsupported BlockCipherMode | 2 |
| Negative / CryptoParams | `negative/crypto_params/encrypt_unsupported_padding` | Documents that AES-GCM encryption ignores unsupported PaddingMethod (GCM handles padding internally) | 2 |
| Negative / CryptoParams | `negative/crypto_params/hash_unsupported_algo` | Tests that hashing fails when using an unsupported algorithm (MD5) | 1 |
| Negative / CryptoParams | `negative/crypto_params/mac_unsupported_algo` | Tests that MAC computation fails when using an unsupported hashing algorithm (MD5) | 2 |
| Negative / CryptoParams | `negative/crypto_params/sign_invalid_hash` | Tests that RSA-PSS signing with MD5 is refused with Unsupported_Cryptographic_Parameters instead of silently signing with SHA-256 | 2 |
| Negative / CryptoParams | `negative/crypto_params/sign_rsa_with_ecdsa_algo` | Tests that signing an RSA key with ECDSA digital signature algorithm fails | 2 |
| Negative / Decrypt | `negative/decrypt/decrypt_aes_ccm_tampered_tag` | Decrypting the AES-256-CCM KAT (Wycheproof tcId 168) with the last tag bit flipped fails with Cryptographic_Failure; a 12-byte tag fails with Invalid_Field (only 128-bit CCM tags are accepted) | 3 |
| Negative / Decrypt | `negative/decrypt/decrypt_aes_ctr_counter_length` | With the AES-256-CTR KAT key (NIST SP 800-38A F.5), single-part, bulk and multi-part (CBC) Decrypt and bulk Encrypt carrying Counter Length, Initial Counter Value, Fixed Field Length or Invocation Field Length fail with Unsupported_Cryptographic_Parameters: the server implements none of them and must not ignore them. A key that stores one of them in its Cryptographic Parameters is refused on Encrypt, but still decrypts (Decrypt checks only the request). ECB takes no IV, so it accepts them | 12 |
| Negative / Decrypt | `negative/decrypt/decrypt_corrupted_ciphertext` | Tests that AES-GCM decryption fails when ciphertext and tag are fabricated | 2 |
| Negative / Decrypt | `negative/decrypt/decrypt_empty_tag_gcm` | Tests that AES-GCM decryption fails when AuthenticatedEncryptionTag is missing | 3 |
| Negative / Decrypt | `negative/decrypt/decrypt_hsm_bound_key` | Tests that a key marked hsm-bound and wrapped under an HSM key is never unwrapped by the KMS: Decrypt is refused (it can only be unwrapped inside an HSM) | 2 |
| Negative / Decrypt | `negative/decrypt/decrypt_missing_iv_cbc` | When IVCounterNonce is absent from a CBC Decrypt request the KMS must return | 2 |
| Negative / Decrypt | `negative/decrypt/decrypt_ml_kem_truncated_ciphertext` | Decapsulating a 32-byte ciphertext with an ML-KEM-768 private key fails with Cryptographic_Failure; the same key then encapsulates and decapsulates normally | 4 |
| Negative / Decrypt | `negative/decrypt/decrypt_tag_on_unauthenticated_mode` | With the AES-256-CTR KAT key (NIST SP 800-38A F.5), a Decrypt that carries a non-empty Authenticated Encryption Tag fails with Invalid_Field instead of ignoring it, since AES-CTR has no tag; an empty tag is accepted and returns the plaintext | 3 |
| Negative / Decrypt | `negative/decrypt/decrypt_truncated_ciphertext` | Tests that AES-GCM decryption fails when ciphertext is too short (1 byte) | 2 |
| Negative / Decrypt | `negative/decrypt/decrypt_wrong_key` | Tests that AES-GCM decryption fails when using a different key than the one used for encryption | 4 |
| Negative / Decrypt | `negative/decrypt/invalid_message` | Tests that Decrypt expects Invalid_Message | 1 |
| Negative / Decrypt | `negative/decrypt/wrong_key_lifecycle_state` | Tests that Decrypt expects Wrong_Key_Lifecycle_State | 2 |
| Negative / DeleteAttribute | `negative/delete_attribute/item_not_found` | Tests that Delete Attribute expects Object_Not_Found | 1 |
| Negative / DeriveKey | `negative/derive_key/derive_key_dh_without_derive_key_usage` | A DH private key created with its default KeyAgreement usage mask cannot derive: Asymmetric_Key derivation requires DeriveKey and KeyAgreement on the private key, as for X25519 | 2 |
| Negative / DeriveKey | `negative/derive_key/derive_key_negative_iterations` | Tests that PBKDF2 key derivation fails when IterationCount is negative | 2 |
| Negative / DeriveKey | `negative/derive_key/derive_key_nist800_108_salt` | Tests that DeriveKey with a software NIST SP 800-108 method refuses a Salt (the method takes only the Derivation Data and, in feedback mode, an IV) with Invalid_Field | 2 |
| Negative / DeriveKey | `negative/derive_key/derive_key_nist800_108c_database_key` | Tests that DeriveKey with the NIST800-108-C method and a distribution KEK (wrapping_key_id vendor attribute) is refused for a base key stored in the database: the wrapped distribution only runs inside an HSM (a database key derives in software only without wrapping_key_id) | 2 |
| Negative / DeriveKey | `negative/derive_key/derive_key_no_usage_mask` | Tests that DeriveKey refuses a base key whose Cryptographic Usage Mask lacks Derive Key with Incompatible_Cryptographic_Usage_Mask (KMIP 2.1 Table 207) | 2 |
| Negative / DeriveKey | `negative/derive_key/derive_key_pbkdf2_no_salt` | Tests that PBKDF2 key derivation fails when Salt is not provided | 2 |
| Negative / DeriveKey | `negative/derive_key/derive_key_preactive_base` | Tests that DeriveKey refuses a Pre-Active base key with Wrong_Key_Lifecycle_State (KMIP 2.1 Table 207) | 2 |
| Negative / DeriveKey | `negative/derive_key/derive_key_unsupported_method` | Tests that a FIPS build rejects NIST800_108DPI, a Derivation Method it does not support (not a FIPS provider service), with Feature_Not_Supported (KMIP 2.1 Table 207); non-FIPS builds support every Derivation Method | 2 |
| Negative / Destroy | `negative/destroy/item_not_found` | Tests that Destroy expects Object_Not_Found | 1 |
| Negative / Destroy | `negative/destroy/wrong_key_lifecycle_state` | Tests that Destroy expects Wrong_Key_Lifecycle_State | 3 |
| Negative / Protocol | `negative/destroy_then_encrypt` | Tests that encrypt fails when the key has been destroyed | 5 |
| Negative / Protocol | `negative/duplicate_tags_encrypt` | Creates two AES-256 keys with the same tag ["dup-test-enc"], then attempts | 7 |
| Negative / Protocol | `negative/empty_data_encrypt` | Tests that GCM encryption with empty data succeeds (GCM allows empty plaintext) | 2 |
| Negative / Protocol | `negative/empty_request` | Tests that the server handles an empty JSON body gracefully | 1 |
| Negative / Encrypt | `negative/encrypt/bad_cryptographic_parameters` | Tests that Encrypt expects Bad_Cryptographic_Parameters | 3 |
| Negative / Encrypt | `negative/encrypt/incompatible_cryptographic_usage_mask` | Tests that Encrypt expects Incompatible_Cryptographic_Usage_Mask | 3 |
| Negative / Encrypt | `negative/encrypt/invalid_field` | Tests that Encrypt rejects an unsupported field value (PCBC mode) with Unsupported_Cryptographic_Parameters, listed in the KMIP 2.1 Encrypt error table | 3 |
| Negative / Encrypt | `negative/encrypt/invalid_message` | Tests that Encrypt expects Invalid_Message | 1 |
| Negative / Encrypt | `negative/encrypt/invalid_object_type` | Tests that Encrypt expects Invalid_Object_Type | 3 |
| Negative / Encrypt | `negative/encrypt/multi_part_aes_ctr_not_supported` | AES-CTR is single-part only: an Encrypt with Init Indicator fails with Feature_Not_Supported | 2 |
| Negative / Encrypt | `negative/encrypt/unsupported_cryptographic_parameters` | Tests that Encrypt expects Unsupported_Cryptographic_Parameters | 3 |
| Negative / Encrypt | `negative/encrypt/wrong_key_lifecycle_state` | Tests that Encrypt expects Wrong_Key_Lifecycle_State | 2 |
| Negative / Protocol | `negative/encrypt_rsa_with_aes_params` | KMIP 2.1 §6.1.17: RSA Encrypt with CryptographicAlgorithm AES is Unsupported_Cryptographic_Parameters, not General_Failure (#1686, KMIPKit item 18) | 2 |
| Negative / Export | `negative/export/item_not_found` | Tests that Export expects Object_Not_Found | 1 |
| Negative / Export | `negative/export/key_format_type_not_supported` | Tests that Export expects Key_Format_Type_Not_Supported | 2 |
| Negative / Export | `negative/export/tsa_private_key_reserved` | With tsp_enabled, the private key named by tsp_signing_key_uid never leaves the KMS: Export, Get and Sign are refused. Its public key and other private keys stay exportable. | 7 |
| Negative / Get | `negative/get/item_not_found` | Tests that Get expects Object_Not_Found | 1 |
| Negative / Get | `negative/get/key_format_type_not_supported` | Tests that Get expects Key_Format_Type_Not_Supported | 2 |
| Negative / GetAttributeList | `negative/get_attribute_list/item_not_found` | Tests that Get Attribute List expects Object_Not_Found | 1 |
| Negative / GetAttributes | `negative/get_attributes/item_not_found` | Tests that Get Attributes expects Object_Not_Found | 1 |
| Negative / Protocol | `negative/get_wrap_mac_sign` | KMIP 2.1 §11.62: only the Encrypt Wrapping Method is supported; MAC/sign is refused with Feature_Not_Supported (not Key_Wrap_Type_Not_Supported, which is about Key Wrap Type), while Encrypt with the same KEK succeeds (#1686, KMIPKit item 21g) | 4 |
| Negative / Hash | `negative/hash/hash_missing_algorithm` | Tests that Hash operation fails when CryptographicParameters has no HashingAlgorithm | 1 |
| Negative / Hash | `negative/hash/hash_unknown_correlation_value` | KMIP 2.1 §6.1.24.1: a Correlation Value the server never issued returns Invalid_Correlation_Value | 1 |
| Negative / Import | `negative/import/hss_lms_malformed_public_key` | Import refuses an HSS public key whose level count is 9 (RFC 8554 section 6 allows 1 to 8) with Invalid_Field | 1 |
| Negative / Import | `negative/import/hss_lms_private_key_rejected` | The KMS is verify-only for stateful hash-based signatures (NIST SP 800-208): Import of an HSS/LMS private key fails with Feature_Not_Supported | 1 |
| Negative / Import | `negative/import/invalid_field` | Tests that Import rejects a request whose Object Type differs from the type of the supplied object with Invalid_Field (KMIP 2.1 Table 240) | 1 |
| Negative / Import | `negative/import/invalid_message` | Tests that Import expects Invalid_Message | 1 |
| Negative / Import | `negative/import/object_already_exists` | Tests that Import of an existing Unique Identifier without Replace Existing fails with Object_Already_Exists (KMIP 2.1 Table 240) | 2 |
| Negative / Protocol | `negative/invalid_iv_length` | Tests that AES-CBC encryption fails when an IV with incorrect length (8 bytes instead of 16) is provided | 2 |
| Negative / Protocol | `negative/join_split_key_not_a_split_key` | A JoinSplitKey request referencing an object that is not a Split Key fails with Invalid_Object_Type (KMIP 2.1 Table 246) | 2 |
| Negative / Protocol | `negative/join_split_key_too_few_shares` | A JoinSplitKey request with fewer shares than the Split Key Parts of an XOR (n-of-n) split is rejected with Invalid_Field | 3 |
| Negative / Protocol | `negative/key_wrap_aes_gcm_invalid_iv_length` | KMIP 2.1 §3.3 (#1935): the IV/Counter/Nonce of an AES-GCM wrapped key must be 12 bytes. Unwrapping a registered key with an 8-byte or an empty IV, or importing one with a 16-byte IV and Key Wrap Type Not Wrapped, fails with Cryptographic_Failure. So does unwrapping a Key Value shorter than the 16-byte tag (it used to return a server error). | 8 |
| Negative / Lifecycle | `negative/lifecycle/create_hsm_key_without_hsm` | Attempts to create an AES-256 key with an HSM-prefixed UID (hsm::0::no_hsm_key) | 1 |
| Negative / Lifecycle | `negative/lifecycle/create_invalid_algorithm` | Tests that key creation fails when specifying an unsupported cryptographic algorithm | 1 |
| Negative / Lifecycle | `negative/lifecycle/create_zero_length_key` | Tests that key creation fails when CryptographicLength is set to zero | 1 |
| Negative / Lifecycle | `negative/lifecycle/deactivate_pre_active` | Tests that activating a destroyed key fails | 5 |
| Negative / Lifecycle | `negative/lifecycle/double_activate` | Tests that activating an already-active key fails | 3 |
| Negative / Lifecycle | `negative/lifecycle/encrypt_pre_active_key` | Tests that encryption fails when using a key that has not been activated (no ActivationDate) | 2 |
| Negative / Lifecycle | `negative/lifecycle/reactivate_deactivated` | Tests that activating a deactivated (revoked) key fails | 4 |
| Negative / Locate | `negative/locate/unknown_attribute` | Regression for #1680: a Locate filter on an attribute name that is not a KMIP attribute is refused with Invalid_Attribute (InvalidAttribute on /kmip, which sends the KMIP Profiles names by default). | 5 |
| Negative / Locate | `negative/locate/x509_name_structure` | Locate by an X.509 Certificate Issuer Structure returns Feature_Not_Supported. | 2 |
| Negative / MAC | `negative/mac/item_not_found` | Tests that MAC expects Item_Not_Found | 1 |
| Negative / MAC | `negative/mac/mac_verify_wrong_data` | Tests that MAC verification returns Invalid when data does not match the MAC | 3 |
| Negative / MAC | `negative/mac/mac_with_non_hmac_key` | Tests that MAC operation fails when using an AES key without proper HMAC algorithm parameters | 2 |
| Negative / MAC | `negative/mac/wrong_key_lifecycle_state` | Tests that MAC expects Wrong_Key_Lifecycle_State | 2 |
| Negative / MAC | `negative/mac_verify/item_not_found` | Tests that MAC Verify expects Item_Not_Found | 1 |
| Negative / MAC | `negative/mac_verify/wrong_key_lifecycle_state` | Tests that MAC Verify expects Wrong_Key_Lifecycle_State | 2 |
| Negative / Protocol | `negative/missing_data_decrypt` | Tests that decrypt fails when no Data field is provided | 2 |
| Negative / Protocol | `negative/missing_data_encrypt` | Tests that encrypt fails when no Data field is provided | 2 |
| Negative / Protocol | `negative/missing_uid_encrypt` | Tests that encrypt fails when no UniqueIdentifier is provided | 1 |
| Negative / ModifyAttribute | `negative/modify_attribute/item_not_found` | Tests that Modify Attribute expects Object_Not_Found | 1 |
| Negative / ModifyAttribute | `negative/modify_attribute/read_only_attribute` | Tests that Modify Attribute expects Read_Only_Attribute | 2 |
| Negative / Protocol | `negative/nonexistent_key_decrypt` | Tests that decrypt fails when referencing a key ID that does not exist | 1 |
| Negative / Protocol | `negative/nonexistent_key_encrypt` | Tests that encrypt fails when referencing a key ID that does not exist | 1 |
| Negative / Protocol | `negative/recertify_missing_uid` | Tests that ReCertify fails — ReCertify is a KMIP 1.4 operation not supported in KMIP 2.1 | 1 |
| Negative / Protocol | `negative/recertify_nonexistent` | Tests that ReCertify fails when the certificate UID does not exist in the database | 1 |
| Negative / Protocol | `negative/recertify_not_a_certificate` | Tests that ReCertify fails when given a symmetric key instead of a certificate | 4 |
| Negative / Register | `negative/register/invalid_attribute` | Tests that Register rejects an attribute that does not apply to the object type (Cryptographic Domain Parameters on a Symmetric Key, KMIP 2.1 §4.14) with Invalid_Attribute | 1 |
| Negative / Register | `negative/register/invalid_attribute_value` | Tests that Register rejects a Cryptographic Length of 0 with Invalid_Attribute_Value (KMIP 2.1 Table 294) | 1 |
| Negative / Register | `negative/register/invalid_message` | Tests that Register expects Invalid_Message | 1 |
| Negative / Protocol | `negative/rekey_keypair_non_latest` | Tests that ReKeyKeyPair on a retired (non-latest) keyset member is rejected. | 7 |
| Negative / Protocol | `negative/rekey_keypair_preactive_fails` | Creates an EC P-256 key pair without ActivationDate (enters PreActive state), then verifies that ReKeyKeyPair on a PreActive private key is rejected. Only Active keys can be rotated. | 5 |
| Negative / Protocol | `negative/rekey_offset_preactive_cannot_encrypt` | When ReKey uses Offset=86400, the new key enters PreActive state. A PreActive key must not be usable for Encrypt operations. | 6 |
| Negative / Protocol | `negative/rekey_preactive_fails` | Creates a symmetric key without ActivationDate (enters PreActive state), then verifies that ReKey on a PreActive key is rejected. Only Active keys can be rotated. | 4 |
| Negative / Revoke | `negative/revoke/item_not_found` | Tests that Revoke expects Object_Not_Found | 1 |
| Negative / Robustness | `negative/robustness/bin_bigint_length_7` | BigInteger whose length is not a multiple of 8 is rejected | 2 |
| Negative / Robustness | `negative/robustness/bin_boolean_value_2` | Boolean value other than 0 or 1 is rejected | 2 |
| Negative / Robustness | `negative/robustness/bin_depth_65` | Binary TTLV nested to depth 65 exceeds the depth limit of 64 | 2 |
| Negative / Robustness | `negative/robustness/bin_integer_length_5` | Integer whose length is not 4 is rejected | 2 |
| Negative / Robustness | `negative/robustness/bin_item_count_over_limit` | Binary TTLV structure with 100001 items exceeds the item count limit | 2 |
| Negative / Robustness | `negative/robustness/bin_length_overflow` | Binary TTLV declaring a ~4 GiB structure but carrying 32 bytes is rejected | 2 |
| Negative / Robustness | `negative/robustness/bin_textstring_invalid_utf8` | TextString holding invalid UTF-8 is rejected | 2 |
| Negative / Robustness | `negative/robustness/bin_truncated` | Binary TTLV declaring 256 content bytes but carrying 32 is rejected | 2 |
| Negative / Robustness | `negative/robustness/bin_unknown_item_type` | Unknown TTLV item type 0x0B is rejected | 2 |
| Negative / Robustness | `negative/robustness/create_aes_length_over_max` | Create AES with a CryptographicLength above 8192 is rejected | 2 |
| Negative / Robustness | `negative/robustness/create_rsa_modulus_over_max` | CreateKeyPair RSA above the 16384-bit maximum is rejected promptly | 2 |
| Negative / Robustness | `negative/robustness/derive_key_pbkdf2_iterations_over_max` | PBKDF2 IterationCount above the upper bound is rejected | 3 |
| Negative / Robustness | `negative/robustness/import_garbage_pkcs8_4mib` | A 4 MiB blob of zeros imported as PKCS8 is rejected without hanging | 2 |
| Negative / Robustness | `negative/robustness/json_bigint_1mib` | A 1 MiB BigInteger modulus is answered promptly (no hang) and the resulting key is unusable | 3 |
| Negative / Robustness | `negative/robustness/json_body_over_payload_limit` | A body one byte over the 64 MiB payload limit is rejected with HTTP 413 | 2 |
| Negative / Robustness | `negative/robustness/json_bytestring_not_hex` | ByteString value that is not hexadecimal is rejected | 2 |
| Negative / Robustness | `negative/robustness/json_datetime_out_of_range` | DateTime far outside the representable range is rejected | 2 |
| Negative / Robustness | `negative/robustness/json_integer_overflow` | Integer value 2^32 does not fit KMIP's 32-bit Integer | 2 |
| Negative / Robustness | `negative/robustness/json_invalid_utf8` | JSON body with invalid UTF-8 is rejected | 2 |
| Negative / Robustness | `negative/robustness/json_nesting_over_serde_limit` | JSON nested 200 levels deep hits the parser recursion limit instead of overflowing the stack | 2 |
| Negative / Robustness | `negative/robustness/json_truncated` | Truncated JSON body is rejected and the server stays alive | 2 |
| Negative / Robustness | `negative/robustness/json_ttlv_nesting_55` | TTLV nested 55 levels deep inside a Create request does not crash the typed decoder | 2 |
| Negative / Robustness | `negative/robustness/json_wrong_content_type` | JSON endpoint rejects a non application/json Content-Type | 2 |
| Negative / Robustness | `negative/robustness/msg_batch_count_mismatch` | BatchCount 2 with a single batch item is rejected | 2 |
| Negative / Robustness | `negative/robustness/msg_batch_items_over_limit` | 10001 batch items exceed the 10000 limit | 2 |
| Negative / Robustness | `negative/robustness/msg_critical_extension` | A critical Message Extension the server does not know is refused | 2 |
| Negative / Robustness | `negative/robustness/msg_hashed_password_credential` | Hashed Password credentials are refused | 2 |
| Negative / Robustness | `negative/robustness/msg_max_response_size_negative` | Negative MaximumResponseSize is rejected | 2 |
| Negative / Robustness | `negative/robustness/msg_response_too_large` | A response larger than MaximumResponseSize is refused | 2 |
| Negative / Robustness | `negative/robustness/msg_undo_items_over_limit` | 1001 batch items with the Undo option exceed the 1000 limit | 2 |
| Negative / Robustness | `negative/robustness/multipart_correlation_value_bad_length` | A 15-byte Correlation Value is refused | 3 |
| Negative / Robustness | `negative/robustness/multipart_sign_over_budget` | A multi-part Sign stream beyond the 16 MiB budget is refused | 4 |
| Negative / Robustness | `negative/robustness/register_rsa_modulus_oversized` | An RSA public key above the 16384-bit maximum cannot be registered and used | 3 |
| Negative / Robustness | `negative/robustness/rng_retrieve_bounds` | RNG Retrieve rejects a DataLength above 65536 and a negative one | 3 |
| Negative / Robustness | `negative/robustness/validate_chain_over_max` | Validate rejects a chain of 33 certificates | 2 |
| Negative / RSA | `negative/rsa/rsa_decrypt_garbage` | Tests that RSA-OAEP decryption fails when ciphertext is random garbage data | 2 |
| Negative / RSA | `negative/rsa/rsa_decrypt_with_public_key` | Tests that RSA decryption fails when attempting to use a public key for decryption | 2 |
| Negative / RSA | `negative/rsa/rsa_encrypt_oversized_data` | Tests that RSA-OAEP encryption fails when plaintext exceeds modulus size limit | 2 |
| Negative / Security | `negative/security/constraints_enforced` | Server constraints restrict Create and Register for every user until cleared | 10 |
| Negative / Security | `negative/security/foreign_key_operations_hidden` | A user with no grant cannot read or alter another user's key | 7 |
| Negative / Security | `negative/security/hsm_markers_server_vendor_id` | Non-regression for #1920: on a server whose vendor identification is `acme`, the HSM distribution markers it stamps and reads under that identification (`acme/hsm-bound`, `acme/derivation-counter`, `acme/derivation-label`) are server-owned. A Create may carry them (stored as sent), but Set, Add and Delete Attribute refuse them. The same name under `cosmian`, not this server's identification, stays client-editable. | 6 |
| Negative / Security | `negative/security/import_replace_existing_foreign` | Import with ReplaceExisting cannot overwrite another user's object | 3 |
| Negative / Security | `negative/security/locate_cross_tenant` | Locate by Name does not reveal another user's object | 4 |
| Negative / Security | `negative/security/multipart_correlation_value_theft` | A user granted Sign cannot continue another user's multi-part Sign stream | 6 |
| Negative / Security | `negative/security/not_extractable_get_export_wrap` | A key created Extractable=false cannot be Got, Exported or Got wrapped | 6 |
| Negative / Security | `negative/security/operator_set_constraints_denied` | An Operator cannot change the server constraints | 2 |
| Negative / Security | `negative/security/operator_set_defaults_denied` | An Operator cannot change the server defaults | 1 |
| Negative / Security | `negative/security/sensitive_get_kmip_1_x` | A Sensitive key Get returns Sensitive (0x16) to KMIP 1.4 clients and Permission Denied (0x0C) to KMIP 1.0–1.3 clients, which do not define Sensitive. | 7 |
| Negative / Security | `negative/security/sensitive_plaintext_get` | A Sensitive key can be neither Got nor Exported in plaintext, even by its owner | 4 |
| Negative / Security | `negative/security/system_tag_rejected` | Non-regression for #1649: tags starting with `_` are reserved to the server and refused on Create, CreateKeyPair and AddAttribute; DeleteAttribute cannot remove a system tag; a grantee holding only Get cannot edit tags. | 9 |
| Negative / Security | `negative/security/tag_handle_cross_tenant` | A tag handle never resolves to, nor reveals, another user's key | 6 |
| Negative / Security | `negative/security/ticket_bound_to_user` | A Login ticket cannot be used or logged out by another user | 4 |
| Negative / Security | `negative/security/ticket_forged` | Guessed tickets of 32 and 16 zero bytes are refused | 3 |
| Negative / Security | `negative/security/ticket_request_count_exhausted` | A ticket limited to one request is refused on the second use | 4 |
| Negative / Security | `negative/security/wrap_with_unusable_kek` | Wrapping with a KEK that cannot wrap, is not active, or belongs to another user is refused | 12 |
| Negative / SetAttribute | `negative/set_attribute/hsm_rotate_offset_rejected` | Tests that SetAttribute rotate_offset on an HSM-resident key is rejected | 4 |
| Negative / SetAttribute | `negative/set_attribute/item_not_found` | Tests that Set Attribute expects Object_Not_Found | 1 |
| Negative / SetAttribute | `negative/set_attribute/read_only_attribute` | Tests that Set Attribute expects Read_Only_Attribute | 2 |
| Negative / SetAttribute | `negative/set_attribute/readonly_initial_date` | Checks that InitialDate is read-only and remains unchanged after a rejected SetAttribute request. | 6 |
| Negative / SetAttribute | `negative/set_attribute/readonly_rotate_date` | x-rotate-date is a server-managed read-only attribute. Any attempt to set it via SetAttribute must be rejected with Read_Only_Attribute. | 4 |
| Negative / SetAttribute | `negative/set_attribute/readonly_rotate_generation` | x-rotate-generation is a server-managed read-only attribute. Any attempt to set it via SetAttribute must be rejected with Read_Only_Attribute. | 4 |
| Negative / Sign | `negative/sign/dsa_without_sign_usage` | A DSA private key whose usage mask is Verify only cannot sign | 2 |
| Negative / Sign | `negative/sign/invalid_message` | Tests that Sign expects Invalid_Message | 1 |
| Negative / Sign | `negative/sign/item_not_found` | Tests that Sign expects Item_Not_Found | 1 |
| Negative / Sign | `negative/sign/wrong_key_lifecycle_state` | Tests that Sign expects Wrong_Key_Lifecycle_State | 2 |
| Negative / Protocol | `negative/sign_algorithm_contradicts_key` | Sign and SignatureVerify refuse with Bad_Cryptographic_Parameters a request Cryptographic Algorithm of another family than the key (RSA on an EC P-256 key, MLDSA_87 on an ML-DSA-44 key) and any Digital Signature Algorithm on an Ed25519 key, instead of ignoring them; Ed25519 on the Ed25519 key still signs (#1887) | 8 |
| Negative / Protocol | `negative/sign_contradictory_parameters` | Sign refuses with Bad_Cryptographic_Parameters a Padding Method that contradicts the Digital Signature Algorithm, and a Hashing Algorithm whose output length differs from the Digested Data length | 3 |
| Negative / Sign | `negative/sign_verify/sign_with_public_key` | Tests that signing fails when attempting to use a public key instead of private key | 2 |
| Negative / Sign | `negative/sign_verify/verify_corrupted_signature` | Tests that signature verification returns Invalid when the signature is fabricated | 3 |
| Negative / Sign | `negative/sign_verify/verify_wrong_key` | Tests that signature verification returns Invalid when verifying with a different key pair | 4 |
| Negative / Protocol | `negative/sign_with_encrypt_key` | Tests that signing fails when the private key only has Decrypt usage mask (no Sign permission) | 2 |
| Negative / SignatureVerify | `negative/signature_verify/certificate_without_verify_usage` | KMIP 2.1 §6.1.56: a Certificate is a Signature Verify object type, so one whose Cryptographic Usage Mask lacks Verify is refused with Incompatible_Cryptographic_Usage_Mask, not Invalid_Object_Type (#1686) | 5 |
| Negative / SignatureVerify | `negative/signature_verify/ec_digested_wrong_signature` | P-384 ECDSA over a SHA-384 digest (DigestedData): the key's own signature is Valid; a signature made by another key and a well-formed signature whose s equals the group order are Invalid, not an error. The server keeps serving requests afterwards (issue #1888). | 6 |
| Negative / SignatureVerify | `negative/signature_verify/item_not_found` | Tests that Signature Verify expects Item_Not_Found | 1 |
| Negative / SignatureVerify | `negative/signature_verify/wrong_key_lifecycle_state` | Tests that Signature Verify expects Wrong_Key_Lifecycle_State | 2 |
| Negative / TypeMismatch | `negative/type_mismatch/encrypt_with_secret_data` | Tests that encryption fails when attempting to use a Secret Data object instead of a cryptographic key | 2 |
| Negative / TypeMismatch | `negative/type_mismatch/import_malformed_key` | Tests that importing a key with mismatched key material size and declared CryptographicLength fails | 1 |
| Negative / TypeMismatch | `negative/type_mismatch/revoke_already_destroyed` | Documents that the server allows revoking a key that has already been destroyed (surprising but accepted behavior) | 4 |
| Negative / Validate | `negative/validate/corrupted_signature` | Validate of an RSA-2048 CA and its leaf is Valid; with the leaf's last signature byte flipped the chain is Invalid (X509_verify_cert), and so is a P-256 self-signed certificate with its last signature byte flipped (signature cascade). The server keeps serving requests afterwards (issue #1888). | 8 |
| Negative / Validate | `negative/validate/item_not_found` | Tests that Validate expects Object_Not_Found | 1 |
| Negative / Protocol | `negative/wrong_key_type_encrypt` | Tests that encrypt fails when using a private key (wrong key type for encryption) | 2 |
| **non-FIPS CryptographicParameters** | | | |
| non-FIPS | `non-fips/aes128_ctr_server_generated_iv` | Creates an AES-128 key, encrypts 45 bytes (not a block multiple) with AES-CTR and no IV: the server returns a 16-byte initial counter block; decrypting with it returns the plaintext | 3 |
| non-FIPS / GCM-SIV | `non-fips/aes128_gcm_siv_with_aad` | Creates an AES-128 key, encrypts with additional authenticated data (AAD) using AES-GCM-SIV (server-generated nonce), then decrypts with the same AAD and verifies the plaintext | 3 |
| non-FIPS / GCM-SIV | `non-fips/aes128_gcm_siv_with_explicit_nonce` | Creates an AES-128 key, encrypts with a client-provided 12-byte nonce using AES-GCM-SIV, then decrypts and verifies the plaintext | 3 |
| non-FIPS | `non-fips/aes256_ccm_server_generated_nonce` | Creates an AES-256 key, encrypts with AAD and no IV using AES-CCM: the server returns a 12-byte nonce and a 16-byte tag; decrypting with them and the AAD returns the plaintext | 3 |
| non-FIPS / GCM-SIV | `non-fips/aes256_gcm_siv_with_aad` | Creates an AES-256 key, encrypts with additional authenticated data (AAD) using AES-GCM-SIV (server-generated nonce), then decrypts with the same AAD and verifies the plaintext | 3 |
| non-FIPS / GCM-SIV | `non-fips/aes256_gcm_siv_with_explicit_nonce` | Creates an AES-256 key, encrypts with a client-provided 12-byte nonce using AES-GCM-SIV, then decrypts and verifies the plaintext | 3 |
| non-FIPS / ChaCha20 | `non-fips/chacha20_12_byte_nonce` | Imports the RFC 8439 §2.4.2 key pinned to IV Length 96, encrypts 64 zero bytes then the RFC plaintext with nonce 000000000000004a00000000 (block 1 onward equals the RFC ciphertext) and decrypts it; then encrypts and decrypts with a 12-byte non-zero-prefix nonce on an unpinned ChaCha20 key | 6 |
| non-FIPS / Poly1305 | `non-fips/chacha20_poly1305_with_aad` | Creates a ChaCha20-Poly1305 key, encrypts with additional authenticated data (AAD) using AEAD mode (server-generated nonce), then decrypts with the same AAD and verifies the plaintext | 3 |
| non-FIPS / Poly1305 | `non-fips/chacha20_poly1305_with_explicit_nonce` | Creates a ChaCha20-Poly1305 key, encrypts with a client-provided 12-byte nonce using AEAD mode, then decrypts and verifies the plaintext | 3 |
| non-FIPS / ChaCha20 | `non-fips/chacha20_server_generated_nonce` | Creates a ChaCha20 key, encrypts without specifying a nonce (server generates an 8-byte nonce), captures the nonce from the response, then decrypts and verifies the plaintext | 3 |
| non-FIPS / ChaCha20 | `non-fips/chacha20_with_explicit_cryptographic_params` | Creates a ChaCha20 key, encrypts with an explicit CryptographicParameters block specifying the ChaCha20 algorithm and a client-provided 8-byte nonce, then decrypts and verifies the plaintext | 3 |
| non-FIPS | `non-fips/covercrypt_bulk_encrypt_decrypt` | A Covercrypt Encrypt whose plaintext is a serialized BulkData (0x8787 prefix) returns a BulkData of ciphertexts sharing one encapsulation; Decrypt of that BulkData returns the BulkData of plaintexts, including an empty item. A BulkData item too short to hold an encapsulation is rejected. A single plaintext that only starts with a valid BulkData prefix, or with an overlong LEB128 count, round-trips whole. | 9 |
| non-FIPS | `non-fips/create_get_camellia_aria_sm4` | Creates a Camellia-256 key, an ARIA key without Cryptographic Length (the server picks 256 bits) and an SM4-128 key (non-FIPS), reads back their algorithm and length with Get Attributes and Get, then destroys them | 9 |
| non-FIPS | `non-fips/create_key_pair_brainpool_p256r1` | Creates an EC key pair on brainpoolP256r1 (RFC 5639, non-FIPS) with Sign and Verify masks, Gets the public key as an SPKI (PKCS8) and the private key in its default Transparent EC format, then destroys both keys | 5 |
| non-FIPS | `non-fips/create_key_pair_dsa_dh` | Creates a DSA-2048 key pair (FIPS 186-4 domain parameters) and a DH key pair without Cryptographic Length (the server picks the 3072-bit RFC 3526 MODP group), non-FIPS. Gets the public keys as SPKI (PKCS8), the private keys in their default Transparent DSA / DH formats and the DH private key as PKCS#8, then destroys the four keys | 12 |
| non-FIPS | `non-fips/derive_key_aws_sigv4` | Known-Answer Test: the AWS documentation example Deriving a signing key: secret wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY, Derivation Data 20120215/us-east-1/iam, HMAC-SHA256 chain from AWS4 || secret over each part then aws4_request | 3 |
| non-FIPS | `non-fips/derive_key_dh` | Creates two DH key pairs on the RFC 3526 2048-bit group, derives the non-exportable 2048-bit shared secret in both directions (explicit and default Cryptographic Length), checks the SecretData attributes, and refuses a 256-bit output | 6 |
| non-FIPS | `non-fips/derive_key_encrypt_aes_cbc` | Known-Answer Test: DeriveKey ENCRYPT encrypts the Derivation Data under the base key with AES-CBC, no padding (ACVP AES-CBC-1.0 tg27/tc2099, test_vectors/kat/sources/aes_cbc.json) | 3 |
| non-FIPS | `non-fips/derive_key_encrypt_without_encrypt_usage_refused` | Negative: DeriveKey ENCRYPT encrypts the Derivation Data under the base key, so a base key whose usage mask is DeriveKey only (no Encrypt) is refused with Incompatible_Cryptographic_Usage_Mask | 2 |
| non-FIPS | `non-fips/derive_key_hmac_needs_mac_permission` | Negative then positive: on a key with DeriveKey and MACGenerate usage, DeriveKey HMAC returns HMAC(K, chosen data), the MAC operation's output, so a user granted only DeriveKey is refused and succeeds once granted MAC (SEC-PM-02) | 7 |
| non-FIPS | `non-fips/derive_key_nist800_108dpi` | DeriveKey NIST800_108DPI with the parameters KMIPKit sends (AES, CBC, SHA-256, an IV, 16 bytes of Derivation Data): AES selects CMAC-AES-256, the IV is ignored, 128 bits. Expected value: A(1) = CMAC(K, DD || [128]_32), K(1) = CMAC(K, A(1) || [1]_32 || DD || [128]_32), computed with openssl mac -cipher AES-256-CBC CMAC | 3 |
| non-FIPS | `non-fips/derive_key_x25519` | Creates two X25519 key pairs, derives a non-exportable shared secret with DeriveKey, and verifies the stored SecretData attributes | 14 |
| non-FIPS | `non-fips/encrypt_decrypt_camellia_aria_sm4` | Non-FIPS round trips: Camellia-256-CBC with PKCS#5 padding, ARIA-256-GCM with additional authenticated data (a changed AAD fails the tag check) and SM4-128 with the default mode (CBC); SM4-GCM is refused | 17 |
| non-FIPS | `non-fips/hss_lms_import_verify` | Imports the RFC 8554 Appendix F Test Case 1 HSS public key (L = 2, LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W8) in Raw format, checks the server-set algorithm and length, verifies the RFC signature (Valid), a signature with one flipped bit (Invalid) and refuses Digested Data (Invalid_Field) | 5 |
| non-FIPS | `non-fips/kmip_versions/v1_2/aes256_ctr_stored_mode` | A KMIP 1.2 Decrypt without Cryptographic Parameters is read as AES-GCM and its last 16 bytes are split off as a tag; on a key that stores AES-CTR this tag is refused with Invalid_Field instead of returning the plaintext without its last 16 bytes | 6 |
| non-FIPS | `non-fips/kmip_versions/v1_3/aes256_ccm` | Symmetric key lifecycle with AES-256-CCM using KMIP 1.3: the 16-byte CCM tag is appended to the Encrypt Data and split off the Decrypt Data; a forged tag and Data shorter than a tag fail with Cryptographic_Failure | 8 |
| non-FIPS | `non-fips/query_validations_none` | A non-FIPS build loads no validated cryptographic module and returns no Validation Information (KMIP 2.1 §6.1.40 allows it) (#1853) | 1 |
| non-FIPS | `non-fips/register_get_transparent_dh_keys` | Registers the RFC 5114 Appendix A.3 DH key pair (2048-bit MODP group with 256-bit prime order subgroup, section 2.3) as a Transparent DH private key with Q and J and a Transparent DH public key without Q (non-FIPS). Get without a Key Format Type returns the same Transparent format with the same P, G, Q, X and Y; J is accepted but never returned; the private key is also available as PKCS#8 | 7 |
| non-FIPS | `non-fips/rsa2048_pss_verify_explicit_mgf1` | Signs data with RSASSA-PSS (SHA-256, MGF1 SHA-1); SignatureVerify naming MGF1 SHA-256 is Invalid (no SHA-1 retry), naming none or SHA-1 is Valid (issue #1834) | 5 |
| non-FIPS | `non-fips/sign_verify_dsa` | Creates a DSA-2048 key pair, signs with DSAWithSHA256, SHA-384 and a SHA-256 Digested Data, verifies each signature (Valid) and a signature over other data (Invalid), and checks that SHA-1 is refused | 9 |
| **Keyset Resolution** | | | |
| Keyset | `keyset_chain_skips_expired_window` | Creates a symmetric key (gen-0), sets a rotate_name, encrypts with the gen-0 UID, then performs a ReKey to create gen-1.  Sets ProtectStopDate in the past on gen-1 (the newest key in the chain).  Decrypts with the bare keyset name. | 9 |
| Keyset / Decrypt | `keyset_decrypt_at_first` | Creates a symmetric key, assigns a rotate_name, encrypts with the original key UID, performs a ReKey, then decrypts using name@first. Verifies that @first resolves to gen-0 for decryption. | 8 |
| Keyset / Decrypt | `keyset_decrypt_at_generation_n` | Creates a symmetric key, assigns a rotate_name, encrypts with gen-0 UID, performs two ReKey operations, then decrypts using name@0. Verifies that @0 resolves to gen-0 for decryption even after multiple rotations. | 11 |
| Keyset / Decrypt | `keyset_decrypt_at_latest` | Decrypt using name@latest resolves to the single latest key rather than walking the chain. After rotation, encrypts with the new key, then decrypts using name@latest which should find the new key directly. | 8 |
| Keyset / Decrypt | `keyset_decrypt_double_rotation` | Tests try-each-key across a 3-generation chain: | 11 |
| Keyset / Decrypt | `keyset_decrypt_try_each` | The primary keyset try-each-key test: | 8 |
| Keyset | `keyset_ec_sign_verify_chain` | Tests keyset-based Sign resolution with EC key pairs: | 10 |
| Keyset / Encrypt | `keyset_encrypt_at_first` | Creates a symmetric key with a rotate_name, encrypts using name@first while gen-0 is Active, then performs ReKey (gen-0 → Deactivated per §4.57). Verifies @first resolved to gen-0 by decrypting with the original key UID after rotation (Decrypt accepts Deactivated keys per KMIP §3.31). | 8 |
| Keyset / Encrypt | `keyset_encrypt_at_generation_n` | Creates a symmetric key, assigns a rotate_name, performs two ReKey operations (gen-0→gen-1→gen-2). Encrypts with name@1 while gen-1 is still Active (between rotations), then verifies by decrypting with the gen-1 UID after the second rotation (Decrypt accepts Deactivated keys). | 11 |
| Keyset / Encrypt | `keyset_encrypt_bare_name` | Creates a symmetric key with rotate_name set, then encrypts using only the bare keyset name (no @version suffix). For Encrypt operations, bare keyset names resolve to the latest key (SingleLatest mode). | 5 |
| Keyset / Encrypt | `keyset_encrypt_expired_window_fails` | Creates a symmetric key, assigns a rotate_name, then sets ProtectStopDate in the past on the key (the only/latest key in the chain).  An Encrypt with the bare keyset name must fail. | 5 |
| Keyset / Encrypt | `keyset_encrypt_latest` | Creates a symmetric key, assigns a rotate_name via SetAttribute, then encrypts data using the keyset name@latest syntax. Verifies that keyset resolution correctly finds the latest key. | 5 |
| Keyset / Encrypt | `keyset_encrypt_latest_after_rotation` | After rotation, encrypting by the bare keyset name must use the new key: | 8 |
| Keyset | `keyset_gen0_via_address` | After creating a keyset and rotating it once, verifies that the gen-0 key | 9 |
| Keyset | `keyset_getattributes_resolution` | Verifies that after ReKey, RotateGeneration is correctly set: | 7 |
| Keyset | `keyset_locate_structured_rotate_name` | Regression for #1645: KMIP 2.1 binary TTLV carrying the Rotate Name Structure (§4.53: | 15 |
| Keyset | `keyset_mac_verify_chain` | Tests the TryEach chain-walk for MACVerify via keyset name: | 7 |
| Keyset | `keyset_uid_scheme` | Verifies the deterministic UID scheme for SQL keysets: | 9 |
| Negative / Keyset | `negative/keyset_addattribute_uid_mismatch_fails` | Verifies that adding rotate_name via AddAttribute is rejected when the attribute value does not equal the key's UID. Mirrors the SetAttribute enforcement for the same keyset-name invariant. | 4 |
| Negative / Keyset | `negative/keyset_create_no_uid_with_rotate_name_fails` | Verifies that a Create request that specifies rotate_name but omits UniqueIdentifier is rejected. Without an explicit UID equal to the keyset name, the server would assign a random UUID, violating the gen-0 UID invariant. | 1 |
| Negative / Keyset | `negative/keyset_create_uid_mismatch_fails` | Verifies that a Create request where rotate_name does not equal the supplied UniqueIdentifier is rejected. The invariant is: gen-0 UID must equal the keyset name. | 1 |
| Negative / Keyset | `negative/keyset_invalid_generation` | Creates a symmetric key with a rotate_name, then attempts to encrypt using name@99 which references a nonexistent generation. The operation must fail. | 4 |
| Negative / Keyset | `negative/keyset_rotate_name_at_rejected` | Verifies that setting a rotate_name containing '@' is rejected with an InvalidRequest error, since '@' is reserved for keyset versioning syntax. | 4 |
| Negative / Keyset | `negative/keyset_setattribute_uid_mismatch_fails` | Verifies that setting rotate_name via SetAttribute is rejected when the attribute value does not equal the key's UID. SQL keys require gen-0 UID to equal the keyset name — this invariant must be enforced at SetAttribute time. | 4 |
| Negative / Keyset | `negative/rekey_non_latest_hsm` | Tests that Re-Key on a retired (non-latest) HSM key is transparently redirected | 10 |
| Negative / Keyset | `negative/rekey_non_latest_sql` | Tests that Re-Key on a retired (non-latest) SQL-backed key is rejected. | 7 |

---

## Known-Answer Test (KAT) Vectors (`test_vectors/kat/`)

KAT vectors use **published reference values** from NIST FIPS and RFC specifications to
verify bit-exact outputs. Each vector imports a known key and asserts exact ciphertext,
MAC, or derived-key values.

| Category | Vector Directory | Reference | Operations | Assert Field |
|----------|-----------------|-----------|------------|--------------|
| **Asymmetric** | | RFC 8032 / NIST PKCS#1 / RFC 6979 | | |
| Asymmetric | `kat/asymmetric/ed25519_eddsa_sign` | RFC 8032 §7.1 | Import, Sign | `SignatureData` |
| Asymmetric (non-FIPS) | `kat/asymmetric/ed448_eddsa_sign` | RFC 8032 §7.4 | Import, Sign | `SignatureData` |
| Asymmetric | `kat/asymmetric/rsa2048_oaep_sha256_decrypt` | NIST PKCS#1 v2.2 | Import, Decrypt | `Data` |
| Asymmetric (non-FIPS) | `kat/asymmetric/secp256k1_ecdsa_sign` | RFC 6979 §A.2.5 | Import, Sign | `SignatureData` |
| **Covercrypt** | | Cosmian Covercrypt v16 | | |
| Covercrypt Decrypt (non-FIPS) | `kat/covercrypt_decrypt` | Self-generated USK | Import, Decrypt | `Data` |
| **Derive Key** | | RFC 5869 / RFC 8018 | | |
| Derive Key | `kat/derive_key/hkdf_sha256` | RFC 5869 §A.1 | Import, DeriveKey, Get | `KeyMaterial` |
| Derive Key | `kat/derive_key/hkdf_sha384` | RFC 5869 §A.1 | Import, DeriveKey, Get | `KeyMaterial` |
| Derive Key | `kat/derive_key/hkdf_sha512` | RFC 5869 §A.1 | Import, DeriveKey, Get | `KeyMaterial` |
| Derive Key | `kat/derive_key/nist800_108c_cmac_aes256` | NIST SP 800-108r1 (OpenSSL KBKDF) | Import, DeriveKey, Get | `KeyMaterial` |
| Derive Key | `kat/derive_key/nist800_108f_hmac_sha256` | NIST SP 800-108r1 (OpenSSL KBKDF) | Import, DeriveKey, Get | `KeyMaterial` |
| Derive Key | `kat/derive_key/pbkdf2_sha256` | RFC 8018 §5.2 | Import, DeriveKey, Get | `KeyMaterial` |
| Derive Key | `kat/derive_key/pbkdf2_sha256_salt16` | RFC 8018 §5.2 | Import, DeriveKey, Get | `KeyMaterial` |
| Derive Key | `kat/derive_key/pbkdf2_sha384` | RFC 8018 §5.2 | Import, DeriveKey, Get | `KeyMaterial` |
| Derive Key | `kat/derive_key/pbkdf2_sha384_salt16` | RFC 8018 §5.2 | Import, DeriveKey, Get | `KeyMaterial` |
| Derive Key | `kat/derive_key/pbkdf2_sha512` | RFC 8018 §5.2 | Import, DeriveKey, Get | `KeyMaterial` |
| Derive Key | `kat/derive_key/pbkdf2_sha512_salt16` | RFC 8018 §5.2 | Import, DeriveKey, Get | `KeyMaterial` |
| **Hash** | | NIST FIPS 180-4 / FIPS 202 | | |
| Hash | `kat/hash/sha256` | FIPS 180-4 | Hash | `Data` |
| Hash | `kat/hash/sha256_init_and_final_single_part` | FIPS 180-4 | Hash | `Data` |
| Hash | `kat/hash/sha256_multi_part` | FIPS 180-4 | Hash, Hash, Hash | `Data` |
| Hash | `kat/hash/sha384` | FIPS 202 | Hash | `Data` |
| Hash | `kat/hash/sha3_256` | FIPS 202 | Hash | `Data` |
| Hash | `kat/hash/sha3_384` | FIPS 202 | Hash | `Data` |
| Hash | `kat/hash/sha3_512` | FIPS 202 | Hash | `Data` |
| Hash | `kat/hash/sha512` | FIPS 180-4 | Hash | `Data` |
| **MAC** | | RFC 4231 / RFC 2202 / NIST HMAC-SHA3 / NIST SP 800-38B / NIST CAVP GCM | | |
| Mac | `kat/mac/aes128_cmac` | NIST SP 800-38B D.1 | Import, Mac, MACVerify | `MACData`, `ValidityIndicator` |
| Mac | `kat/mac/aes128_cmac_multi_part` | NIST SP 800-38B D.1 | Import, Mac, Mac, Mac, MACVerify, MACVerify | `MACData`, `ValidityIndicator` |
| Mac | `kat/mac/aes128_gmac_caller_iv` | NIST CAVP GCM (PTlen=0) | Import, Mac, MACVerify | `MACData`, `ValidityIndicator` |
| Mac | `kat/mac/aes128_gmac_verify` | NIST CAVP GCM (PTlen=0) | Import, MACVerify, MACVerify | `ValidityIndicator` |
| Mac | `kat/mac/aes192_cmac` |  | Import, Mac, MACVerify, MACVerify | `MACData`, `ValidityIndicator` |
| Mac | `kat/mac/aes256_cmac` | NIST SP 800-38B D.3 | Import, Mac, MACVerify | `MACData`, `ValidityIndicator` |
| Mac | `kat/mac/aes256_gmac_verify` |  | Import, MACVerify, MACVerify | `ValidityIndicator` |
| Mac | `kat/mac/hmac_sha1` | RFC 2202 §3 | Import, Mac | `MACData` |
| Mac | `kat/mac/hmac_sha256` | RFC 4231 §4.2 | Import, Mac | `MACData` |
| Mac | `kat/mac/hmac_sha256_multi_part` | RFC 4231 §4.2 | Import, Mac, Mac, Mac, MACVerify, MACVerify | `MACData`, `ValidityIndicator` |
| Mac | `kat/mac/hmac_sha384` | RFC 4231 §4.2 | Import, Mac | `MACData` |
| Mac | `kat/mac/hmac_sha3_256` | NIST HMAC-SHA3 | Import, Mac | `MACData` |
| Mac | `kat/mac/hmac_sha3_384` | NIST HMAC-SHA3 | Import, Mac | `MACData` |
| Mac | `kat/mac/hmac_sha3_512` | NIST HMAC-SHA3 | Import, Mac | `MACData` |
| Mac | `kat/mac/hmac_sha512` | RFC 4231 §4.2 | Import, Mac | `MACData` |
| **Recertify** | |  | | |
| Recertify | `kat/recertify/replacement_and_replaced_links` |  | CreateKeyPair, Activate, Certify, ReCertify, GetAttributes, GetAttributes, Destroy, Revoke, Destroy, Destroy, Revoke, Destroy |  |
| Recertify | `kat/recertify/rotate_generation_counter` |  | CreateKeyPair, Activate, Certify, ReCertify, GetAttributes, GetAttributes, Destroy, Revoke, Destroy, Destroy, Revoke, Destroy | `RotateGeneration` |
| Recertify | `kat/recertify/rotate_latest_flag` |  | CreateKeyPair, Activate, Certify, ReCertify, GetAttributes, GetAttributes, Destroy, Revoke, Destroy, Destroy, Revoke, Destroy | `RotateLatest` |
| Recertify | `kat/recertify/state_transitions` |  | CreateKeyPair, Activate, Certify, ReCertify, GetAttributes, GetAttributes, Destroy, Revoke, Destroy, Destroy, Revoke, Destroy | `State` |
| **Rekey** | |  | | |
| Rekey | `kat/rekey/deactivated_accepts_decrypt` |  | Create, Encrypt, ReKey, Decrypt, Destroy, Revoke, Destroy | `Data` |
| Rekey | `kat/rekey/deactivated_rejects_encrypt` |  | Create, Encrypt, ReKey, Encrypt, Destroy, Revoke, Destroy |  |
| Rekey | `kat/rekey/keyset_uid` |  | Create, ReKey, ReKey, Destroy, Destroy, Revoke, Destroy | `UniqueIdentifier` |
| Rekey | `kat/rekey/replacement_and_replaced_links` |  | Create, ReKey, GetAttributes, GetAttributes, Destroy, Revoke, Destroy | `LinkedObjectIdentifier` |
| Rekey | `kat/rekey/rotate_generation_counter` |  | Create, ReKey, ReKey, GetAttributes, GetAttributes, GetAttributes, Destroy, Destroy, Revoke, Destroy | `RotateGeneration` |
| Rekey | `kat/rekey/rotate_interval_cleared` |  | Create, SetAttribute, GetAttributes, ReKey, GetAttributes, Destroy, Revoke, Destroy | `RotateInterval` |
| Rekey | `kat/rekey/rotate_latest_flag` |  | Create, ReKey, GetAttributes, GetAttributes, Destroy, Revoke, Destroy | `RotateLatest` |
| Rekey | `kat/rekey/state_transitions` |  | Create, ReKey, GetAttributes, GetAttributes, Destroy, Revoke, Destroy | `State` |
| **Rekey_Keypair** | |  | | |
| Rekey Keypair | `kat/rekey_keypair/old_pk_deactivated_accepts_verify` |  | CreateKeyPair, ReKeyKeyPair, Sign, SignatureVerify, Destroy, Destroy, Revoke, Destroy, Revoke, Destroy |  |
| Rekey Keypair | `kat/rekey_keypair/old_sk_deactivated_rejects_sign` |  | CreateKeyPair, Sign, ReKeyKeyPair, Sign, Destroy, Destroy, Revoke, Destroy, Revoke, Destroy |  |
| Rekey Keypair | `kat/rekey_keypair/replacement_links` |  | CreateKeyPair, ReKeyKeyPair, GetAttributes, GetAttributes, GetAttributes, GetAttributes, Destroy, Destroy, Revoke, Destroy, Revoke, Destroy |  |
| Rekey Keypair | `kat/rekey_keypair/rotate_generation_counter` |  | CreateKeyPair, ReKeyKeyPair, GetAttributes, GetAttributes, GetAttributes, GetAttributes, Destroy, Destroy, Revoke, Destroy, Revoke, Destroy | `RotateGeneration` |
| Rekey Keypair | `kat/rekey_keypair/rotate_latest_flag` |  | CreateKeyPair, ReKeyKeyPair, GetAttributes, GetAttributes, GetAttributes, GetAttributes, Destroy, Destroy, Revoke, Destroy, Revoke, Destroy | `RotateLatest` |
| Rekey Keypair | `kat/rekey_keypair/state_transitions` |  | CreateKeyPair, ReKeyKeyPair, GetAttributes, GetAttributes, GetAttributes, GetAttributes, Destroy, Destroy, Revoke, Destroy, Revoke, Destroy | `State` |
| **Symmetric** | | NIST SP 800-38A / SP 800-38D / RFC 8439 / RFC 7539 / RFC 3394 / RFC 5649 | | |
| Symmetric | `kat/symmetric/aes128_cbc` | SP 800-38A | Import, Encrypt, Decrypt | `Data` |
| Symmetric | `kat/symmetric/aes128_ecb` | SP 800-38A | Import, Encrypt, Decrypt | `Data` |
| Symmetric | `kat/symmetric/aes128_gcm` | SP 800-38D TC7 | Import, Encrypt, Decrypt | `Data`, `AuthenticatedEncryptionTag` |
| Symmetric | `kat/symmetric/aes128_gcm_decrypt` | SP 800-38D TC7 | Import, Decrypt | `Data` |
| Symmetric | `kat/symmetric/aes128_gcm_multi_part` | SP 800-38D TC7 | Import, Encrypt, Encrypt, Decrypt, Decrypt | `Data`, `AuthenticatedEncryptionTag` |
| Symmetric | `kat/symmetric/aes128_gcm_multi_part_decrypt` | SP 800-38D TC7 | Import, Decrypt, Decrypt | `Data` |
| Symmetric (non-FIPS) | `kat/symmetric/aes128_gcm_siv` | RFC 8452 §C.1 | Import, Encrypt, Decrypt | `Data`, `AuthenticatedEncryptionTag` |
| Symmetric (non-FIPS) | `kat/symmetric/aes128_xts` | IEEE 1619-2007 | Import, Encrypt, Decrypt | `Data` |
| Symmetric | `kat/symmetric/aes192_cbc` | SP 800-38A | Import, Encrypt, Decrypt | `Data` |
| Symmetric | `kat/symmetric/aes192_ecb` | SP 800-38A | Import, Encrypt, Decrypt | `Data` |
| Symmetric | `kat/symmetric/aes192_gcm` | SP 800-38D TC7 | Import, Encrypt, Decrypt | `Data`, `AuthenticatedEncryptionTag` |
| Symmetric | `kat/symmetric/aes192_gcm_decrypt` | SP 800-38D TC7 | Import, Decrypt | `Data` |
| Symmetric | `kat/symmetric/aes256_cbc` | SP 800-38A | Import, Encrypt, Decrypt | `Data` |
| Symmetric (non-FIPS) | `kat/symmetric/aes256_ccm` | SP 800-38C (Wycheproof tcId 168) | Import, Encrypt, Decrypt | `Data`, `AuthenticatedEncryptionTag` |
| Symmetric (non-FIPS) | `kat/symmetric/aes256_cfb128` | SP 800-38A F.3.17 | Import, Encrypt, Decrypt | `Data` |
| Symmetric (non-FIPS) | `kat/symmetric/aes256_ctr` | SP 800-38A F.5.5 | Import, Encrypt, Decrypt | `Data` |
| Symmetric | `kat/symmetric/aes256_ecb` | SP 800-38A | Import, Encrypt, Decrypt | `Data` |
| Symmetric | `kat/symmetric/aes256_gcm` | SP 800-38D TC7 | Import, Encrypt, Decrypt | `Data`, `AuthenticatedEncryptionTag` |
| Symmetric | `kat/symmetric/aes256_gcm_decrypt` | SP 800-38D TC7 | Import, Decrypt | `Data` |
| Symmetric (non-FIPS) | `kat/symmetric/aes256_gcm_siv` | RFC 8452 §C.1 | Import, Encrypt, Decrypt | `Data`, `AuthenticatedEncryptionTag` |
| Symmetric (non-FIPS) | `kat/symmetric/aes256_ofb` | SP 800-38A F.4.5 | Import, Encrypt, Decrypt | `Data` |
| Symmetric (non-FIPS) | `kat/symmetric/aes256_xts` | IEEE 1619-2007 | Import, Encrypt, Decrypt | `Data` |
| Symmetric (non-FIPS) | `kat/symmetric/chacha20_poly1305` | RFC 8439 §2.8 | Import, Encrypt, Decrypt | `Data`, `AuthenticatedEncryptionTag` |
| Symmetric (non-FIPS) | `kat/symmetric/chacha20_pure` | RFC 7539 §2.1 | Import, Encrypt, Decrypt | `Data` |
| Symmetric | `kat/symmetric/rfc3394_aes128_kek` | RFC 3394 §2.2.3 | Import, Encrypt, Decrypt | `Data` |
| Symmetric | `kat/symmetric/rfc3394_aes192_kek` | RFC 3394 §2.2.3 | Import, Encrypt, Decrypt | `Data` |
| Symmetric | `kat/symmetric/rfc3394_aes256_kek` | RFC 3394 §2.2.3 | Import, Encrypt, Decrypt | `Data` |
| Symmetric | `kat/symmetric/rfc5649_aes128_kek` | RFC 5649 §6 | Import, Encrypt, Decrypt | `Data` |
| Symmetric | `kat/symmetric/rfc5649_aes192_kek` | RFC 5649 §6 | Import, Encrypt, Decrypt | `Data` |
| Symmetric | `kat/symmetric/rfc5649_aes256_kek` | RFC 5649 §6 | Import, Encrypt, Decrypt | `Data` |

---

## Manifest Schema (`manifest.toml`)

```toml
# Required metadata
name = "AES-256 Create and Get"
description = "Creates an AES-256 symmetric key and retrieves it via Get"

# Optional: override default server config (defaults to auth_plain.toml)
# Vectors with server_config start a dedicated server instance instead of
# using the shared singleton.
# server_config = "test_configs/server/auth/cert.toml"

# Optional: wire format — "json" (default) or "binary"
# "json" sends TTLV-JSON to /kmip/2_1
# "binary" serializes to binary TTLV and POSTed to /kmip (application/octet-stream)
# wire_format = "binary"

# Optional: KMIP protocol version (default [2, 1])
# Used to set the RequestHeader version and select KMIP 1.x / 2.x / 3.x serialization
# kmip_version = [3, 0]

# Optional: named identities for multi-user (access control) tests.
# Each identity sets exactly one of: client_cert + client_key, access_token, access_token_env.
# [identities.owner]
# client_cert = "test_data/certificates/client_server/owner/owner.client.acme.com.crt"
# client_key = "test_data/certificates/client_server/owner/owner.client.acme.com.key"
# [identities.workload]
# access_token = "<bearer JWT>"
# [identities.auditor]
# access_token_env = "KMS_TEST_OPA_AUDITOR_JWT"   # env var set by the test setup

# Steps executed sequentially against the KMS server
[[steps]]
operation = "Create"
request = "step1_request.json"
assert_success = true                   # HTTP 200 + ResultStatus check

[steps.capture]
key_id = "UniqueIdentifier"             # capture tag value for use in later steps
# ciphertext = "Data:kem_encapsulation"  # one part of a packed KEM Encrypt `Data`
# shared_secret = "Data:kem_shared_secret"

[[steps]]
operation = "Get"
request = "step2_request.json"          # contains {{key_id}} placeholder
assert_success = true

[steps.assert_fields]
ObjectType = "SymmetricKey"             # assert specific TTLV tags in response

# Batch requests: raw_request = true sends a complete RequestMessage as-is
[[steps]]
operation = "Batch Create+Query"
request = "step_batch.json"             # must be a full RequestMessage JSON
raw_request = true
assert_success = true                   # asserts ALL BatchItem ResultStatus == Success

# Error testing: assert failure and its required result reason
[[steps]]
operation = "Encrypt"
request = "step_encrypt_after_revoke.json"
assert_success = false
assert_error_reason = "PermissionDenied"          # required ResultReason tag
# assert_error_contains = "partial message match" # optional ResultMessage substring

# Negative assertions: verify fields are absent from response (a step key, not a table)
# assert_fields_absent = ["SensitiveField"]

# Assert that a captured value appears among results (for multi-result Locate)
[steps.assert_any_field]
UniqueIdentifier = "{{key_id}}"
```

---

## Request Payloads (TTLV-JSON)

Request files are TTLV-JSON payloads. By default (`wire_format = "json"`), they
are sent directly to the `/kmip/2_1` endpoint. When `wire_format = "binary"`, the
JSON is wrapped in a `RequestMessage` envelope, serialized to binary TTLV, and
POSTed to `/kmip` with `Content-Type: application/octet-stream`.

When `raw_request = true`, the file IS the complete `RequestMessage` (used for
batch requests and integration vectors requiring custom headers).

Binary-mode integration vectors use KMIP 1.x `TemplateAttribute` format:

```json
{
  "tag": "Create",
  "value": [
    { "tag": "ObjectType", "type": "Enumeration", "value": "SymmetricKey" },
    { "tag": "TemplateAttribute", "value": [
      { "tag": "Attribute", "value": [
        { "tag": "AttributeName", "type": "TextString", "value": "Cryptographic Algorithm" },
        { "tag": "AttributeValue", "type": "Enumeration", "value": "AES" }
      ]},
      { "tag": "Attribute", "value": [
        { "tag": "AttributeName", "type": "TextString", "value": "Cryptographic Length" },
        { "tag": "AttributeValue", "type": "Integer", "value": 256 }
      ]}
    ]}
  ]
}
```

JSON-mode vectors use KMIP 2.1 `Attributes` format:

```json
{
  "tag": "Create",
  "value": [
    { "tag": "ObjectType", "type": "Enumeration", "value": "SymmetricKey" },
    { "tag": "Attributes", "value": [
      { "tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "AES" },
      { "tag": "CryptographicLength", "type": "Integer", "value": 256 }
    ]}
  ]
}
```

Placeholders use `{{variable_name}}` syntax and are substituted from captured values:

```json
{
  "tag": "Get",
  "value": [
    { "tag": "UniqueIdentifier", "type": "TextString", "value": "{{key_id}}" }
  ]
}
```
