# KMIP Version Matrix — Coverage Rationale

These 177 vectors test a deliberate **subset** of KMIP operations across protocol
versions 1.0–2.1. The purpose is to validate **wire format and enum serialization
compatibility** across versions, not to exhaustively exercise every operation
(that is already covered by the 500+ regression vectors in `test_vectors/fips/`
and `test_vectors/non-fips/`).

## Test scenario coverage matrix

**177 vectors across 7 KMIP versions and 42 distinct scenarios.**

| # | Scenario | Cat | St | 1.0 | 1.1 | 1.2 | 1.3 | 1.4 | 2.0 | 2.1 |
|---|----------|-----|----|-----|-----|-----|-----|-----|-----|-----|
| 1 | `check` | Gen | 3 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 2 | `query` | Gen | 1 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 3 | `discover_versions` | Gen | 1 | — | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 4 | `get_attributes` | Gen | 4 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 5 | `locate_by_name` | Gen | 3 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 6 | `rng_retrieve` | Gen | 1 | — | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| 7 | `aes128_cbc` | Sym | 6 | — | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| 8 | `aes128_ecb` | Sym | 6 | — | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| 9 | `aes128_gcm` | Sym | 6 | — | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| 10 | `aes192_cbc` | Sym | 6 | — | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| 11 | `aes192_gcm` | Sym | 6 | — | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| 12 | `aes256_cbc` | Sym | 6 | — | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| 13 | `aes256_ecb` | Sym | 6 | — | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| 14 | `aes256_gcm` | Sym | 6 | — | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| 15 | `ec_p256_ecdsa_sign` | AsymS | 9 | — | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| 16 | `ec_p384_ecdsa_sign` | AsymS | 9 | — | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| 17 | `rsa2048_pss_sha256_sign` | AsymS | 9 | — | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| 18 | `rsa2048_sha256_sign` | AsymS | 9 | — | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| 19 | `rsa2048_oaep_sha256` | AsymE | 9 | — | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| 20 | `rsa4096_oaep_sha256` | AsymE | 9 | — | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| 21 | `mac_hmac_sha256` | MAC | 6 | — | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| 22 | `mac_hmac_sha384` | MAC | 6 | — | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| 23 | `mac_hmac_sha512` | MAC | 6 | — | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| 24 | `hash_sha256` | Hash | 1 | — | — | — | ✓ | ✓ | ✓ | ✓ |
| 25 | `hash_sha384` | Hash | 1 | — | — | — | ✓ | ✓ | ✓ | ✓ |
| 26 | `hash_sha512` | Hash | 1 | — | — | — | ✓ | ✓ | ✓ | ✓ |
| 27 | `hash_sha3_256` | Hash | 1 | — | — | — | ✓ | ✓ | ✓ | ✓ |
| 28 | `hash_sha3_512` | Hash | 1 | — | — | — | ✓ | ✓ | ✓ | ✓ |
| 29 | `derive_pbkdf2_sha256` | Derive | 6 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 30 | `derive_hkdf_sha256` | Derive | 6 | — | — | — | — | — | ✓ | ✓ |
| 31 | `get_key_value_attributes` | Gen | 3–5 | ✓ | — | — | ✓ | ✓ | — | — |
| 32 | `query_rngs` | Gen | 1 | — | — | — | ✓ | ✓ | ✓ | ✓ |
| 33 | `query_profiles` | Gen | 1 | — | — | ✓ | ✓ | ✓ | ✓ | ✓ |
| 34 | `json_underscore_enums` | JSON | 6 | — | — | — | — | — | — | ✓ |
| 35 | `json_id_placeholder_enum` | JSON | 1 | — | — | — | — | — | — | ✓ |
| 36 | `json_pkcs12_friendly_name` | JSON | 6 | — | — | — | — | — | — | ✓ |
| 37 | `json_hex_tags` | JSON | 3 | — | — | — | — | — | — | ✓ |
| 38 | `json_integer_uid_counts_get` | JSON | 5 | — | — | — | — | — | — | ✓ |
| 39 | `json_normalized_response_enums` | JSON | 8 | — | — | — | — | — | — | ✓ |
| 40 | `archive_recover` | Gen | 4 | — | — | — | — | ✓ | — | — |
| 41 | `get_usage_allocation` | Gen | 4 | — | — | — | — | ✓ | — | — |
| 42 | `adjust_attribute` | Gen | 4 | — | — | — | — | — | ✓ | — |
| 43 | `data_reference_enum_integer` (1.4: `data_reference_rejected`) | Hash | 1–3 | — | — | — | — | ✓ | ✓ | ✓ |
| 44 | `json_data_reference_enum` | JSON | 1 | — | — | — | — | — | — | ✓ |

> **Categories:** Gen = Generic lifecycle | Sym = Symmetric encrypt/decrypt | AsymS = Asymmetric sign/verify | AsymE = Asymmetric encrypt/decrypt | MAC | Hash | Derive
> **St** = step count per vector (JSON request files)

### Per-version summary

| Version | Vectors | New vs previous |
|---------|---------|-----------------|
| 1.0 | 6 | Foundation: Check, Query, GetAttributes, Locate, PBKDF2 |
| 1.1 | 6 | + DiscoverVersions |
| 1.2 | 25 | + AES-128/192/256 (GCM/CBC/ECB), EC-P256/P384 sign, RSA-2048 OAEP/PSS/PKCS1.5 sign, RSA-4096 OAEP, HMAC-SHA256/384/512, RNGRetrieve, Query Profiles (no Profile Information before 1.3) |
| 1.3 | 32 | + Hash SHA256/384/512, SHA3-256/512 |
| 1.4 | 35 | (same matrix as 1.3 — wire format unchanged) + Archive/Recover, Get Usage Allocation, Data reference rejected |
| 2.0 | 36 | + HKDF derivation, Adjust Attribute, Data references |
| 2.1 | 41 | + JSON wire-format vectors, Data references |

---

## Operations with dedicated version-matrix vectors

| Operation(s) | Why |
|---|---|
| Encrypt / Decrypt (AES-GCM/CBC/ECB) | Validates `BlockCipherMode` enum codes; GCM auth tag handling differs in KMIP ≤1.3 (appended to `Data`) vs 1.4+ (separate `AuthenticatedEncryptionTag` field) |
| Encrypt/Decrypt (AES-GCM) | 1.0–1.3: tag appended to Data, no Authenticated Encryption Tag field (added in 1.4) |
| Query (QueryOperations/QueryObjects) | operations and object types filtered to the client's 1.x minor (Discover Versions/Re-key Key Pair 1.1; crypto/RNG/split-key and PGP Key 1.2; Import/Export 1.4) |
| Sign / SignatureVerify (EC, RSA) | Validates `DigitalSignatureAlgorithm` enum serialization — this enum was missing from the binary TTLV lookup table (bug found) |
| Hash | Validates `HashingAlgorithm` enum codes — `SHA3256` name collides with `CryptographicAlgorithm::SHA3256` which has a different code (bug found) |
| MAC / MACVerify | Validates `CryptographicAlgorithm` HMAC variant codes in binary TTLV |
| DeriveKey (PBKDF2, HKDF) | Validates `DerivationMethod` enum; HKDF (0x0A) only valid in KMIP 2.0+ |
| Query | Validates server capability reporting per version |
| DiscoverVersions | Validates version negotiation (absent in 1.0) |
| RNGRetrieve | Validates random number generation across wire formats |
| Locate | Validates `Name` attribute query format (TemplateAttribute in 1.x vs Attributes in 2.x) |
| Check | Validates usage limits check across versions |
| GetAttributes | Validates attribute response format differences |
| Get | Key Value never embeds Random Number Generator or other PyKMIP-undecodable attributes; Get Attributes still returns them |
| Query (QueryRNGs) | RNGParameters / RNGAlgorithm / DRBGAlgorithm tag serialization (#1641) |
| Query (QueryProfiles) | Profile Information per version: Baseline Server (`0x0000012B`) for 2.x, vendor name `KMIP21` (`0x80000001`) for 1.3–1.4, none for 1.2 (#1853) |
| Archive / Recover (1.4) | 1.4 payloads (optional Unique Identifier) convert to 2.1 and back; full lifecycle in `kmip_operations/archive_recover` |
| Get Usage Allocation (1.4) | 1.4 §4.18 payload (Unique Identifier, Usage Limits Count) and the 1.4 Usage Limits attribute |
| Adjust Attribute (2.0) | Oldest version defining Adjust Attribute (absent from 1.x); `Interval` Adjustment Value and `AdjustmentType` enum |
| Batch Data references (Hash) | `Data` as Data Enumeration or Integer designates an earlier output (2.0 §7.5, 2.1 §7.9); 1.4 has none and refuses it with `Invalid_Message` (#1852) |

## Operations tested implicitly

These are steps within the lifecycle vectors above, not standalone vectors:

| Operation | Where |
|---|---|
| Create | First step of every symmetric lifecycle vector |
| CreateKeyPair | First step of every asymmetric sign/encrypt vector |
| Get | Used in DeriveKey vectors to fetch the derived key |
| Activate | Step 2 in every lifecycle vector (before cryptographic use) |
| Revoke | Step N-1 in every lifecycle vector |
| Destroy | Last step of every lifecycle vector |

## Operations deliberately omitted

| Omitted | Reason |
|---|---|
| Register, Import, Export | Key import/export format is version-independent; covered by dedicated regression vectors (`import_key`, `register_export`) |
| ReKey, ReKeyKeyPair | Complex multi-step logic with 20+ dedicated regression vectors already |
| Certify, Validate | Certificate chain operations; covered by `certify_validate`, `certify_chain`, `certify_revoke_validate` regression vectors |
| AddAttribute, ModifyAttribute, DeleteAttribute, SetAttribute | Attribute management; covered by the `attribute_management` regression vector |
| GetAttributeList | Covered by the `get_attribute_list` regression vector |
| RNGSeed | Trivial; no version-specific serialization path |

## Bugs found by these vectors

Running this suite against the server uncovered two genuine server bugs in
`crate/kmip/src/ttlv/enum_lookup.rs`:

1. **`DigitalSignatureAlgorithm` not in forward/reverse lookup tables** — all
   Sign/SignatureVerify vectors for KMIP 1.2–1.4 binary mode failed with
   `"invalid value: integer 0, expected valid DigitalSignatureAlgorithm value"`.
   The enum was not registered in `insert_forward!` / `insert_reverse!`.

2. **`HashingAlgorithm` SHA3 name collision** — `"SHA3256"` appears in both
   `CryptographicAlgorithm` (code 0x20) and `HashingAlgorithm` (code 0x0F).
   The global lookup table returned the wrong code. Fixed by adding a
   tag-aware lookup function (`lookup_enum_code_for_tag`) with a per-tag
   override table.

Two test vector corrections were also made:

- **HKDF not valid in KMIP < 2.0** — `DerivationMethod::HKDF` (0x0A) was added
  in KMIP 2.0; pre-2.0 vectors now use PBKDF2 only.

- **KMIP ≤1.3 GCM auth tag** — `AuthenticatedEncryptionTag` did not exist as a
  separate response field until KMIP 1.4 (§2.1.23). The server concatenates it
  to `Data` for ≤1.3 responses; vectors for those versions assert the field is
  absent and no longer try to capture it.
