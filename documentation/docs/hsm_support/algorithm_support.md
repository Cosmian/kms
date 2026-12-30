# Algorithms supported by each HSM model

This page compares PKCS#11 algorithm and capability coverage across the HSM models natively
integrated by Eviden KMS: **SoftHSM2**, **Kryoptic**, **Proteccio**, **Crypt2Pay**, **Utimaco**,
**AWS CloudHSM**, **GCP Cloud HSM**, **Azure Cloud HSM**, **SmartCard HSM**, and **Thales Luna**.
All models share the same `BaseHsm` implementation (`crate/hsm/base_hsm`); per-model differences
come from (a) real PKCS#11 mechanism availability on the device/library, and (b) a small set of
vendor-specific behavioral quirks captured in each model's `HsmCapabilities`
(`crate/hsm/<model>/src/lib.rs`).

The [Idemia SPHERE](idemia_sphere.md) model has no column: the Idemia HSM Simulator in `NON_FIPS` mode forwards
every call to SoftHSM2, so it has the SoftHSM2 profile, and `test_hsm_idemia_sphere_all` runs the same shared steps.

![One BaseHsm implementation, per-model capability profiles, ten PKCS#11 back ends](diagrams/algorithm_support_overview.svg)

Legend:

- ✅ **Proven** — exercised by the shared cross-backend test suite
  (`crate/hsm/base_hsm/src/tests_shared.rs`), run per model in `crate/hsm/<model>/src/tests.rs`'s
  `test_hsm_<model>_all` (and individually-runnable sibling tests).
- 📄 **Documented** — confirmed supported by the vendor's PKCS#11 documentation, not yet exercised
  by this repository's test suite for that model.
- ❌ **Not supported** — confirmed absent, either by vendor documentation or by a `HsmCapabilities`
  flag.
- ⚠️ **Known issue** — vendor-documented as supported, but currently blocked in this environment;
  see the note under the table.
- — **Not tested** — not exercised by this model's test suite, and no vendor documentation was
  checked for it.

## Key generation

| Algorithm / curve | SoftHSM2 | Kryoptic | Proteccio | Crypt2Pay | Utimaco | AWS CloudHSM | GCP Cloud HSM | Azure Cloud HSM | SmartCard HSM | Thales Luna |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| AES-128/192/256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| RSA-2048 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | ✅ | ✅ |
| EC P-224 | ✅ | ❌ | 📄 | ⚠️ | 📄 | ✅ | — | 📄 | 📄 | ✅ |
| EC P-256 | ✅ | ✅ | 📄 | ⚠️ | 📄 | ✅ | — | 📄 | 📄 | ✅ |
| EC P-384 | ✅ | ✅ | 📄 | ⚠️ | 📄 | ✅ | — | 📄 | 📄 | ✅ |
| EC P-521 | ✅ | ✅ | 📄 | ⚠️ | 📄 | ✅ | — | 📄 | 📄 | ✅ |
| EC secp256k1 (non-fips) | ✅ | 📄 | 📄 | 📄 | 📄 | 📄 | — | 📄 | 📄 | — |
| EC secp192k1 (non-fips) | ✅ | 📄 | 📄 | 📄 | 📄 | 📄 | — | — | 📄 | — |
| EC Brainpool / FRP256v1 | ❌ | ❌ | 📄 | 📄 | ❌ | ❌ | — | — | ❌ | — |
| Ed25519 | ✅ | ✅ | ❌ | 📄 | 📄 | ✅ | — | 📄 | 📄 | ✅ |
| Ed448 | ✅ | ❌ | ❌ | 📄 | 📄 | ✅ | — | — | 📄 | ✅ |

## Encryption mechanisms

| Mechanism | SoftHSM2 | Kryoptic | Proteccio | Crypt2Pay | Utimaco | AWS CloudHSM | GCP Cloud HSM | Azure Cloud HSM | SmartCard HSM | Thales Luna |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| AES-GCM | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 📄 | ✅ |
| AES-CBC (+ multi-round) | ✅ | ✅ | 📄 | 📄 | 📄 | ✅ | ✅ (single-round) | ✅ (single-round) | ✅ | ✅ |
| RSA PKCS#1 v1.5 | ✅ | ✅ | ✅ | ✅ | ✅ | 📄 | — | 📄 | ✅ | ✅ |
| RSA-OAEP (SHA-256), direct `Encrypt`/`Decrypt` | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ | ✅ | ✅ |
| RSA-OAEP (SHA-1), direct `Encrypt`/`Decrypt` (non-fips) | ✅ | — | — | — | — | — | — | — | — | — |
| RSA-OAEP key wrap (`C_WrapKey`/`C_UnwrapKey`) | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | ❌ | ✅ |

## Signing mechanisms

| Mechanism | SoftHSM2 | Kryoptic | Proteccio | Crypt2Pay | Utimaco | AWS CloudHSM | GCP Cloud HSM | Azure Cloud HSM | SmartCard HSM | Thales Luna |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| RSA PKCS#1 v1.5 (SHA-1/256/384/512) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ (SHA-256) | ✅ | ✅ |
| RSA-PSS (SHA-256/384/512) | ✅ | ✅ | 📄 | 📄 | 📄 | 📄 | — | 📄 | 📄 | ✅ |
| ECDSA (raw `CKM_ECDSA` and/or combined `CKM_ECDSA_SHA*`) | ✅ | ✅ | 📄 | ⚠️ | 📄 | ✅ | — | 📄 (P-256/P-384 only) | 📄 | ✅ |
| ECDSA secp256k1 (non-fips) | ✅ | 📄 | 📄 | 📄 | 📄 | 📄 | — | ❌ | 📄 | — |
| ECDSA secp192k1 (non-fips) | ✅ | 📄 | 📄 | 📄 | 📄 | 📄 | — | ❌ | 📄 | — |
| EdDSA Ed25519 | ✅ | ✅ | ❌ | 📄 | 📄 | ✅ | — | ❌ | 📄 | ✅ |
| EdDSA Ed448 | ✅ | ❌ | ❌ | 📄 | 📄 | ✅ | — | ❌ | 📄 | ✅ |
| HSS/LMS key generation and signing (`CKM_HSS_KEY_PAIR_GEN`, `CKM_HSS`, PKCS#11 3.1 §6.14, non-fips) | ❌ | ❌ | — | — | ❌ | — | — | — | — | 📄 |

!!! warning Crypt2Pay EC/RSA key generation: known, currently blocked issue
    Crypt2Pay's own PKCS#11 API User Guide documents `CKM_RSA_PKCS_KEY_PAIR_GEN` and
    `CKM_ECDSA_KEY_PAIR_GEN` (plus an extensive curve list: NIST P-192/224/256/384/521,
    secp256k1, Brainpool P192–P512, FRP256v1, Ed25519/Ed448) as supported mechanisms. On the
    unit tested against in this repository, `C_GenerateKeyPair` for both mechanisms returns
    `CKR_MECHANISM_INVALID` (raw PKCS#11 probe, confirmed outside the KMS). The vendor guide
    notes some features require activation of a PKCS11/ENCRYPT license option — this is believed
    to be an un-activated option or device-specific configuration on that unit, not a KMS defect.
    Crypt2Pay's shared RSA/AES/encrypt/sign test coverage above does not depend on live key
    generation succeeding for those two mechanisms and continues to pass.

!!! note SoftHSM2 RSA-OAEP: SHA-1 only
    SoftHSM2 (2.6.1 and 2.7.0, `MechParamCheckRSAPKCSOAEP` in `SoftHSM.cpp`) accepts
    `CKM_RSA_PKCS_OAEP` only with `hashAlg = CKM_SHA_1`, `mgf = CKG_MGF1_SHA1`, `source =
    CKZ_DATA_SPECIFIED` and an empty label given as `pSourceData = NULL`; anything else returns
    `CKR_ARGUMENTS_BAD`. OAEP with SHA-256, the only OAEP digest of the FIPS build, is therefore
    refused by the token (`test_hsm_softhsm2_rsa_oaep_sha256_rejected`, test vector
    `test_vectors/hsm/resident_rsa2048_encrypt_oaep_sha256`). OAEP with SHA-1 works in the non-fips
    build (`test_hsm_softhsm2_rsa_oaep_encrypt`, `test_hsm_softhsm2_multi_threaded_rsa_encrypt_decrypt_test`,
    test vector `test_vectors/hsm/resident_rsa2048_encrypt_oaep_sha1`). RSA-OAEP **key wrap** stays
    disabled on SoftHSM2 (`rsa.supports_oaep_key_wrap: false`): it would work with SHA-1 only.

!!! note Kryoptic 1.5.2: P-224 and Ed448 key generation confirmed unsupported
    Live-verified against Kryoptic 1.5.2 (`cargo build --features standard`, this repository's
    pinned build): `C_GenerateKeyPair(CKM_EC_KEY_PAIR_GEN)` for curve P-224 fails with
    `CKR_DEVICE_ERROR` ("Return code: 5"), while P-256/P-384/P-521 succeed without issue —
    isolated by testing each curve individually. Similarly, `C_Sign(CKM_EDDSA)` on an Ed448 key
    fails with `CKR_MECHANISM_PARAM_INVALID` ("Return code: 113") while Ed25519 signs
    successfully with the same mechanism. `base_hsm`'s shared `generate_ec_keypair`,
    `ecdsa_sign_all_curves_and_hashes`, and `eddsa_sign_all_curves` test functions
    capability-probe per curve (skip-and-warn on failure) rather than hard-failing the whole
    test, so a per-curve gap on one backend does not block the rest of the suite.

!!! note Thales Luna: `CKA_SENSITIVE`, AES-GCM, and FIPS-mode IV
    Luna rejects an explicit `CKA_SENSITIVE=false` with `CKR_ATTRIBUTE_VALUE_INVALID`, so the KMS
    omits `CKA_SENSITIVE` on Luna and controls exportability with `CKA_EXTRACTABLE` only. The Luna
    Client exports the PKCS#11 3.0 message-based encryption functions, but `C_MessageEncryptInit`
    fails for AES-GCM (`CKR_FUNCTION_NOT_SUPPORTED`); the KMS uses classic `C_EncryptInit`
    AES-GCM instead. In FIPS mode, Luna generates the AES-GCM IV itself and appends it to the
    output; the KMS uses that IV with firmware 7.9.3 or later (96-bit IV) and rejects the 16-byte
    IV of older firmware. This FIPS behavior follows the Thales documentation and has not been
    exercised on a FIPS-mode partition.

!!! note Azure Cloud HSM: limits of the vendor's PKCS#11 library
    The rows above follow the Azure Cloud HSM *PKCS#11 Integration Guide* (a PKCS#11 v2.40
    library, `libazcloudhsm_pkcs11.so`). It lists key generation for NIST P-192/P-224/P-256/P-384/
    P-521 and secp256k1, plus Ed25519/X25519 through `CKM_EC_KEY_PAIR_GEN`, but states that **only
    P-256 and P-384 are supported for sign/verify** and its sign/verify mechanism table has no
    `CKM_EDDSA`; ECDSA with secp256k1/secp192k1 and EdDSA are therefore ❌ for signing even where
    key generation is documented. Sign Recover and Verify Recover are not supported. The guide's
    curve list has no Brainpool/FRP256v1 or secp192k1, although Microsoft's HSM-level
    *Supported cryptographic algorithms* page names them (non-FIPS); those rows stay — because the
    two vendor documents disagree and this repository has not exercised them. The firmware also
    does not store `CKA_START_DATE`/`CKA_END_DATE`, which is why HSM keys cannot carry an
    Activation or Deactivation Date there (see the quirks table); auto-rotation is unaffected, its
    schedule lives in `CKA_LABEL`.

## Key wrapping and key agreement

These mechanisms move a key out of, or protect a key with, the HSM: the export of a sensitive HSM
key by `C_WrapKey` ([KMIP operations on HSM keys](hsm_kmip_operations.md#get---export)), a software AES or
RSA key wrapped by an HSM key encryption key, and the `ecdh-aes-key-wrap` key encryption key
(see [EC key encryption key (ECDH)](hsm_ecdh_kek.md)).
`wrap_key_through_hsm_trait` (`crate/hsm/base_hsm/src/tests_shared.rs`) wraps an extractable AES-256 key with every
mechanism the slot offers and opens the result.

| Mechanism | SoftHSM2 | Kryoptic | Proteccio | Crypt2Pay | Utimaco | AWS CloudHSM | GCP Cloud HSM | Azure Cloud HSM | SmartCard HSM | Thales Luna |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| AES-KW (`CKM_AES_KEY_WRAP`) | ✅ | ✅ | — | ✅ (size only) | — | — | — | — | — | — |
| AES-KWP (`CKM_AES_KEY_WRAP_KWP`) | ✅ | ✅ | — | ⚠️ | — | — | — | — | — | — |
| RSA-OAEP SHA-256 `C_WrapKey` | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | ❌ | ✅ |
| RSA-OAEP SHA-1 `C_WrapKey` (non-fips) | ❌ | ✅ | — | ✅ | — | — | ❌ | — | ❌ | — |
| `CKM_RSA_AES_KEY_WRAP` `C_WrapKey` | ❌ | ❌ | — | ✅ (RSA-2048) | — | — | ❌ | — | ❌ | — |
| ECDH key encryption key (`CKM_ECDH1_DERIVE` + `CKD_SHA256_KDF`, extractable derived key, `CKM_AES_KEY_WRAP`) | ❌ | ✅ | — | ✅ | — | — | — | — | — | — |

- AES-KW and AES-KWP are checked in software against a key of known value. On Crypt2Pay the token refuses
  a known-value key, so only the wrapped size (40 bytes for an AES-256 key) is checked.
- Kryoptic 1.5.2 does not list `CKM_RSA_AES_KEY_WRAP`; SoftHSM2 lists it, but accepts the OAEP parameters it carries
  with SHA-1 only, like direct OAEP. The KMS refuses it up front where `rsa.supports_oaep_key_wrap` is false
  (SoftHSM2, GCP Cloud HSM, SmartCard HSM).
- The `ecdh-aes-key-wrap` key encryption key (`test_hsm_ecdh_kek`) passes against the real Crypt2Pay HSM (FIPS and non-FIPS builds) and Kryoptic 1.5.2 (non-FIPS build). On SoftHSM2
  the `C_DeriveKey` of the derived AES key fails with `CKR_MECHANISM_PARAM_INVALID`, so the test skips itself there and on the
  Idemia simulator, which has a SoftHSM2 backend. The other models are not tested. The Crypt2Pay result was obtained with a P-256 key encryption key, before the move to P-384.
- Crypt2Pay advertises a maximum RSA modulus of 2048 bits for `CKM_RSA_AES_KEY_WRAP` in `C_GetMechanismInfo`: the
  test key pair is RSA-2048. The `rsa-aes-key-wrap` test (`test_hsm_rsa_aes_key_wrap_kek`) passes against the Crypt2Pay simulator, in FIPS and non-FIPS builds. It also passes against Kryoptic 1.5.2 (non-FIPS build).
- SHA-1 variants are refused in FIPS builds.
- Utimaco also runs `wrap_key_through_hsm_trait` and passes in CI, but the CI log does not record which variants the
  simulator offers: its cells stay —.

!!! warning Crypt2Pay AES-KWP: to confirm on the hardware
    The Crypt2Pay simulator returns 40 bytes for an AES-256 key wrapped with `CKM_AES_KEY_WRAP_KWP`, the length RFC 5649
    gives, but this repository does not open the block (see above). Test notes from a real Crypt2Pay report 32 bytes for
    a 32-byte key with both `CKM_AES_KEY_WRAP_PAD` and `CKM_AES_KEY_WRAP_KWP`, not the RFC 5649 format. Until a run on
    the hardware settles it, prefer an RSA wrapping key to export a sensitive key (RSA-OAEP or `CKM_RSA_AES_KEY_WRAP`,
    both opened in the Crypt2Pay simulator run). AES-KW and AES-KWP output under a Crypt2Pay AES key is size-checked only,
    and importing it back unwraps it through the HSM, a path not verified on this token.
    The `CKM_AES_KEY_WRAP_PAD` column of the quirks table reflects `aes.key_wrap_pad_is_rfc5649`.

## Key derivation and distribution

These rows cover [deriving and distributing keys between HSMs](hsm_key_derivation_distribution.md): the KMIP `Derive Key` operation with the `NIST800-108-C` method runs **inside** the HSM, and the derived key leaves it only wrapped under a distribution key. The standards that define each row:

- **Derivation**: counter-mode KDF of [NIST SP 800-108r1](https://csrc.nist.gov/pubs/sp/800/108/r1/final) (`NIST SP 800-108r1-upd1`, "KDF in Counter Mode"), with AES-CMAC as the pseudorandom function ([NIST SP 800-38B](https://csrc.nist.gov/pubs/sp/800/38/b/upd1/final)). PKCS#11 mechanism `CKM_SP800_108_COUNTER_KDF`, defined in [PKCS#11 v3.0](https://docs.oasis-open.org/pkcs11/pkcs11-curr/v3.0/os/pkcs11-curr-v3.0-os.html) ("SP 800-108 Key Derivation" in the Current Mechanisms specification, next to the feedback and double-pipeline variants); the v2.40 Current Mechanisms specification does not mention SP 800-108. The PRF mechanism `CKM_AES_CMAC` is in v2.40.
- **Wrapping of the derived key**: AES-KWP, [RFC 5649](https://www.rfc-editor.org/rfc/rfc5649) (NIST SP 800-38F), under a distribution key provisioned on every HSM by a key ceremony.
- **Key templates**: `CKA_DERIVE_TEMPLATE`, `CKA_UNWRAP_TEMPLATE`, `CKA_TRUSTED` and `CKA_WRAP_WITH_TRUSTED` are PKCS#11 attributes (v2.40 and v3.0) that bind what a key may derive or unwrap.

| Mechanism / capability | Standard | SoftHSM2 | Kryoptic | Proteccio | Crypt2Pay | Utimaco | AWS CloudHSM | GCP Cloud HSM | Azure Cloud HSM | SmartCard HSM | Thales Luna |
| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `CKM_SP800_108_COUNTER_KDF` through `C_DeriveKey`, PRF `CKM_AES_CMAC` (`supports_key_templates`) | NIST SP 800-108r1; PKCS#11 v3.0 | ❌ | ✅ | ✅ | ⚠️ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| `CKA_DERIVE_TEMPLATE` / `CKA_UNWRAP_TEMPLATE` stored by the token (`stores_key_templates`) | PKCS#11 v2.40 / v3.0 | — | ❌ | ❌ | — | — | — | — | — | — | — |
| Template enforced by the firmware (`enforces_key_templates`) | PKCS#11 v2.40 / v3.0 | — | ❌ | ❌ | — | — | — | — | — | — | — |
| `CKA_TRUSTED` distribution key and `CKA_WRAP_WITH_TRUSTED` (`supports_trusted_keys`) | PKCS#11 v2.40 / v3.0 | — | ❌ | ❌ | — | — | — | — | — | — | — |

- Only the counter mode with an AES-CMAC PRF is used. `CKM_SP800_108_FEEDBACK_KDF` and `CKM_SP800_108_DOUBLE_PIPELINE_KDF` are not called.
- ❌ in the first row is the KMS flag, not a statement about the token: a model that keeps the default `KeyDistributionCapabilities` is refused with `HSM <prefix> does not support CKA_DERIVE_TEMPLATE/CKA_UNWRAP_TEMPLATE`. SoftHSM2, Utimaco, AWS CloudHSM, GCP Cloud HSM, Azure Cloud HSM, SmartCard HSM and Thales Luna have not been probed for the mechanism.
- The KMS calls the mechanism through a plain `C_DeriveKey`, so it does not need the PKCS#11 v3.0 function list: a v2.40 library that implements `CKM_SP800_108_COUNTER_KDF` works, and the KMS checks the slot's mechanism list first (see [PKCS#11 v2.40 and v3.0 compatibility](hsm_pkcs11_compatibility.md)). A library without the mechanism is refused with `HSM <prefix> does not support CKM_SP800_108_COUNTER_KDF`.
- `[L]_32` is sent as literal bytes instead of the v3.0 `CK_SP800_108_DKM_LENGTH` parameter, because kryoptic-lib 1.5.2 does not handle that parameter.
- Kryoptic stores neither template (`CKR_ATTRIBUTE_TYPE_INVALID`) and never lets `CKA_TRUSTED` be set, so it gives the KMS-side guarantee only. `hsm_key_distribution` runs in `test_hsm_kryoptic_all` (CI). With no stored templates and no trusted keys, `distribution_kek_requirements` skips its `CKA_UNWRAP_TEMPLATE` and `CKA_TRUSTED` checks and `unwrap_template_enforcement_matches_capability` returns early: those properties are not exercised on Kryoptic.

!!! note Proteccio: measured on the real HSM
    `hsm_key_distribution` passes in `test_hsm_proteccio_all` against a real Proteccio HSM with `supports_key_templates: true`, `stores_key_templates: false`, `enforces_key_templates: false` and `supports_trusted_keys: false`. Its known answers (against OpenSSL KBKDF), derive-and-wrap round trip, derive-only key creation and failure-leaves-no-object steps run in full. As on Kryoptic, the `CKA_UNWRAP_TEMPLATE` and `CKA_TRUSTED` checks of `distribution_kek_requirements` and the template-enforcement step are skipped by the declared flags.
    `C_GenerateKey` with a `CKA_DERIVE_TEMPLATE` returns `CKR_ATTRIBUTE_TYPE_INVALID`, also when the template holds `CKA_SENSITIVE` alone. A user session cannot create a key with `CKA_TRUSTED=TRUE` (`CKR_USER_NOT_LOGGED_IN`), which points to Security Officer gating: `supports_trusted_keys: false` follows from the shared steps provisioning the distribution key from a user session, so a distribution key set trusted by the Security Officer, and the enforcement of `CKA_WRAP_WITH_TRUSTED`, are not measured.

!!! warning Crypt2Pay: the mechanism is listed, derivation is not proven
    The Crypt2Pay library lists `CKM_SP800_108_COUNTER_KDF` (`0x000003ac`) and `CKM_AES_CMAC` in `C_GetMechanismList`, but the shared steps could not be run: a known-value key created with `C_CreateObject` is not usable on the unit tested (`CKR_KEY_HANDLE_INVALID` on derive, objects not found by `CKA_ID`). The model therefore keeps the default and the KMS refuses derivation on it. The six vendor-defined mechanisms the library also lists (`0x80000064`, `0x80000065`, `0x80000066`, `0x80000068`, `0x80000134`, `0x80000135`) are not documented in the material this repository holds.

## Vendor-specific quirks

These are objective, code-level behavioral differences captured in each model's
`HsmCapabilities` (`crate/hsm/<model>/src/lib.rs`), not algorithm availability — `BaseHsm` already
branches on them so KMS operations behave correctly regardless of HSM model.

| Capability | SoftHSM2 | Kryoptic | Proteccio | Crypt2Pay | Utimaco | AWS CloudHSM | GCP Cloud HSM | Azure Cloud HSM | SmartCard HSM | Thales Luna |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| PKCS#11 v3.0 message-based AES-GCM | ❌ | ✅ (default) | ✅ | ❌ | ✅ | ✅ | ❌ | ❌ (v2.40 library) | ✅ | ❌ |
| Caller-supplied AES-GCM IV | ✅ | ✅ (default) | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ | ✅ | ✅ |
| Caller-supplied AES-GCM IV in FIPS builds (IG C.H) | ✅ (not FIPS-validated) | ✅ (not FIPS-validated) | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| RSA-OAEP empty-label source pointer | NULL required | NULL (default) | NULL | NULL | NULL | NULL required | NULL | NULL | NULL | NULL |
| `CKA_START_DATE`/`CKA_END_DATE` (KMIP Activation / Deactivation Date) | ❌ | ✅ (default) | ✅ | ❌ | ✅ | ❌ | ❌ | ❌ | ✅ | ✅ |
| Explicit `CKA_SENSITIVE` on key generation | ✅ | ✅ (default) | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ | ✅ | ❌ |
| Enforces ECDSA digest ≥ curve strength | ❌ | ❌ (default) | ❌ | ❌ | ❌ | ✅ | ❌ | ❌ (default) | ❌ | ❌ |
| `FindObjects` page size | 32 | 10 (default) | 64 | 64 | 64 | 64 | 64 | 64 | 16 | 256 |
| `CKA_LABEL` length limit | none | none (default) | 128 bytes | none | none | none | none | none | none | none |
| RSA-OAEP key wrap accepted (`rsa.supports_oaep_key_wrap`) | ❌ | ✅ (default) | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ (default) | ❌ | ✅ (default) |
| `CKM_AES_KEY_WRAP_PAD` is RFC 5649 (`aes.key_wrap_pad_is_rfc5649`) | ✅ | ❌ (default) | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |

Azure Cloud HSM leaves `aes.gcm.supports_message` at its default (`true`), but `BaseHsm` only
uses message-based AES-GCM when the loaded library also exports the v3.0 message functions
(`HsmLib::supports_message_encrypt`); the Azure v2.40 library does not, so classic
`C_EncryptInit` AES-GCM with an HSM-generated IV is used.

In FIPS builds, an HSM without a usable PKCS#11 v3.0 message API gets AES-GCM with an
HSM-generated IV even when it accepts a caller-supplied IV. Only the SoftHSM2 and Kryoptic
development tokens keep the caller-supplied IV. The Crypt2pay simulator generates no GCM IV,
so its FIPS suite verifies that AES-GCM encryption is rejected rather than bypassing this policy.
`hsm_model = "other"` uses the SoftHSM2 PKCS#11 quirks and follows the same policy as the other
production HSMs: the v3.0 message API is tried first, then a caller-supplied IV in non-FIPS builds and an
HSM-generated IV in FIPS builds. An HSM running in FIPS mode refuses a caller-supplied IV
(`CKR_ACTION_PROHIBITED`), so it requires the FIPS build of the KMS. A library that ignores the IV buffer
is refused, never used with a zero nonce. Use
`key_encryption_key_wrapping_algorithm = "aes-key-wrap-padding"` (see
[Choosing the wrapping algorithm](hsm_wrapping.md#choosing-the-wrapping-algorithm)) on an HSM that generates
no GCM IV.

## Methodology

- ✅ rows are grounded in the shared test functions each model's `test_hsm_<model>_all` actually
  calls (`crate/hsm/<model>/src/tests.rs`), e.g. `generate_ec_keypair`,
  `ecdsa_sign_all_curves_and_hashes`, `rsa_pss_sign_all_algorithms`, `eddsa_sign_all_curves`,
  `aes_cbc_encrypt`. These functions capability-probe per curve/operation (skip-and-warn on
  failure) rather than hard-failing the whole test, so a passing test does not by itself prove
  every curve row: per-curve skips show up as warnings in the test log (e.g. Kryoptic's
  P-224/Ed448).
- CI runs SoftHSM2, Kryoptic, and the Utimaco simulator on every build, and Proteccio and
  Crypt2Pay on upstream builds (`.github/workflows/test-all.yml`). The AWS CloudHSM, GCP Cloud
  HSM, and Azure Cloud HSM jobs are disabled. GCP Cloud HSM's suite covers AES only
  (`generate_aes_key`, `aes_gcm_encrypt`, `aes_cbc_encrypt`); its other algorithm rows are — (not
  tested). Azure Cloud HSM's suite (`test_hsm_azure_cloud_hsm_all`) covers AES/RSA/EC key
  generation, RSA-OAEP encrypt and key wrap, AES-GCM, single-round AES-CBC, RSA SHA-256 PKCS#1
  v1.5 signing, and ECDSA; it does not call the multi-round CBC, RSA PKCS#1 v1.5 encryption,
  RSA-PSS, or EdDSA functions.
- Proteccio, Crypt2Pay, Utimaco, and Azure Cloud HSM call the same shared EC/ECDSA functions
  (Proteccio, Crypt2Pay, and Utimaco also RSA-PSS), but their EC, ECDSA, and RSA-PSS rows stay 📄
  (vendor-documented) until a run's log confirms each curve and digest.
- Thales Luna rows come from the Luna suite (`crate/hsm/luna/src/tests.rs`, also run by
  `mise run test:hsm:luna`) against a Luna Network HSM 7 partition (firmware 7.9.1, Luna Client
  10.9.3, not in FIPS mode), with every curve and digest confirmed in the run log. Luna sits on a
  private network and is not part of CI.
- EC secp256k1/secp192k1 share one generic, curve-agnostic code path in `base_hsm` (no
  vendor-specific branching) and are not part of the shared test suite. SoftHSM2's rows are ✅
  from an end-to-end create/sign/verify run against it; the other models' rows are 📄 or —, even
  where the same model's NIST P-curve rows are ✅.
- Quirks table values come directly from each model's `HsmCapabilities` struct fields
  (`rsa.oaep_requires_source_data_ptr`, `aes.gcm.supports_message`, `supports_key_dates`,
  `ec.enforces_ecdsa_digest_strength`, `max_label_len`, `find_max_object_count`, etc.).
- 📄 rows are sourced from vendor PKCS#11 documentation (Proteccio *Developer's Guide*; Crypt2Pay
  *PKCS#11 API User Guide*; Azure Cloud HSM *PKCS#11 Integration Guide*) for mechanisms not yet
  exercised by this repository's tests.
- The key derivation rows come from each model's `KeyDistributionCapabilities` (`crate/hsm/<model>/src/lib.rs`) and from `hsm_key_distribution` (`crate/hsm/base_hsm/src/tests_shared.rs`), which `test_hsm_kryoptic_all` and `test_hsm_proteccio_all` call. Every other model's `test_hsm_<model>_all` calls `key_distribution_matches_capability` instead: it runs the same suite below the KMS gate, logs the result and passes while the model stays disabled, and fails when the token passes the suite, because the ❌ is then wrong and the model must be reviewed and enabled. The values of a model are set only after the steps pass against it. Pull requests run Kryoptic; Proteccio runs on upstream builds. The page and the code must change together: sync rule 4.22.
- New mechanisms are added with the standard that defines them and, for PKCS#11, the version that introduced it (as in the key derivation section); a mechanism that only a v3.0 library can offer is marked as such.
- ChaCha20/ChaCha20-Poly1305, documented by Crypt2Pay as a vendor extension, is not implemented
  anywhere in `crate/hsm/base_hsm` and is therefore out of scope for this table (a KMS-side gap,
  not an HSM limitation).
- If you spot a mismatch, or extend test coverage for a 📄 or — row, please open an issue or PR
  updating this page.

## See also

- [Keys stored in the HSM](hsm_operations.md) — HSM keys, HSM admins, and the pages on [authorization](hsm_authorization.md),
  [wrapped keys](hsm_wrapping.md), [KMIP operations on HSM keys](hsm_kmip_operations.md) and [PKCS#11 v2.40 and v3.0 compatibility](hsm_pkcs11_compatibility.md): KMIP-operation-level mechanism documentation
  (message sizes, CLI examples, delegation details).
- [Connecting several HSMs](multi_hsm.md) — platform support matrix and multi-instance configuration.
- [SoftHSM2 setup](softhsm2.md) · [Kryoptic setup](kryoptic.md) · [Proteccio setup](proteccio.md) ·
  [Crypt2Pay setup](crypt2pay.md) · [Utimaco setup](utimaco.md) ·
  [AWS CloudHSM setup](aws_cloudhsm.md) · [GCP Cloud HSM setup](gcp_cloud_hsm.md) ·
  [Azure Cloud HSM setup](azure_cloud_hsm.md) ·
  [SmartCard HSM setup](sc_hsm.md) · [Thales Luna setup](luna.md)
