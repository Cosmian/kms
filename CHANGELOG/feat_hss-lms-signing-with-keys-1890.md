## Features

- HSS/LMS signing with keys generated and kept in an HSM (PKCS#11 3.1 `CKM_HSS_KEY_PAIR_GEN` / `CKM_HSS`), non-FIPS builds ([#1890](https://github.com/Cosmian/kms/issues/1890)):
    - `CreateKeyPair` with `Cryptographic Algorithm = HSS_LMS`, an `hsm::<slot>::<id>` private key id and the `hss-parameters` vendor attribute (`LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8,...`, 1 to 8 levels) generates a sensitive, non-extractable, non-copyable key pair in the HSM. Software HSS/LMS key pairs stay refused with `Feature_Not_Supported`.
    - `Sign` and `SignatureVerify` run in the HSM; digests are refused (`Invalid_Field`). Signing is refused with an HSS key that is extractable or copyable (`CKA_EXTRACTABLE` or `CKA_COPYABLE` not false), such as a key created outside the KMS, since a copy would reuse one-time keys.
    - `Get Attributes` reports the remaining one-time keys as `Usage Limits` (unit `Object`); an exhausted key is refused with `Permission_Denied`. The object cache is refreshed after each HSM signature with usage limits, so the count is never stale.
    - CLI: `ckms pqc keys create -a hss-lms --hss-parameters <LEVELS> hsm::<slot>::<id>` creates the key pair on the HSM.
    - Web UI: the PQC key creation form offers `HSS/LMS (HSM only)` with the HSM private key id and parameter set fields.
    - Docs: how-to [Signing with HSS/LMS keys kept in an HSM](documentation/docs/hsm_support/hsm_hss_lms_signing.md); Luna page states that HSS keys must never be cloned, backed up or restored.
