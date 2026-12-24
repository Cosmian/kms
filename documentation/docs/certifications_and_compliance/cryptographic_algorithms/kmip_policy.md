# KMIP algorithm policy (server-side)

The `cosmian_kms_server` crate can enforce a KMIP algorithm policy at request entry points (and on retrieved keys).

The policy selector is `kmip.policy_id`.

You can also set it via:

- CLI: `--kmip-policy-id` (case-insensitive)
- Env var: `KMS_POLICY_ID`

Accepted values (case-insensitive):

- `DEFAULT`: enforce the built-in conservative allowlists.
- `CUSTOM`: enforce the allowlists you provide under `[kmip.allowlists]` (use with caution).
- `PQC`: enforce the built-in post-quantum allowlists (no classical asymmetric keys, AES-256, SHA-384 and above). See [What the `PQC` policy enforces](#what-the-pqc-policy-enforces).

![KMIP algorithm policy: policy_id selects the allowlists applied to each request](diagrams/kmip_policy_overview.svg)

## Enabling the default policy

If `kmip.policy_id` is unset, the KMIP policy layer is disabled.

To explicitly select the built-in default policy, set `kmip.policy_id = "DEFAULT"` in `kms.toml` (or pass it on the command line):

```toml
[kmip]
policy_id = "DEFAULT"
```

CLI:

```sh
cosmian_kms --kmip-policy-id DEFAULT
```

Env var:

```sh
export KMS_POLICY_ID=DEFAULT
```

## Policies to use with caution

- `CUSTOM`: enforces the allowlists under `[kmip.allowlists]`. Misconfiguration can unintentionally allow weak choices or, conversely, deny most operations (e.g., if you set an empty list `[]`).

Notes:

- When `kmip.policy_id = "DEFAULT"`, any `[kmip.allowlists]` values in the configuration file are ignored (the server uses the built-in defaults).
- When `kmip.policy_id = "CUSTOM"` and an allowlist key is omitted, that parameter is not restricted by an allowlist.

## What the `DEFAULT` policy enforces

The `DEFAULT` policy is a conservative (ANSSI/NIST/FIPS-aligned) allowlist.
It constrains KMIP requests by validating their declared cryptographic parameters and, when applicable, the characteristics of the referenced keys.

In particular, it allowlists:

- Cryptographic algorithms (all builds): `AES`, `RSA`, `ECDSA`, `ECDH`, `EC`, `HMACSHA256`, `HMACSHA384`, `HMACSHA512`, `Ed25519`, `MLKEM_512`, `MLKEM_768`, `MLKEM_1024`, `X25519MLKEM768`, `MLDSA_44`, `MLDSA_65`, `MLDSA_87`, and the twelve SLH-DSA parameter sets (`SLHDSA_SHA2_128s` to `SLHDSA_SHAKE_256f`)
- Cryptographic algorithms (non-FIPS builds only): `ChaCha20Poly1305`, `SHAKE128`, `SHAKE256`, `ConfigurableKEM`, `X448MLKEM1024`, `HSS_LMS`
- Hash functions: `SHA256`, `SHA384`, `SHA512`, `SHA3256`, `SHA3384`, `SHA3512`
- Signature algorithms: `SHA256WithRSAEncryption`, `SHA384WithRSAEncryption`, `SHA512WithRSAEncryption`, `RSASSAPSS`, `ECDSAWithSHA256`, `ECDSAWithSHA384`, `ECDSAWithSHA512`
- Curves: `P256`, `P384`, `P521`, `CURVE25519`, `CURVE448`
- Block cipher modes: `GCM`, `CCM`, `CMAC`, `XTS`, `NISTKeyWrap`, `AESKeyWrapPadding`, `GCMSIV`
- Padding methods: `OAEP`, `PSS`, `PKCS5`
- MGF hashes: `SHA256`, `SHA384`, `SHA512`
- Mask generators: `MGF1`

A `ConfigurableKEM` hybrid key (for example ML-KEM-768/P-256) is checked component by component, at creation and on every use: its ML-KEM variant against the algorithm allowlist and its curve against the curve allowlist.

It also enforces key-size constraints:

- RSA key sizes: `3072`, `4096` (in addition to baseline structural constraints)
- AES key sizes: `128`, `192`, `256`

Baseline constraints (independent from the allowlists):

- RSA keys smaller than 2048 bits are always rejected when the policy layer is enabled.

## What the `PQC` policy enforces

The `PQC` policy is a strict post-quantum allowlist. It refuses classical asymmetric keys (RSA, EC, ECDSA, ECDH,
Ed25519), AES keys below 256 bits and hashes below SHA-384. Like `DEFAULT`, it is enforced on every use,
not only at creation: **stored RSA, EC and AES-128 keys are refused** while it is active, so migrate or
re-wrap them before enabling it (see [Migrating to post-quantum cryptography](../../use_cases/pqc_migration.md)).
Any `[kmip.allowlists]` values in the configuration file are ignored.

NIST category 1 parameter sets (ML-KEM-512, ML-DSA-44, SLH-DSA-128) are excluded to match the AES-256 and SHA-384 level.

- Cryptographic algorithms (all builds): `AES`, `HMACSHA384`, `HMACSHA512`, `MLKEM_768`, `MLKEM_1024`, `X25519MLKEM768`, `MLDSA_65`, `MLDSA_87`, `SLHDSA_SHA2_192s`, `SLHDSA_SHA2_192f`, `SLHDSA_SHA2_256s`, `SLHDSA_SHA2_256f`, `SLHDSA_SHAKE_192s`, `SLHDSA_SHAKE_192f`, `SLHDSA_SHAKE_256s`, `SLHDSA_SHAKE_256f`
- Cryptographic algorithms (non-FIPS builds only): `X448MLKEM1024`, `HSS_LMS` (verify-only). `ConfigurableKEM` keys are refused: a key with only a classical component carries no ML-KEM algorithm to check
- Hash functions: `SHA384`, `SHA512`, `SHA3384`, `SHA3512`
- Signature algorithms: none (every KMIP digital signature algorithm is RSA, ECDSA or DSA)
- Curves: `P256`, `P384`, `P521`, `CURVE25519`, `CURVE448` (needed by the hybrid KEM components; standalone EC keys are refused by the algorithm allowlist)
- Block cipher modes: `GCM`, `CCM`, `CMAC`, `XTS`, `NISTKeyWrap`, `AESKeyWrapPadding`, `GCMSIV`
- AES key sizes: `256`
- Padding methods, RSA key sizes, MGF hashes, mask generators: none

## Custom allowlists (`CUSTOM`)

When `kmip.policy_id = "CUSTOM"`, the policy layer uses the allowlists under `[kmip.allowlists]`.

All allowlists follow these semantics:

- omitted key: no allowlist restriction for that parameter
- empty list `[]`: deny everything for that parameter
- non-empty list: allow only listed values

Allowlists are config-file only (there are no per-allowlist CLI flags).

### Allowlist keys

`[kmip.allowlists]` supports:

- `algorithms`: KMIP `CryptographicAlgorithm` (e.g. `"AES"`, `"RSA"`)
- `hashes`: KMIP `HashingAlgorithm` (e.g. `"SHA256"`)
- `signature_algorithms`: KMIP `DigitalSignatureAlgorithm` (e.g. `"RSASSAPSS"`)
- `curves`: KMIP `RecommendedCurve` (e.g. `"P256"`, `"CURVE25519"`)
- `block_cipher_modes`: KMIP `BlockCipherMode` (e.g. `"GCM"`)
- `padding_methods`: KMIP `PaddingMethod` (e.g. `"OAEP"`, `"PSS"`, `"PKCS1v15"`, `"PKCS5"`)
- `rsa_key_sizes`: RSA key sizes in bits (strings): `"2048"`, `"3072"`, `"4096"`
- `aes_key_sizes`: AES key sizes in bits (strings): `"128"`, `"192"`, `"256"`, and optionally `"512"` for some AES-XTS client encodings
- `mgf_hashes`: KMIP `HashingAlgorithm` for MGF1 (e.g. `"SHA256"`)
- `mask_generators`: KMIP `MaskGenerator` (e.g. `"MGF1"`)

Values are matched case-insensitively against the KMIP enum display names.

### Example: AES-GCM only

```toml
[kmip]
policy_id = "CUSTOM"

[kmip.allowlists]
algorithms = ["AES"]
block_cipher_modes = ["GCM"]
aes_key_sizes = ["256"]
```

### Example: RSA-OAEP with RSA-3072+

```toml
[kmip]
policy_id = "CUSTOM"

[kmip.allowlists]
algorithms = ["RSA"]
padding_methods = ["OAEP"]
hashes = ["SHA256", "SHA384", "SHA512"]
mask_generators = ["MGF1"]
mgf_hashes = ["SHA256", "SHA384", "SHA512"]
rsa_key_sizes = ["3072", "4096"]
```
