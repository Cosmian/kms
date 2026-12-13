# KMIP operations on HSM keys

Some KMIP operations can be performed directly via the KMS server API on the HSM keys.

![KMIP operations on HSM keys and the PKCS#11 calls behind them](diagrams/hsm_kmip_operations_overview.svg)

## Create

Create a new key in the HSM. The key unique must be provided on the request and must follow the
`hsm::<slot_number>::<key_identifier>` format described in [HSM keys](hsm_operations.md#hsm-keys).
Only HSM admin users can create keys directly in the HSM (see [HSM admin](hsm_operations.md#hsm-admin)).

AES and RSA keys are supported; `CreateKeyPair` also creates EC key pairs on NIST curves.

When creating an RSA key, the `key_identifier` will be that of the private key. The corresponding public key will be
automatically created and stored in the HSM with the same `key_identifier` but with the `_pk` suffix, for example,
the public key of the `hsm::1::mykey` private key will be created with a unique identifier `hsm::1::mykey_pk`.

Create an RSA 4096-bit key on the HSM slot 4, with the KMS CLI:

```shell
❯ ckms rsa keys create --size_in_bits 4096 hsm::4::my_rsa_key
The RSA key pair has been created.
      Public key unique identifier: hsm::4::my_rsa_key_pk
      Private key unique identifier: hsm::4::my_rsa_key
```

Create an AES 256-bit key on HSM slot 4, with the KMS CLI:

```shell
❯ ckms sym keys create --algorithm aes --number-of-bits 256 hsm::4::my_aes_key
The symmetric key was successfully generated.
   Unique identifier: hsm::4::my_aes_key
```

!!! info HSM-delegated EC key generation
    Elliptic curve key pairs can also be created directly on the HSM, using the same `ec keys
    create` CLI command as for software keys. The FIPS-approved NIST curves supported by the HSM
    integration are P-256 (legacy), P-384 (default), and P-521 — the same curves accepted by
    `--curve nist-p256/nist-p384/nist-p521`. With the `non-fips` build feature,
    Ed25519 and Ed448 (for `EdDSA` signing) and X25519 (for ECDH key agreement) are also
    supported — see [HSM-delegated `EdDSA` signing](#sign) below. X448 and the non-FIPS NIST
    curves (secp256k1, secp224k1) remain unsupported by the HSM delegation and are
    software-only.

Create an EC P-384 key pair on HSM slot 4, with the KMS CLI:

```shell
❯ ckms ec keys create --curve nist-p384 hsm::4::my_ec_key
The EC key pair has been created.
      Public key unique identifier: hsm::4::my_ec_key_pk
      Private key unique identifier: hsm::4::my_ec_key
```

HSM keys follow the KMIP `Sensitive` attribute, which is `False` when the client omits it (KMIP 2.1 section 4.55):
a key created without `--sensitive` is extractable (`CKA_EXTRACTABLE=true`). Pass `--sensitive` (or
`--sensitive true`) for a key whose private or symmetric material must never leave the HSM
(`CKA_SENSITIVE=true`, `CKA_EXTRACTABLE=false`): the KMS then holds only a metadata stub.
`--sensitive` takes an optional value, so do not put it directly before the key identifier argument
(`ckms ... keys create --sensitive hsm::4::my_key` is rejected): place it before another option.

`--usage` restricts an EC key pair to `sign`, `key-agreement` or `sign-and-key-agreement` (the default):

```shell
ckms ec keys create --curve nist-p384 --usage sign hsm::4::my_sign_key
ckms ec keys create --curve nist-p384 --usage key-agreement hsm::4::my_ecdh_key
ckms ec keys create --curve nist-p384 --usage sign-and-key-agreement hsm::4::my_ec_key2
```

Note: HSM keys do not support object tagging in this release.

### Using pkcs11-tool directly

Keys can also be provisioned directly in the HSM with `pkcs11-tool` (part of OpenSC), bypassing the Eviden KMS
entirely. This is useful for pre-provisioning a master KEK before the KMS server starts, or for HSM models where
the Eviden PKCS#11 integration does not yet support key generation.

The `LABEL` set with `--label` becomes the `<key_identifier>` part of the Eviden KMS unique identifier
`hsm::<slot_number>::<label>`.

#### Step 1 — List available slots

```shell
pkcs11-tool --module /tw/oemDist/libnethsmpkcs11.so --list-slots
```

#### Step 2 — Create an AES key

`--key-type AES:<bytes>` — size in **bytes** (16 = 128-bit, 24 = 192-bit, 32 = 256-bit).

```shell
# AES-128 key on slot 1, label "master_kek"
pkcs11-tool --module /tw/oemDist/libnethsmpkcs11.so \
  --slot 1 \
  --key-type AES:16 \
  --keygen \
  --label master_kek

# AES-256 key on slot 1, label "data_kek"
pkcs11-tool --module /tw/oemDist/libnethsmpkcs11.so \
  --slot 1 \
  --key-type AES:32 \
  --keygen \
  --label data_kek
```

If the slot requires a PIN, add `--login --pin <PIN>` (or `--login` alone to be prompted interactively):

```shell
pkcs11-tool --module /tw/oemDist/libnethsmpkcs11.so \
  --slot 1 \
  --login --pin 1234 \
  --key-type AES:32 \
  --keygen \
  --label data_kek
```

#### Step 3 — Create an RSA key pair

```shell
# RSA-4096 key pair on slot 4, label "my_rsa_key"
pkcs11-tool --module /tw/oemDist/libnethsmpkcs11.so \
  --slot 4 \
  --login --pin 1234 \
  --key-type RSA:4096 \
  --keypairgen \
  --label my_rsa_key
```

The private key label becomes `hsm::4::my_rsa_key` in Eviden KMS. For RSA key pairs, Eviden KMS
appends `_pk` to the label to build the public key identifier: `hsm::4::my_rsa_key_pk`.

#### Step 4 — Verify the objects are visible

Always check for existing objects with the same label before creating a new key — Eviden KMS requires
labels to be unique within a slot and key type:

```shell
pkcs11-tool --module /tw/oemDist/libnethsmpkcs11.so \
  --slot 1 \
  --list-objects
```

The AES key created above will then be addressable in Eviden KMS as `hsm::1::master_kek`
and can immediately be used as a KEK:

```toml
# kms.toml
key_encryption_key = "hsm::1::master_kek"
```

## Activation and Deactivation Dates

An HSM key can carry a KMIP Activation Date and Deactivation Date only on HSMs that store `CKA_START_DATE` and `CKA_END_DATE`: Proteccio, Utimaco, SmartCard HSM, Thales Luna and Kryoptic. SoftHSM2, the generic `other` model, Crypt2Pay, Idemia SPHERE, AWS CloudHSM, Azure Cloud HSM and GCP Cloud HSM refuse a dated request with `Feature_Not_Supported`. Dates have UTC day granularity: a future Activation Date rounds up to the next day, a Deactivation Date is truncated to its day. The KMS computes the key state (Pre-Active, Active, Deactivated) from them on each use. The per-model table and the exact rules are in [HSM keysets reference](../kmip_support/key_rotation/hsm_keysets_reference.md#activation-and-deactivation-dates); auto-rotation does not depend on this support.

## Destroy

Destroy of an HSM key that still wraps objects stored in the KMS database is refused (permission denied), for every owner of those objects: the stored blobs could never be opened again.

Unlike KMS keys, HSM keys must not be revoked before being destroyed. The `Destroy` operation will remove the
key from the HSM.

Only HSM admin users can destroy keys in the HSM. The `Destroy` operation cannot be delegated to non-admin users.

To destroy the key `hsm::4::my_rsa_key`, the following command can be used:

```shell
❯ ckms rsa keys destroy --key-id hsm::4::my_rsa_key
Successfully destroyed the key.
      Unique identifier: hsm::4::mykey
```

To destroy the corresponding public key `hsm::4::my_rsa_key_pk`, the following command can be used:

```shell
❯ ckms rsa keys destroy --key-id hsm::4::my_rsa_key_pk
Successfully destroyed the object.
   Unique identifier: hsm::4::my_rsa_key_pk
```

The same `destroy` command exists for the other key types:

```shell
ckms sym keys destroy --key-id hsm::4::my_aes_key
ckms ec keys destroy --key-id hsm::4::my_ec_key
```

## Get - Export

The `Get` and `Export` operations are used to retrieve the key material from the HSM.
Only HSM admin users, or a user granted the `Get` operation by an HSM admin, can retrieve keys from the HSM.

Private or symmetric keys marked as `sensitive` cannot be retrieved from the HSM.
The public key of a key pair can always be retrieved.

An `hsm-bound` key (see [Deriving and distributing keys between HSMs](hsm_key_derivation_distribution.md)) is exported only as stored, wrapped under its distribution key; an unwrapped export or another wrapping key is refused.

A `sensitive` symmetric key can still leave the HSM wrapped, by `C_WrapKey`, with the mechanism requested in the
Key Wrapping Specification. Only secret keys are offered: PKCS#11 OAEP and AES-KW/KWP wrap secret keys, and
exporting an HSM private key is refused. The wrapping key is either:

- a KMS RSA public key, passed with `--wrap-key-id`: the HSM must hold it as a trusted key whose `CKA_ID` or
  `CKA_LABEL` is the KMS identifier of the public key, on the same slot. The mechanism is RSA-OAEP SHA-256 by
  default, SHA-1 on request (non-FIPS builds only), or `CKM_RSA_AES_KEY_WRAP` when the padding is `None`;
- an HSM AES key or an HSM RSA public key (`<id>_pk`) of the same slot, for which the user needs the `Encrypt`
  operation. The mechanism is AES-KWP by default (`CKM_AES_KEY_WRAP_KWP`), AES-KW with `NISTKeyWrap`.

![Exporting a sensitive HSM key: the HSM wraps it with C_WrapKey](diagrams/hsm_kmip_operations_export-sensitive.svg)

The HSM only wraps keys it allows to be extracted (`CKA_EXTRACTABLE`, `CKA_WRAP_WITH_TRUSTED`); a non-extractable
key is refused as `Sensitive`. Keys created through the KMS with `--sensitive` are non-extractable
(`CKA_EXTRACTABLE=false`) and so cannot be exported this way: create the key outside the KMS (for example with
`pkcs11-tool`) with `CKA_SENSITIVE=true` and `CKA_EXTRACTABLE=true`, or have the HSM administrator provision it.

The result is the raw wrapped block, never TTLV encoded, that the KMS unwraps with the private key or the HSM key
when imported:

```shell
ckms sym keys export --key-id hsm::4::my_aes_key --wrap-key-id my_trusted_pk my_aes_key.json
ckms sym keys import --key-usage encrypt --key-usage decrypt my_aes_key.json my-aes-key
```

Provisioning the trusted key once, then rotating the AES key, goes like this:

![Rotating an HSM-resident AES key under a trusted key](diagrams/hsm_kmip_operations_trusted-rotation.svg)

To export the public key `hsm::4::my_rsa_key_pk` in PKCS#8 PEM format, the following command can be used:

```shell
❯ ckms rsa keys export --key-id hsm::4::my_rsa_key_pk --key-format pkcs8-pem /tmp/pubkey.pem
The key hsm::4::my_rsa_key_pk of type PublicKey was exported to "/tmp/pubkey.pem"
   Unique identifier: hsm::4::my_rsa_key_pk
```

To export the private key `hsm::4::mykey` in PKCS#8 PEM format, the following command can be used:

```shell
❯ ckms rsa keys export --key-id hsm::4::my_rsa_key --key-format pkcs8-pem /tmp/privkey.pem
The key hsm::4::my_rsa_key of type PrivateKey was exported to "/tmp/privkey.pem"
   Unique identifier: hsm::4::my_rsa_key
```

To export the symmetric key `hsm::4::my_aes_key` in raw format (i.e., raw bytes),
the following command can be used:

```shell
❯ ckms sym keys export --key-id hsm::4::my_aes_key --key-format raw /tmp/symkey.raw
The key hsm::4::my_aes_key of type SymmetricKey was exported to "/tmp/symkey.raw"
   Unique identifier: hsm::4::my_aes_key
```

## Derive Key

`DeriveKey` with the `NIST800-108-C` derivation method runs **inside the HSM** (`CKM_SP800_108_COUNTER_KDF`, CMAC-AES-256) from an AES-256 master key whose only usage is Derive Key. The derived key is wrapped under a distribution key provisioned by your ceremony and stored by the KMS as an `hsm-bound` blob; the KMS never sees its bytes. A database base key is refused, as is a model that does not declare `CKA_DERIVE_TEMPLATE`/`CKA_UNWRAP_TEMPLATE` support or that lacks the mechanism. HKDF and the other methods keep running in the KMS. See [Deriving and distributing keys between HSMs](hsm_key_derivation_distribution.md).

## Import into an HSM

`Import` with an `hsm::` unique identifier and Key Wrap Type `Not Wrapped` unwraps an `hsm-bound` blob with `C_UnwrapKey` under the distribution key of the target HSM (the `Encryption Key Information` of the request, on the same slot). The result is a sensitive, non-extractable token key; the plaintext never reaches the KMS. `Extractable=true` and `Replace Existing` are refused. Any other Import into an HSM is still refused. See [Deriving and distributing keys between HSMs](hsm_key_derivation_distribution.md#distribute-the-key).

## Encrypt

Symmetric keys and public keys can be used to encrypt data. Only HSM admin users, or a user granted the `Encrypt`
operation by an HSM admin, can encrypt data with keys stored in the HSM.

For symmetric keys, AES GCM is supported for data encryption; AES-KW (`NISTKeyWrap`) and AES-KWP
(`AESKeyWrapPadding`) are also accepted, for wrapping key material. CKM_RSA_PKCS_OAEP and the now-deprecated, but
still widely used, CKM_RSA_PKCS (v1.5) are supported for RSA keys. The hashing algorithm is fixed to SHA256.

When using RSA, the maximum message size in bytes is:

- PKCS#1 v1.5: (key size in bits / 8) - 11
- OAEP: (key size in bits / 8) - 66

To encrypt a message with the public key `hsm::4::my_rsa_key_pk` and the CKM RSA PKCS OAEP algorithm, the following
command can be used:

```shell
❯ ckms rsa encrypt --key-id hsm::4::my_rsa_key_pk --encryption-algorithm ckm-rsa-pkcs-oaep \
/tmp/secret.txt
The encrypted file is available at "/tmp/secret.enc"
```

To encrypt a message using AES GCM with the symmetric key `hsm::4::my_aes_key`, the following command can be used:

```shell
❯ ckms sym encrypt --key-id hsm::4::my_aes_key --data-encryption-algorithm aes-gcm /tmp/secret.txt
The encrypted file is available at "/tmp/secret.enc"
```

## Decrypt

Symmetric keys and private keys can be used to decrypt data. Only HSM admin users, or a user granted the `Decrypt`
operation by an HSM admin, can decrypt data with keys stored in the HSM.

For symmetric keys, only AES GCM is supported. CKM_RSA_PKCS_OAEP and the now-deprecated, but still widely
used, CKM_RSA_PKCS (v1.5) are supported for RSA keys. The hashing algorithm is fixed to SHA256.

To decrypt a message with the private key
key `hsm::4::hsm::4::my_rsa_key` and the CKM RSA PKCS OAEP algorithm, the following command can be used:

```shell
❯ ckms rsa decrypt --key-id hsm::4::my_rsa_key --encryption-algorithm ckm-rsa-pkcs-oaep \
  --output-file /tmp/secret.recovered.txt /tmp/secret.enc
The decrypted file is available at "/tmp/secret.plain"
```

To decrypt a message using AES GCM with the symmetric key `hsm::4::my_aes_key`, the following command can be used:

```shell
> ckms sym decrypt --key-id hsm::4::my_aes_key --data-encryption-algorithm aes-gcm \
  --output-file /tmp/secret.recovered.txt /tmp/secret.enc
The decrypted file is available at "/tmp/secret.recovered.txt"
```

## Sign

RSA and EC private keys can be used to sign data. Only HSM admin users, or a user granted the
`Sign` operation by an HSM admin, can sign data with keys stored in the HSM.

Two families of RSA signing mechanisms are supported:

- **PKCS#1 v1.5** (`CKM_SHA{1,256,384,512}_RSA_PKCS`): deterministic, the classic RSA signature
  scheme.
- **RSASSA-PSS** (`CKM_SHA{256,384,512}_RSA_PKCS_PSS`): the probabilistic scheme recommended by
  current standards (e.g. FIPS 186-5, RFC 8017). The salt length defaults to the digest length in
  bytes (32 for SHA-256, 48 for SHA-384, 64 for SHA-512) and can be overridden via the KMIP
  `CryptographicParameters.salt_length` field; `salt_length: 0` produces a deterministic PSS
  signature.

The `ckms rsa sign` CLI command always uses RSASSA-PSS with SHA-256, matching the KMS software
signing path. To sign a file with the HSM-resident private key `hsm::4::my_rsa_key`, the following
command can be used:

```shell
❯ ckms rsa sign --key-id hsm::4::my_rsa_key -o /tmp/secret.sig /tmp/secret.txt
The signature is available at "/tmp/secret.sig"
```

To verify the signature with the public key:

```shell
ckms rsa sign-verify --key-id hsm::4::my_rsa_key_pk /tmp/secret.txt /tmp/secret.sig
```

!!! info HSM-delegated RSA-PSS signing
    RSA-PSS signing over HSM-resident keys is delegated end-to-end to the PKCS#11 device: the
    private key never leaves the HSM, and the PSS mechanism parameters (hash algorithm, MGF1
    hash algorithm, salt length) are built from the KMIP request and passed directly to
    `C_Sign` via `CK_RSA_PKCS_PSS_PARAMS`. When the KMIP request carries `digested_data`, the KMS
    uses raw `CKM_RSA_PKCS_PSS` so the supplied digest is signed directly; otherwise it uses the
    matching `CKM_SHA{256,384,512}_RSA_PKCS_PSS` mechanism. This is purely additive: existing
    PKCS#1 v1.5 and OAEP mechanisms, key types, and HSM vendor loaders are unaffected. See
    [ADR-2026-09-05](https://github.com/Cosmian/kms/blob/develop/documentation/adr/2026-09-05-hsm-track-a-rsa-pss-scope-decision.md) for the scope
    decision.

ECDSA signing over an HSM-resident EC private key uses the same `ec sign` CLI command as the
software signing path. The CLI now sends curve-appropriate KMIP `CryptographicParameters`
automatically (`P-256 → ECDSAWithSHA256`, `P-384 → ECDSAWithSHA384`, `P-521 → ECDSAWithSHA512`),
and the HSM path dispatches them to `C_Sign` with `CKM_ECDSA_SHA{256,384,512}`. When `--digested`
is used, the server switches to raw `CKM_ECDSA` so the supplied digest is signed directly instead
of being hashed a second time.

To sign a file with the HSM-resident EC private key `hsm::4::my_ec_key`, the following command
can be used:

```shell
❯ ckms ec sign --key-id hsm::4::my_ec_key -o /tmp/secret.sig /tmp/secret.txt
The signature is available at "/tmp/secret.sig"
```

To verify it with the public key:

```shell
ckms ec sign-verify --key-id hsm::4::my_ec_key_pk /tmp/secret.txt /tmp/secret.sig
```

!!! info HSM-delegated ECDSA signing
    ECDSA signing over HSM-resident EC keys is delegated end-to-end to the PKCS#11 device: the
    private key never leaves the HSM. PKCS#11 ECDSA signatures are the raw, fixed-length `r‖s`
    concatenation; the KMS converts this to the DER `SEQUENCE { r, s }` encoding expected
    elsewhere in the codebase before returning the signature. Depending on the HSM and mechanism
    implementation, ECDSA signatures may be randomized or deterministic (for example RFC 6979);
    both behaviors are valid as long as the returned signature verifies. This is purely additive:
    existing RSA signing mechanisms, key types, and HSM vendor loaders are unaffected. See
    [ADR-2026-09-06](https://github.com/Cosmian/kms/blob/develop/documentation/adr/2026-09-06-hsm-track-a-ec-ecdsa-completion-pbkdf2-deferral.md) for
    implementation details and the PBKDF2 deferral rationale (SoftHSM2, the only backend
    available for end-to-end validation in this environment, does not implement
    `CKM_PKCS5_PBKD2`).

`EdDSA` signing (Ed25519/Ed448) over an HSM-resident Edwards-curve private key is available with
the `non-fips` build feature, using the same `ec sign` CLI command as ECDSA above. Unlike ECDSA,
`EdDSA` is a pure, un-hashed signature scheme (RFC 8032): the raw message is passed directly to
`C_Sign` with `CKM_EDDSA`, with no digest step and no DER re-encoding.

```shell
❯ ckms ec keys create --curve ed25519 hsm::4::my_ed25519_key
The EC key pair has been created.
      Public key unique identifier: hsm::4::my_ed25519_key_pk
      Private key unique identifier: hsm::4::my_ed25519_key

❯ ckms ec sign --key-id hsm::4::my_ed25519_key -o /tmp/secret.sig /tmp/secret.txt
The signature is available at "/tmp/secret.sig"
```

!!! info HSM-delegated `EdDSA` signing (Ed25519/Ed448)
    `EdDSA` signing over HSM-resident Ed25519/Ed448 keys is delegated end-to-end to the PKCS#11
    device via `CKM_EC_EDWARDS_KEY_PAIR_GEN` (key generation) and `CKM_EDDSA` (signing). Unlike
    ECDSA, `EdDSA` is deterministic: signing the same data twice with the same key always
    produces the same signature. Gated behind the `non-fips` build feature, mirroring the
    existing software `EdDSA` gating in `crate::crypto::elliptic_curves::sign` — HKDF and SP
    800-108 KDF are NIST-approved and not affected by this flag. Validated live against a
    `SoftHSM2` 2.6.1 token. HSM-delegated X25519 key generation
    (`CKM_EC_MONTGOMERY_KEY_PAIR_GEN`) is also implemented, but X25519 ECDH key agreement
    (`DeriveKey`), HKDF key derivation, and message-based AEAD are **not yet**
    implemented — no PKCS#11 backend available in this environment (`SoftHSM2`, the Utimaco
    CryptoServer simulator) exposes the required mechanisms for end-to-end validation. This
    remains open, tracked on
    [issue #1157](https://github.com/Cosmian/kms/issues/1157).
