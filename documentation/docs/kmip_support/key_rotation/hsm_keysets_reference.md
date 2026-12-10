# HSM keysets reference

This page describes the identifiers, addressing rules, rotation schedule, attributes and errors of HSM keysets: keys resident on a PKCS#11 HSM that Eviden KMS rotates with `Re-Key`, `Re-Key Key Pair` and the auto-rotation scheduler. For step-by-step instructions see [How to rotate HSM keys](hsm_keysets_how_to.md); for the design rationale see [HSM keysets explained](hsm_keysets_explanation.md).

![HSM keysets: a keyset address selects a generation, the HSM runs the operation](diagrams/hsm_keysets_reference_overview.svg)

## Identifiers

### Unique identifiers

| Object | Unique identifier |
| --- | --- |
| Generation 0 (the original key) | `hsm::<model>::<slot_id>::<key_id>` (the **base UID**) |
| Generation N, N ≥ 1 | `hsm::<model>::<slot_id>::<key_id>@N` |
| Public key of a key pair | private key UID + `_pk`, e.g. `hsm::<model>::<slot_id>::<key_id>@N_pk` |

`<model>` is the HSM instance prefix described in [Connecting several HSMs](../../hsm_support/multi_hsm.md). The older two-segment form `hsm::<slot_id>::<key_id>` is still accepted. The generation number is a signed 32-bit integer; a re-key of generation `2147483647` is rejected with an error instead of overflowing.

Examples from the server tests (two-segment form): `hsm::0::kp` is rotated to `hsm::0::kp@1`, and its public key `hsm::0::kp_pk` to `hsm::0::kp@1_pk`.

### Keyset name

The keyset name (`x-rotate-name`) of an HSM key **must be its base UID**, so a keyset never spans two slots or two HSM instances.

| `x-rotate-name` value for key `hsm::softhsm2::0::my-hsm-key` | Accepted? |
| --- | :---: |
| `hsm::softhsm2::0::my-hsm-key` | ✅ |
| `my-hsm-keyset` (bare name) | ❌ |
| `hsm::softhsm2::0::my-hsm-key@1` (generation suffix) | ❌ |

A refused name returns `Invalid_Field`:

```text
SetAttribute: for HSM keys, rotate_name must be the key's base UID ('hsm::softhsm2::0::my-hsm-key'), not 'my-hsm-keyset'
```

The public keys of a key pair form their own keyset, named `{rotate_name}_pk`, which is the base UID of the generation-0 public key.

### `CKA_LABEL` format

Keyset membership and generation are stored in `CKA_LABEL` as `{rotate_name}::{generation}::{key_id}[@latest]`, where `key_id` is the base key identifier (without `@N`). The label is parsed from the right, so the `::` separators inside `rotate_name` are harmless.

| `CKA_LABEL` | Meaning |
| --- | --- |
| `{key_id}` (or a tag envelope) | Key not in a keyset |
| `{rotate_name}::0::{key_id}@latest` | Generation 0 just after enrollment |
| `{rotate_name}::{N}::{key_id}@latest` | Keyset head after the N-th rotation |
| `{rotate_name}::{N}::{key_id}` | Retired generation |
| `{rotate_name}_pk::{N}::{key_id}_pk[@latest]` | Public key of generation N |

Labels written by the server tests after one automatic rotation of the AES key `hsm::0::k1` and of the RSA key pair `hsm::0::kp`:

| Object | `CKA_LABEL` |
| --- | --- |
| `hsm::0::k1` | `hsm::0::k1::0::k1` |
| `hsm::0::k1@1` | `hsm::0::k1::1::k1@latest` |
| `hsm::0::kp` | `hsm::0::kp::0::kp` |
| `hsm::0::kp@1` | `hsm::0::kp::1::kp@latest` |
| `hsm::0::kp_pk` | `hsm::0::kp_pk::0::kp_pk` |
| `hsm::0::kp@1_pk` | `hsm::0::kp_pk::1::kp_pk@latest` |

Tags set on the key are kept: the keyset label is stored inside the tag envelope described in [HSM key labels and tags](../../hsm_support/tagging.md). The whole label must fit the token's `CKA_LABEL` length limit (see the [vendor quirks table](../../hsm_support/algorithm_support.md#vendor-specific-quirks)).

The **keyset head** is the member with the highest generation. The `@latest` marker is informative; the generation number decides.

## Addressing

A request may name an HSM keyset generation in four forms. The table gives the key each operation uses.

| Address | Encrypt, Sign, MAC | Decrypt | Signature Verify, MAC Verify | Re-Key, Re-Key Key Pair |
| --- | --- | --- | --- | --- |
| `hsm::m::s::k` (bare base UID) | head | each generation, newest to oldest, until one decrypts (some modes refused, see below) | each generation, newest to oldest, until one answers `Valid` | head |
| `hsm::m::s::k@latest` | head | head only | head only | head |
| `hsm::m::s::k@first`, `hsm::m::s::k@0` | generation 0, **only if it is the head** | generation 0 | generation 0 | generation 0, **only if it is the head** |
| `hsm::m::s::k@N`, N ≥ 1 | generation N, **only if it is the head** | generation N | generation N | generation N, **only if it is the head** |

Rules that apply to the table:

- **Retired generations are `Deactivated` for protection.** A generation that is not the head is treated as `Deactivated` for cryptographic operations: Encrypt, Sign and MAC with it fail with `Wrong_Key_Lifecycle_State`, for example `Encrypt: key <uid> is in state Deactivated but operation requires one of [Active]`. Decrypt, Signature Verify and MAC Verify accept every generation.
- **Re-Key of a retired generation is refused.** A Re-Key or Re-Key Key Pair on `@N`, `@first` or `@0` that is not the head fails with `Invalid_Field`; the message contains `is not the latest in its keyset`. A Re-Key on an explicit `@N` that does not exist fails with `Item_Not_Found`: an explicitly addressed generation is never redirected to the head. The bare base UID and `@latest` always rotate the head, even when generation 0 has been destroyed.
- **Verification by a bare name walks the whole keyset.** Signature Verify and MAC Verify try every generation until one answers `Valid`; when none does, the response is `Invalid`, not an error. This applies to SQL and HSM keysets.
- **Decryption by a bare name needs a mode that detects a wrong key.** Without cryptographic parameters it uses AES-GCM or RSA-OAEP with SHA-256, never CBC or PKCS#1 v1.5; an explicit generation (`@N`, `@first`, `@0`) may use CBC or PKCS#1 v1.5. The full rule is in [Bare-name decryption and wrong-key detection](index.md#bare-name-decryption-and-wrong-key-detection).
- **Cryptographic operations run on the token.** Every operation addressed by keyset runs on the HSM. Keep keys non-extractable when their material must not leave the token: metadata retrieval can export extractable keys. On a FIPS build, AES-GCM Encrypt by keyset address fails on an HSM that cannot generate the GCM IV itself (for example SoftHSM2, Kryoptic); see [AES-GCM IVs with HSM keys](../../hsm_support/hsm_aes_gcm_iv.md).
- **Authorization applies to the selected generation.** The caller must hold the operation's grant on the generation the server selects; see [Who can manage and use HSM keys](../../hsm_support/hsm_authorization.md#who-can-manage-and-use-hsm-keys).
- **Resolution is cached.** Keyset lookups are cached for two seconds; a rotation made on another KMS node sharing the HSM becomes visible after that delay. See [RotateNameCache](../../configuration/object-cache.md#rotatenamecache).

## Rotation schedule

The schedule (interval in days and the UTC day the current interval started, the *anchor*) lives in the tagged `CKA_LABEL` of the keyset head (of the private key for a key pair), next to the keyset label and the tags; see [HSM key labels and tags](../../hsm_support/tagging.md). It does not depend on any HSM date support, so it works on every HSM model. `CKA_START_DATE` and `CKA_END_DATE` are not used for the schedule: they hold only the KMIP [Activation and Deactivation Dates](#activation-and-deactivation-dates).

| Action | Effect on the token |
| --- | --- |
| `SetAttribute RotateInterval = n`, n ≥ 86400 | schedule = ⌈n / 86400⌉ days, anchor = today (UTC), written in `CKA_LABEL`; then, if the key is not in a keyset yet, it is enrolled under its base UID (generation-0 label `{base UID}::0::{key_id}@latest`). The dates are not touched |
| `SetAttribute RotateInterval = 0` | auto-rotation disarmed (interval 0, no anchor); keyset membership is kept. `CKA_START_DATE` and `CKA_END_DATE` are not touched |
| `SetAttribute RotateInterval = n`, 0 < n < 86400 | refused, `Invalid_Field` |
| Re-Key (manual or automatic) of a key with a schedule | new key: same interval, anchor = rotation day, written in its `CKA_LABEL` |

### Due rule

The scheduler rotates an HSM key when **all** of the following hold:

1. the key is in a keyset: its `CKA_LABEL` carries the keyset label `{rotate_name}::{generation}::{key_id}`;
2. its schedule has an interval of at least one day and an anchor day;
3. today (UTC) ≥ anchor + interval;
4. the key is the keyset head.

A key whose `CKA_START_DATE` / `CKA_END_DATE` were set by another PKCS#11 application, or as an Activation / Deactivation Date, is never rotated because of them: only a schedule in the label arms rotation. A retired generation keeps its anchor but is never rotated again, so a repeated tick does not rotate twice.

Setting a positive `RotateInterval` through the KMS enrolls the key, so a key armed with `set-rotation-policy --interval` always meets condition 1. A manual Re-Key of a key that has never joined a keyset also enrolls it under its base UID.

**Keys armed by an earlier version.** Earlier releases stored the schedule in the dates (`CKA_START_DATE` = interval start, `CKA_END_DATE` = next rotation). A keyset key that has both dates and no schedule in its label keeps rotating: the schedule is inferred from the two dates (interval = `CKA_END_DATE` − `CKA_START_DATE`, anchor = `CKA_START_DATE`), and the `CKA_END_DATE` is not read as a Deactivation Date. The first rotation, or writing a Deactivation Date, moves the schedule into the label.

**Downgrade.** After a downgrade to a release that stores the schedule in the dates, the schedules armed by this version (in the label only) are not seen: auto-rotation of those keys stops until `RotateInterval` is set again on the downgraded server.

### Activation and Deactivation Dates

`CKA_START_DATE` holds the KMIP Activation Date and `CKA_END_DATE` the Deactivation Date of an HSM key. PKCS#11 dates have day granularity: values are UTC days, and read back at midnight UTC. A future Activation Date is rounded **up** to the next day, so the key is never active earlier than requested; a Deactivation Date is **truncated** to its day. Once the Deactivation Date has passed, the key no longer protects data (encrypt, sign, MAC) but still decrypts and verifies.

Dates are written by `Create`, `Create Key Pair`, `SetAttribute`, `AddAttribute` and `ModifyAttribute`, and only on HSMs that can store them (see [HSM model support](#hsm-model-support)); a dated request to another HSM is refused with `Feature_Not_Supported`. A date is never cleared on the token.

`Re-Key` switches the validity periods: the new generation is activated today (UTC) and the previous generation is deactivated today.

### Scheduler identity and permissions

| Item | Value |
| --- | --- |
| Identity | the first `hsm_admin` entry that is not `*`; `admin` when there is none |
| Permission check | the same `Create` check as a manual Re-Key: when `[roles] crypto_officer_users` (deprecated: `privileged_users`) is set, the identity must be listed there, be the default user or hold a `Create` grant; otherwise every tick fails with `Permission_Denied` |
| Scope | only the keyset head; a failing key does not stop the rotation of the others |
| Renewal warnings | `info!` log events 30, 7 and 1 days before the due day (anchor + interval), as for SQL keys |
| Scheduler activation | see [Enable the scheduler](auto_rotation_policy.md#enable-the-scheduler) |

### HSM model support

| HSM model | Stores Activation / Deactivation Date (`CKA_START_DATE` / `CKA_END_DATE`) |
| --- | :---: |
| Proteccio | ✅ |
| Utimaco | ✅ |
| SmartCard HSM | ✅ |
| Thales Luna | ✅ (default, not exercised in CI) |
| Kryoptic | ✅ (default) |
| SoftHSM2 | ❌ (accepts the write, then fails every read of it) |
| Other (`hsm_model = "other"`) | ❌ (uses the SoftHSM2 profile) |
| Crypt2Pay | ❌ (`CKR_ATTRIBUTE_TYPE_INVALID`) |
| Idemia SPHERE | ❌ |
| AWS CloudHSM | ❌ (`CKR_ATTRIBUTE_TYPE_INVALID`) |
| Azure Cloud HSM | ❌ |
| GCP Cloud HSM | ❌ |

On a ❌ model, `Create`, `Create Key Pair`, `SetAttribute`, `AddAttribute` and `ModifyAttribute` refuse a Deactivation Date or an Activation Date in the future with `Feature_Not_Supported`; an Activation Date of now (sent by the PKCS#11 provider and CNG) is accepted. The flag is `supports_key_dates` in each model's `HsmCapabilities` (`crate/hsm/<model>/src/lib.rs`).

Auto-rotation and keyset addressing do not need HSM date support: the schedule is in `CKA_LABEL`. Only the Activation and Deactivation Dates need an HSM that stores `CKA_START_DATE` and `CKA_END_DATE` on keys; see the `CKA_START_DATE`/`CKA_END_DATE` row of the [vendor quirks table](../../hsm_support/algorithm_support.md#vendor-specific-quirks). Idemia SPHERE, which is not in that table, does not store them either. On these HSMs, setting or creating a key with an Activation or Deactivation Date fails with `Feature_Not_Supported`:

```text
This HSM does not support CKA_START_DATE/CKA_END_DATE on keys
```

Manual and scheduled Re-Key still work on these HSMs, for the algorithms the HSM can generate; the Re-Key date switch is simply skipped.

The `kms.keys.expiring_soon.count` metric does not count HSM keys, and `kms.keys.active.count` does not separate Pre-Active or Deactivated HSM keys from active ones.

## Attribute support

| Request | HSM key behavior |
| --- | --- |
| `SetAttribute RotateName` | must equal the base UID; writes the generation-0 label `{rotate_name}::0::{key_id}@latest` |
| `SetAttribute RotateInterval` > 0 | arms auto-rotation: writes the schedule in `CKA_LABEL`, then enrolls the key under its base UID if it is not in a keyset yet (see [Rotation schedule](#rotation-schedule)) |
| `SetAttribute RotateInterval` > 0 on a public key | refused, `Invalid_Field` (set it on the private key) |
| `SetAttribute RotateInterval` = 0 | disarms auto-rotation (keeps keyset membership; the dates are untouched) |
| `SetAttribute ActivationDate` / `DeactivationDate` | stored in `CKA_START_DATE` / `CKA_END_DATE` at day granularity; `Feature_Not_Supported` on an HSM without date support (see [Activation and Deactivation Dates](#activation-and-deactivation-dates)) |
| `SetAttribute RotateAutomatic` | refused, `Feature_Not_Supported`: use `RotateInterval` to arm or disarm |
| `SetAttribute RotateOffset` | refused, `Feature_Not_Supported` |
| `x-rotate-*` attributes in `Create` / `CreateKeyPair` | refused, `Feature_Not_Supported`; the message asks to set the rotation policy with `SetAttribute` after creation |

## Re-Key and Re-Key Key Pair

| Item | HSM behavior |
| --- | --- |
| Supported keys | AES keys (`Re-Key`, `C_GenerateKey`); RSA and EC key pairs (`Re-Key Key Pair` on the private key, `C_GenerateKeyPair`) |
| Where | same HSM slot as the old key |
| New UID | `{base UID}@{N+1}`; for a pair the public key is that UID + `_pk` |
| Old key | label retired (no `@latest`); Deactivation Date set to today where the HSM stores dates |
| New key | label `…::{N+1}::{key_id}@latest`; schedule re-stamped in the label with the previous interval and anchor today; Activation Date set to today where the HSM stores dates |
| KMIP links | no `ReplacementObjectLink` / `ReplacedObjectLink` |
| Dependent keys | database keys wrapped by the old HSM key (the old public key for a pair) are re-wrapped under the new one |
| `Offset`, `Attributes`, Protection Storage Masks | refused, `Feature_Not_Supported` |
| Permissions | server-level `Create` check, then the per-object `Rekey` permission; for a pair, `Rekey` on the public key too |

## Errors

| Error reason | Cause |
| --- | --- |
| `Item_Not_Found` | the key or keyset does not exist, including a Re-Key on an explicit `@N` that does not exist, or the caller holds no grant at all on it |
| `Object_Not_Found` | `Re-Key Key Pair` cannot retrieve the matching public key, or the caller lacks `Rekey` on that public key |
| `Permission_Denied` | the caller holds some grant on the key but not `Rekey`, or fails the `Create` check |
| `Invalid_Object_Type` | `Re-Key` on a private or public key; `Re-Key Key Pair` on an AES key or a public key. Checked after the `Rekey` permission |
| `Invalid_Field` | `Re-Key` of an addressed generation that is not the head (`is not the latest in its keyset`); keyset name other than the base UID; interval below one day; interval on a public key; generation counter at its maximum |
| `Wrong_Key_Lifecycle_State` | Encrypt, Sign or MAC with a retired generation |
| `Feature_Not_Supported` | `RotateOffset`, `RotateAutomatic`, `x-rotate-*` in Create, Re-Key `Offset`/`Attributes`/masks; bare-name Decrypt with a mode that cannot detect a wrong key |
| `Object_Already_Exists` | generation N+1 already exists on the slot, typically left by a rotation whose label writes did not all succeed; see [Recover from an interrupted rotation](hsm_keysets_how_to.md#recover-from-an-interrupted-rotation) |

## Differences from SQL keysets

| Aspect | SQL keysets | HSM keysets |
| --- | --- | --- |
| Keyset metadata | `x-rotate-*` attributes in the database | `CKA_LABEL` (keyset, tags, rotation schedule) on the token; `CKA_START_DATE` / `CKA_END_DATE` hold the Activation / Deactivation Dates |
| Keyset name | the generation-0 UID | the generation-0 base UID `hsm::<model>::<slot>::<key_id>` |
| Schedule | `x-rotate-interval`, `x-rotate-offset`, `x-rotate-automatic` | `RotateInterval` only, day granularity; due only with a keyset label plus a schedule in it |
| Old key after rotation | `Deactivated` (KMIP state stored) | treated as `Deactivated` for protection; where the HSM stores dates, its Deactivation Date is also set to the rotation day |
| KMIP links | `ReplacedObjectLink` / `ReplacementObjectLink` | none |
| Concurrent re-key | version-conditional commit, loser gets `Conflict` | no object version; see [Concurrent Re-Key and Conflicts](concurrent_rekey.md) |
| Chain discovery | database query | slot scan of `CKA_LABEL` |

!!! warning "Protection checks require live token reads"
    Encrypt, Sign and MAC validate the keyset head against the token, not a cached generation list. Each protection operation scans the slot and reads the keyset metadata; the number of PKCS#11 round trips grows with the number of objects on that slot. Size slots and provision token capacity accordingly. A failed scan is an error, never permission to use a retired key.

SQL keyset behavior is described in [Key Rotation](index.md#keysets) and [Auto-Rotation Policy](auto_rotation_policy.md).
