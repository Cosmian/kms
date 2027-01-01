# Key Rotation

Eviden KMS supports **manual key rotation** for all key types through the
standard KMIP operations:

| KMIP operation   | Applies to                              | CLI command                      |
| ---------------- | --------------------------------------- | -------------------------------- |
| `Re-Key`         | Symmetric keys                          | `ckms sym keys re-key`           |
| `Re-Key Key Pair`| Asymmetric key pairs (RSA, EC, PQC, …)  | `ckms {rsa,ec,pqc} keys re-key`  |
| `ReCertify`      | X.509 certificates                      | `ckms certificates certify --certificate-id-to-re-certify` |

On every rotation the server:

1. Generates a new cryptographic object (or new certificate) under a **fresh UID**.
2. Sets a `ReplacementObjectLink` on the old object pointing to the new UID.
3. Sets a `ReplacedObjectLink` on the new object pointing back to the old UID.
4. Transitions the old key to **Deactivated** if it was **Active** (Deactivation Date = now; KMIP §4.57, transition 6 — see [below](#old-key-deactivated-after-rotation)). A Deactivated or Compromised old key keeps its state and its Deactivation Date.
5. Sets `Rotate Generation` to the old value + 1, `Rotate Date` to now and `Rotate Latest` to `true` on the new object, and `Rotate Latest` to `false` on the old object.

> **Auto-rotation** (scheduler-driven, policy-based) is covered separately in
> [Auto-Rotation Policy](auto_rotation_policy.md).
> **HSM key rotation** is covered in [Rotating HSM keys](hsm.md).
> **Concurrent rotations** of the same object, and the `Conflict` error the
> losing request receives, are explained in
> [Concurrent Re-Key and Conflicts](concurrent_rekey.md).

![Key rotation: Re-Key, Re-Key Key Pair and ReCertify create a linked replacement](diagrams/index_overview.svg)

| To rotate … | Use | Page |
| --- | --- | --- |
| a symmetric key | `Re-Key`: a replacement key whose attributes are copied from the existing key | [Re-Key](_re-key.md) |
| a public/private key pair | `Re-Key Key Pair`: a replacement key pair whose attributes are copied from the existing pair | [Re-Key Key Pair](_re-key_key_pair.md) |
| an X.509 certificate | `ReCertify`: a replacement certificate re-signed from the existing certificate | [Re-Certify](_re-certify.md) |
| automatically, on a schedule | a per-key rotation policy, applied by the background scheduler | [Auto-Rotation Policy](auto_rotation_policy.md) |
| keys stored in an HSM | `Re-Key`, `Re-Key Key Pair` or the scheduler, on an HSM keyset | [Rotating HSM keys](hsm.md) |

---

## State restrictions

Only objects in the following states can be the **source** of a rotation:

| State               | Rotation allowed? | Rationale                                                           |
| ------------------- | :---------------: | ------------------------------------------------------------------- |
| **Active**          | ✅                | Primary valid source state.                                         |
| **Deactivated**     | ✅                | KMIP §6.1.46 permits it; a replacement key should still be issued.  |
| **Compromised**     | ✅                | Rotating a compromised key is the recommended incident response.    |
| **Pre-Active**      | ❌                | Key material was never activated — rotating unused material is premature. |
| **Destroyed**       | ❌                | Object no longer exists.                                            |
| **Destroyed_Compromised** | ❌         | Object no longer exists.                                            |

Refusals for a source in another state are returned as `Permission_Denied`. The
state is checked after the permission check.

> This restriction applies to the **source** key only.  `Offset` is an Interval
> in seconds. With an `Offset`, the new key's Activation Date is `now + Offset`
> and its Process Start, Protect Stop and Deactivation Dates are shifted by the
> same amount (when the old key has an Activation Date); the new key can then
> enter `Pre-Active`. Without an `Offset`, all four dates are copied from the old
> key. The Usage Limits Count is reset. The Revocation Reason, Destroy Date and
> Compromise Dates are not copied. The request `Attributes` are applied to the
> new key. Requested names are added to the names taken over from the existing
> key. Identity, links, lifecycle dates, state, rotation attributes, the Usage
> Limits Count and vendor attributes (tags included) in the request are ignored.

---

## Old key Deactivated after rotation

### Why deactivation is enforced

A key in the **Deactivated** state SHALL NOT be used for applying cryptographic
protection (encryption, signing, wrapping, MACing, deriving). It MAY still be
used to *process* already-protected data (decryption, signature verification,
unwrapping). This asymmetry is the key principle behind post-rotation key
handling:

- **Limit blast radius.** If the old key material is compromised after rotation,
  no new data was ever encrypted with it — the damage is bounded.
- **Enforce the cryptoperiod.** NIST SP800-57-1 defines a *cryptoperiod* as the
  span during which a key is authorised to protect data. Key rotation ends that
  period; the Deactivated state makes the boundary enforceable by the server.
- **Preserve backward compatibility.** Consumers holding ciphertexts produced
  before rotation must still be able to decrypt. Deactivated keeps the key
  accessible for decryption without allowing it to encrypt new data.

### How KMIP §4.57 mandates it

KMIP §4.57 defines the **State** attribute and lists the only legal state
transitions. **Transition 6** governs `Active → Deactivated` and states that it
SHALL occur in one of three ways:

1. The object's **Deactivation Date is reached**.
2. A client issues a **Revoke** operation with a non-Compromised reason.
3. A client **Modify Attribute** sets the Deactivation Date to now or the past.

`Re-Key` / `Re-Key Key Pair` are *not* listed as a direct cause of transition 6.
The spec mandates deactivation indirectly through path 1: the KMIP §4.18
**Deactivation Date** attribute rules list `Re-key` and `Re-key Key Pair` under
*"When implicitly set"*, meaning the server **MUST** set the Deactivation Date on
the old key as part of the rotation operation. Because that date is set to
*now* (or already passed), the condition "Deactivation Date is reached"
immediately triggers transition 6.

In short: the spec does not have a direct Re-Key → Deactivated transition, but
it mandates deactivation by requiring the server to set the Deactivation Date
during `Re-Key`, which then fires transition 6 automatically.

### Consequences

- The old key can no longer be used for **Encrypt** or **Sign** operations
  (those require `Active` state).
- The old key remains available for **Decrypt** and **Verify** (processing
  operations accept `Active`, `Deactivated`, and `Compromised` states), so
  in-flight ciphertexts continue to decrypt.
- `Revoke` on a Deactivated key succeeds only with a compromise reason (the key
  becomes Compromised); any other reason returns `Wrong_Key_Lifecycle_State`.
- You can call `Destroy` on a Deactivated key directly — no prior `Revoke`
  is required.

---

## Keysets

A **keyset** is a named group of related key generations.  Each generation is
a distinct cryptographic key (different material, different UID) produced by
successive `Re-Key` operations.

### Creating a SQL key in a keyset

For SQL-backed keys the key's UID **must equal the keyset name** from the
start.  Either send `Rotate Name` in the `Create` request with a Unique
Identifier equal to it, or create the key with the keyset name as its ID and
then set the rotation name:

```bash
# Create a key whose UID is the keyset name
ckms sym keys create --algorithm aes --number-of-bits 256 my-keyset
ckms sym keys set-rotation-policy --key-id my-keyset --rotation-name my-keyset
```

Attempting `set-rotation-policy --rotation-name X` on a SQL key whose UID is not `X`
is rejected:

```text
Invalid Request: SetAttribute: rotate_name ('X') must equal the object's UID ('<uid>') — create the object with the keyset name as its ID
```

### SQL keyset UID scheme

UIDs are assigned deterministically at each generation:

```text
my-keyset        ← gen 0  (UID equals the keyset name)
my-keyset@1      ← gen 1  (after first Re-Key)
my-keyset@2      ← gen 2  (after second Re-Key)
```

The `Re-Key` response always returns the new key's real UID (e.g. `my-keyset@1`).

### Addressing syntax

A keyset can be referenced by name wherever a `UniqueIdentifier` is accepted
(`Encrypt`, `Decrypt`, `Get`, `Re-Key`, …):

| Syntax               | Resolves to                                      |
| -------------------- | ------------------------------------------------ |
| `my-keyset`          | Latest generation (bare name = `@latest`)        |
| `my-keyset@latest`   | Latest generation (explicit alias)               |
| `my-keyset@first`    | Generation 0                                     |
| `my-keyset@0`        | Generation 0 (numeric alias for `@first`)        |
| `my-keyset@N`        | Generation N                                     |

**Encrypt / Sign** always resolves to the **latest** generation.

**Decrypt** by a bare name walks the chain newest-to-oldest until one
generation succeeds, allowing ciphertexts encrypted with an older (now
Deactivated) key to continue to decrypt after rotation.

**Signature Verify / MAC Verify** by a bare name walks the chain
newest-to-oldest until one generation answers `Valid`, so signatures and MACs
made with an older generation still verify. When no generation verifies, the
response is `Invalid`, not an error.

> **`@latest` is a virtual alias.**  It is never stored in the database and
> is never returned in a response.  `my-keyset` (bare name) also resolves to
> the latest generation even though `my-keyset` is the literal UID of gen-0.
> To access gen-0 explicitly, use `my-keyset@0` or `my-keyset@first`.

#### Bare-name decryption and wrong-key detection

The Decrypt chain walk relies on decryption failing with the wrong key. A Decrypt by a bare keyset name (SQL or HSM keyset) is therefore refused with `Feature_Not_Supported` when the mode used for a generation cannot detect a wrong key. The check runs for each generation tried, on its effective parameters: the request's cryptographic parameters when given, otherwise the parameters stored on that generation (SQL keys) or the default below (HSM keys).

| Accepted for a bare keyset name | Refused for a bare keyset name |
| --- | --- |
| Block cipher modes GCM, GCM-SIV, CCM, AEAD; NIST key wrap (RFC 3394, RFC 5649) | Every other block cipher mode (CBC, ECB, CTR, XTS, …); RSA PKCS#1 v1.5 padding |

A bare HSM keyset name with no cryptographic parameters in the request decrypts with AES-GCM (AES keys) or RSA-OAEP with SHA-256 (RSA keys), even when the token does not support these mechanisms; it never falls back to AES-CBC or RSA PKCS#1 v1.5.

For a refused mode, address the generation explicitly (`my-keyset@N`). The reasoning is in [HSM keysets explained](hsm_keysets_explanation.md#why-bare-name-decryption-needs-wrong-key-detection).

### Non-latest guard

Only the **latest generation** of a keyset can be rotated via `Re-Key`.
Attempting to rotate a retired member is rejected:

```text
Invalid Request: ReKey: key '<uid>' is not the latest in its keyset —
only the latest generation can be rotated
```

Use `my-keyset@0` (explicit generation) rather than `my-keyset` (bare name)
to target an older generation — and expect that call to fail.

### Keyset internals (SQL)

Keyset state is stored as KMIP 2.1 rotation attributes (§4.49–§4.53) in the
object's attributes in the database:

| Attribute             | Type       | Meaning                                              |
| --------------------- | ---------- | ---------------------------------------------------- |
| `Rotate Name`         | `string`   | Keyset name; equals the key UID for gen-0.           |
| `Rotate Generation`   | `i32`      | `0` for gen-0, incremented on each `Re-Key`.         |
| `Rotate Latest`       | `bool`     | `true` on the current key; `false` on older keys.    |

KMIP link attributes mirror the chain for protocol compliance:
`ReplacementObjectLink` (old → new) and `ReplacedObjectLink` (new → old).
Keyset chain traversal for `Decrypt` / `Verify` uses
`Rotate Generation` (sorted descending), not the link back-pointers.

---

## Rotation flows by key type

### 1. Plain symmetric key

A key that is neither wrapped nor used to wrap other keys.

**What happens:**

1. Fresh key material is generated with the attributes of the old key (same algorithm and length).
2. The new key gets a new UID (`my-keyset@N` for keyset keys, fresh UUID otherwise).
3. `ReplacedObjectLink` on the new key → old key.
4. `ReplacementObjectLink` on the old key → new key.
5. Old key → **Deactivated** if it was Active.

**KMIP link chain after two rotations:**

![Rotated keys form a chain of replacement and replaced links](diagrams/index_link-chain.svg)

**CLI:**

```bash
# Manual rotation of a SQL keyset key
ckms sym keys re-key --key-id my-keyset
# Response: new UID = my-keyset@1

# Manual rotation of a plain UUID key
ckms sym keys re-key --key-id <KEY_UID>
```

---

### 2. Wrapping key

A *wrapping key* is referenced by one or more *wrapped* keys via a
`WrappingKeyLink` attribute.  Rotating a wrapping key re-wraps all its
dependants atomically.

**What happens:**

1. A new wrapping key is generated in memory; it is not yet visible to any client.
2. Every key wrapped by the old wrapping key and owned by the caller is
   fetched, whatever its state (Active, Deactivated, Pre-Active, Compromised,
   …), unwrapped in memory (plaintext never stored) and re-wrapped with the new
   wrapping key.
3. Each re-wrapped key's `WrappingKeyLink` is updated to the new wrapping key UID.
4. Standard rotation metadata is applied; old wrapping key → Deactivated.
5. The new wrapping key, the retired old key and every re-wrapped dependant are
   committed in **one atomic batch**. If the old wrapping key changed since it
   was read, nothing is committed (see
   [Concurrent Re-Key and Conflicts](concurrent_rekey.md)).

Dependants are re-wrapped only when the new wrapping key is Active at the
rotation. With an `Offset` that leaves it Pre-Active, they stay wrapped by the
old key. A dependant owned by another user, or one that fails to unwrap or
re-wrap, is skipped with a warning and stays wrapped by the old key.

> **No state filter on dependants.** Only ownership is checked.

![Re-Key of a wrapping key: re-wrap the caller's dependants in one atomic batch](diagrams/index_wrapping-key-rekey.svg)

---

### 3. Wrapped key

A *wrapped key* stores its key material encrypted under a wrapping key.

**What happens:**

1. The server reads how the old key is wrapped (wrapping key and parameters). The old key is never unwrapped.
2. Fresh key material is generated in memory with the attributes of the old key.
3. The new key is wrapped with the same wrapping key and parameters; its `WrappingKeyLink` points to that wrapping key.
4. The new wrapped key (new UID) and the retired old key (Deactivated if it was Active) are committed in one atomic batch.

![Re-Key of a wrapped key: generate, wrap with the same key, store](diagrams/index_wrapped-key-rekey.svg)

---

### 4. Asymmetric key pair

`Re-Key Key Pair` targets the **private key** UID.  The server resolves the
associated public key via the `PublicKeyLink` attribute. The caller also needs
the `Rekey` permission on that public key; otherwise the request fails with
`Object_Not_Found`.

**What happens:**

1. A new private key + public key pair is generated (same algorithm).
2. Both receive new UIDs; the new private key carries a `PublicKeyLink` to
   the new public key.
3. Standard `ReplacementObjectLink` / `ReplacedObjectLink` links are set on
   both pairs.
4. An Active old private key and an Active old public key → **Deactivated**; keys in another state keep their state.

![Re-Key Key Pair: new pair generated, old pair retired in one atomic batch](diagrams/index_key-pair-rekey.svg)

**CLI:**

```bash
# EC key pair
ckms ec keys re-key --key-id <PRIVATE_KEY_UID>

# RSA key pair
ckms rsa keys re-key --key-id <PRIVATE_KEY_UID>

# Post-quantum (ML-KEM, ML-DSA, SLH-DSA)
ckms pqc keys re-key --key-id <PRIVATE_KEY_UID>
```

---

### 5. Wrapped private key (Covercrypt)

A Covercrypt master private key follows the same `Re-Key Key Pair` flow.  The
wrapped key is unwrapped in memory, the Covercrypt partition attributes are
re-keyed, and the new wrapped private key is stored under a fresh UID.

> Setting a rotation policy on a wrapped private key always works: the
> `Rotate *` attributes are stored in the metadata column (not inside the
> ciphertext block) and do not require the key to be unwrapped first.

---

### 6. Certificate renewal (`ReCertify`)

Certificate renewal creates a **new certificate for the same key pair** — no
new key material is generated.

**What happens:**

1. The existing certificate is retrieved and its issuer / subject are resolved.
2. A new certificate is built and signed (same key pair, same issuer).
3. The new certificate receives a fresh UID.
4. `ReplacedObjectLink` on the new cert → old cert.
5. `ReplacementObjectLink` on the old cert → new cert.
6. All keys linked to the old certificate have their `CertificateLink` updated.
7. `Rotate Generation` and `Rotate Date` are updated.

![ReCertify: new certificate for the same key pair, old one retired atomically](diagrams/index_recertify.svg)

**Attribute changes (KMIP 2.1 §6.1.45):**

| Attribute                     | New certificate     | Old certificate         |
| ----------------------------- | ------------------- | ----------------------- |
| `Unique Identifier`           | Fresh UUID          | Unchanged               |
| `Initial Date`                | Now                 | Unchanged               |
| `Link[ReplacedObjectLink]`    | → old cert UID      | —                       |
| `Link[ReplacementObjectLink]` | —                   | → new cert UID          |
| `Link[PublicKeyLink]`         | Copied from old     | Unchanged               |
| `Link[PrivateKeyLink]`        | Copied from old     | Unchanged               |
| `Name`                        | Inherited from old  | Removed (per KMIP spec) |
| `State`                       | Active if its Activation Date ≤ now, else Pre-Active | Deactivated (Deactivation Date = now) if it was Active, unchanged otherwise |
| `Rotate Generation`           | old + 1             | Unchanged               |
| `Rotate Date`                 | Now                 | Unchanged               |

**CLI:**

```bash
# Renew a CA-signed certificate (same key pair, new validity period)
ckms certificates certify \
    --certificate-id-to-re-certify <OLD_CERT_UID> \
    --issuer-private-key-id <ISSUER_SK_UID> \
    --days 365

# Self-signed certificate renewal
ckms certificates certify \
    --certificate-id-to-re-certify <OLD_CERT_UID> \
    --days 3650
```

**Standards:**

| Standard | Relevance |
| -------- | --------- |
| [KMIP 2.1 §6.1.45](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.html#_Toc57115677) | Normative definition of `ReCertify` |
| [RFC 4210](https://datatracker.ietf.org/doc/html/rfc4210.html) §5.3.5–5.3.6 | CMP Key Update Request / Response (`kur`/`kup`) — the wire-protocol equivalent |
| [RFC 5280](https://datatracker.ietf.org/doc/html/rfc5280.html) | X.509v3 certificate structure and validity periods |

---

### 7. KEK-protected key (server-wide key-encryption key)

When the KMS server is started with `--key-encryption-key <KEK_UID>`, every
object stored in the database is transparently wrapped by the KEK.  The
replacement key is generated in memory and wrapped by the KEK before it is
stored, like any new object; the old key is never unwrapped.

```bash
# Example server startup with SoftHSM2 KEK
cosmian_kms \
  --database-type sqlite \
  --hsm-model softhsm2 \
  --hsm-slot 0 \
  --hsm-password 12345678 \
  --key-encryption-key "hsm::softhsm2::0::my-kek"
```

No special handling is required for rotation policy — `SetAttribute` on a
KEK-wrapped key writes the `Rotate *` attributes to the metadata column, not
into the ciphertext, so no unwrap is needed.

---

## Rotation dispatch overview

![Re-Key dispatch: object type selects the rotation flow, then metadata is updated](diagrams/index_rekey-dispatch.svg)

---

## KMIP attribute changes on manual rotation

When the user explicitly calls `Re-Key` (e.g. `ckms sym keys re-key`), the
following attributes are set on the old and new key:

| Attribute                     | Old key                                                      | New key                                                        |
| ----------------------------- | ------------------------------------------------------------ | -------------------------------------------------------------- |
| `Unique Identifier`           | unchanged                                                    | fresh UUID, or `name@N` for keyset keys (always a fresh UUID for keys bound to Azure EKM) |
| `State`                       | **Deactivated** (§4.57) if it was Active, unchanged otherwise | Active if its Activation Date is set and not in the future, otherwise Pre-Active |
| `Link[ReplacementObjectLink]` | → new key UID                                                | —                                                              |
| `Link[ReplacedObjectLink]`    | —                                                            | → old key UID                                                  |
| `Link[WrappingKeyLink]`       | unchanged                                                    | copied from old key                                            |
| `Initial Date`                | unchanged                                                    | now                                                            |
| `Rotate Generation`           | unchanged (`0` if it was unset)                              | old value + 1                                                  |
| `Rotate Latest`               | `false`                                                      | `true`                                                         |
| `Rotate Date`                 | unchanged                                                    | timestamp of rotation                                          |
| `Rotate Interval`             | **set to `0`** (disabled)                                    | **`0`** — must be re-armed explicitly on the new key           |
| `Rotate Name`                 | unchanged                                                    | inherited from old key                                         |
| `Rotate Offset`               | unchanged                                                    | `None` (not inherited for manual rekey)                        |
| `Name`                        | removed                                                      | inherited from old key, plus the names in the request `Attributes` |

> **Manual vs auto-rotation difference:** `Rotate Interval` is intentionally
> set to `0` (not inherited) on the new key after a manual rotation.  This
> forces the operator to re-evaluate the rotation policy for the new key rather
> than blindly continuing the old schedule.
>
> ```bash
> # After a manual re-key, re-arm the rotation policy on the new key:
> ckms sym keys set-rotation-policy \
>     --key-id  <NEW_KEY_UID> \
>     --interval 3600
> ```

---

## Revoking superseded keys

After rotation the old key is **Deactivated** (not Destroyed).  Its material
persists so that in-flight Decrypt / Verify operations against old ciphertexts
continue to work.  Once all consumers have migrated, destroy the old key:

```bash
# Find the old key UID from the new key's ReplacedObjectLink attribute
ckms attributes get --id <NEW_KEY_UID> --attribute Link

# Destroy the old key directly (Deactivated keys do not need a prior Revoke)
ckms sym keys destroy --key-id <OLD_KEY_UID>
```

If you need to place the old key into `Compromised` state (e.g. for audit
records), call `Revoke` with a compromise reason. A Deactivated key accepts no
other reason (`Wrong_Key_Lifecycle_State`):

```bash
# Symmetric key
ckms sym keys revoke -k <OLD_KEY_UID> --reason-code key-compromise "key was compromised"

# Asymmetric key pair (revokes both private and linked public key)
ckms ec keys revoke -k <OLD_KEY_UID> --reason-code key-compromise "key was compromised"

# Certificate
ckms certificates revoke -c <OLD_CERT_UID> --reason-code key-compromise "key was compromised"
```
