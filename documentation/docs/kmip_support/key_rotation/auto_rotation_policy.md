# Auto-Rotation Policy

Eviden KMS supports **scheduled, policy-driven rotation** for symmetric keys,
asymmetric key pairs and certificates stored in the database (SQLite,
PostgreSQL, MySQL, Redis-with-Findex (non-FIPS only)).  A per-key *rotation policy* is
attached to a key object; a background scheduler then rotates any key whose
interval has elapsed — without any operator action.

> **HSM keys** are rotated by the same scheduler; see
> [HSM keysets reference — Rotation schedule](hsm_keysets_reference.md#rotation-schedule).
>
> For the rotation flows and sequence diagrams for each key type, see
> [Key Rotation](index.md).

---

![Auto-rotation: policy on the key, scheduler in the KMS, keys rotated in storage](diagrams/auto_rotation_policy_overview.svg)

## Rotation policy attributes

All rotation-policy state is stored as KMIP 2.1 rotation attributes
(§4.48–§4.54) on the key object itself:

| Attribute             | Type            | Mutable | Description                                                                          |
| --------------------- | --------------- | :-----: | ------------------------------------------------------------------------------------ |
| `Rotate Interval`     | `i64` (seconds) | ✅      | How often to rotate.  `0` disables auto-rotation.                                   |
| `Rotate Name`         | `string`        | ✅      | Keyset name this key belongs to (see [Key Rotation — Keysets](index.md#keysets)). |
| `Rotate Offset`       | `i64` (seconds) | ✅      | Offset of every automatic re-key (KMIP 2.1 §4.54): the new key activates this many seconds after the rotation. `0` when unset. |
| `Rotate Generation`   | `i32`           | ❌      | Incremented on every rotation; `0` for never-rotated keys. **Server-managed.**       |
| `Rotate Date`         | `datetime`      | ❌      | Timestamp of the last rotation. **Server-managed.**                                  |
| `Rotate Latest`       | `bool`          | ❌      | `true` on the most-recent keyset member; `false` on all older keys. **Server-managed.** |
| `Rotate Automatic`    | `bool`          | ✅      | Set with `SetAttribute` or `ModifyAttribute` only; `AddAttribute` and `DeleteAttribute` are refused. The scheduler only selects keys where it is `true`. Setting `Rotate Interval` above `0` with `SetAttribute` sets it to `true`, unless it is already `false`. |

### Read-only attributes

`Rotate Generation`, `Rotate Date`, and `Rotate Latest` are set
exclusively by the server during the `Re-Key` operation.  Any attempt to
change them is rejected: `AddAttribute` and `SetAttribute` return
`Read_Only_Attribute`, `ModifyAttribute` and `DeleteAttribute` return
`Attribute_Read_Only`.

Changing `Rotate Interval` needs ownership of the key or an explicit grant
of the edit operation; a `Get` grant is not enough (`Permission_Denied`).

These restrictions maintain two invariants relied on by the scheduler and the
keyset resolution logic:

- **Monotonic generation counter** — `Rotate Generation` starts at `0` and
  increments by exactly `1` per rotation.  Within a keyset the generation is
  unique and strictly increasing, which lets the scheduler and client tooling
  identify the current key without inspecting every member.
- **Authoritative rotation timestamp** — `Rotate Date` is the only reliable
  source for "when was this key last rotated".  The scheduler computes the next
  trigger as `Rotate Date + Rotate Interval` (previously rotated) or
  `Initial Date + Rotate Interval` (never rotated).
  External modifications to `Rotate Date` would cause missed or premature
  rotations.

---

## What each field is for

Four fields shape the life of a rotating key. They answer four different
questions and do not replace one another.

| Field | Question it answers | Who acts on it |
| ----- | ------------------- | -------------- |
| `Rotate Interval` | **When** is the key replaced? | The scheduler |
| `Rotate Offset` | **When does the replacement start** being usable, counted from the rotation? | The re-key the scheduler performs |
| `Activation Date` | **From when** may the key be used? | The key lifecycle (Pre-Active → Active) |
| `Deactivation Date` | **Until when** may the key protect new data? | The key lifecycle (Active → Deactivated) |

- **`Rotate Interval` — the rotation trigger.** The number of seconds after
  which a key is replaced, counted from the last rotation (`Rotate Date`) or,
  for a key never rotated, from its `Initial Date` (KMIP 2.1 §4.51). Setting it
  above `0` arms the schedule; `0` disarms it. Together with
  `Rotate Automatic`, it is what makes the scheduler rotate a key.
- **`Rotate Offset` — the activation delay of the replacement.** The Offset
  of the re-key that the scheduler performs (KMIP 2.1 §4.54): the replacement's
  `Activation Date` is *rotation time + offset*, and it stays Pre-Active until
  then. It does **not** postpone the first rotation. Unset means `0`: the
  replacement is Active immediately. Every generation keeps the offset. Use a
  non-zero value only when new keys must wait before being used; see the
  limitation under [Attribute changes on auto-rotation](#attribute-changes-on-auto-rotation).
- **`Activation Date` — the start of use.** Before this date the key is
  Pre-Active and cannot protect or unprotect data; from it, the key is Active
  (KMIP 2.1 §4.57). On a replacement, the re-key sets it. The scheduler leaves
  a Pre-Active key alone until its Activation Date has passed, because `Re-Key`
  does not accept a key that is not yet Active.
- **`Deactivation Date` — the end of the protection period.** From this date
  the key is Deactivated: it no longer encrypts or signs, but still decrypts and
  verifies what it protected earlier. It is a lifecycle end date, not a
  rotation trigger. The scheduler selects keys by their *stored* state, and the
  Deactivated state is persisted lazily (on use, `Locate` or `Activate`): a key
  whose stored state is Deactivated leaves the schedule, but an untouched key
  whose Deactivation Date has passed is still rotated when its interval elapses.
  When a key is rotated, the old key's Deactivation Date becomes the rotation
  time.

### How the dates move at each rotation

When the old key has an `Activation Date`, the replacement keeps the same
protection window: its Activation Date is *now + offset* and its Process Start,
Protect Stop and Deactivation Dates move by the same amount (KMIP 2.1 Re-Key,
Tables 298/303/308). This way a later generation never inherits an elapsed
Deactivation Date.

Example: interval 1 hour, offset `0`, first key with `Activation Date` T and
`Deactivation Date` T + 150 min (a 150-minute protection window).

| Rotation | Old key | New key `Activation Date` | New key `Deactivation Date` |
| -------- | ------- | ------------------------- | --------------------------- |
| T + 1 h | Deactivated at T + 1 h | T + 1 h | T + 1 h + 150 min |
| T + 2 h | Deactivated at T + 2 h | T + 2 h | T + 2 h + 150 min |

A key with no `Activation Date` has no window to shift: the replacement is
activated now and keeps the old `Deactivation Date` unchanged.

---

## Assigning a rotation policy

Use `ckms sym keys set-rotation-policy` (or the `set-rotation-policy` command of the key pair type) to
configure the mutable attributes on an existing key:

```bash
# Rotate every hour; each new key activates 60 seconds after its rotation
ckms sym keys set-rotation-policy \
    --key-id  my-keyset   \
    --interval 3600       \
    --offset   60         \
    --rotation-name my-keyset
```

Setting `Rotate Name` on a database key initialises `Rotate Generation = 0`
and `Rotate Latest = true`.  Every subsequent `Re-Key` increments
the generation, marks the new key as `latest`, and marks the old key as
non-latest.

For **asymmetric key pairs**, use the `set-rotation-policy` command of the key type
(`ckms rsa keys`, `ckms ec keys`, `ckms pqc keys`):

```bash
ckms rsa keys set-rotation-policy \
    --key-id <PRIVATE_KEY_UID> \
    --interval 86400
```

---

## Server configuration

### Enable the scheduler

The background scheduler is **disabled by default**.  Enable it in `kms.toml`
or via the command-line flag:

```toml
# kms.toml
auto_rotation_check_interval_secs = 300   # check every 5 minutes
```

```bash
# Command-line equivalent
cosmian_kms --auto-rotation-check-interval-secs 300
```

A non-zero value below `60` is refused at startup.

Set the interval to a value **smaller than the shortest `Rotate Interval`**
on any key — otherwise some rotations will be delayed by up to one scheduler
period.

### HSM backend + KEK

The scheduler works with any database backend.  If the server is started with
a `--key-encryption-key`, KEK-wrapped keys are rotated the same as plain keys
(the replacement is generated in memory and wrapped by the KEK before it is stored):

```bash
cosmian_kms \
  --database-type sqlite \
  --hsm-model softhsm2 \
  --hsm-slot 0 \
  --hsm-password 12345678 \
  --key-encryption-key "hsm::softhsm2::0::my-kek" \
  --auto-rotation-check-interval-secs 300
```

---

## How the scheduler works

On each tick, the scheduler:

1. Queries all **Active** objects with `Rotate Automatic` set to `true` and
   `Rotate Interval > 0`, plus **Pre-Active** ones with an Activation Date:
   a Pre-Active key joins the schedule once its Activation Date has passed,
   without anyone having to use it first. Holding it back until then is a
   server policy, not a KMIP rule: `Re-Key` only accepts Active, Deactivated
   and Compromised keys, and a Pre-Active key becomes Active at its
   Activation Date (KMIP 2.1 §4.57).
2. For each candidate, computes the next rotation deadline:
   - **Previously rotated key:** `Rotate Date + Rotate Interval`
   - **Never-rotated key with Initial Date:** `Initial Date + Rotate Interval`
3. Rotates every key whose deadline is in the past.
   Symmetric keys are re-keyed, private keys go through Re-Key Key Pair,
   certificates through ReCertify; public keys are skipped (they rotate with
   their private key).
4. Increments the OpenTelemetry counter `kms.key.auto_rotation` with the labels
   `uid`, `algorithm` and `outcome` (`success` or `failure`) for each rotation
   attempt; a lost concurrent rotation (`Conflict`) is not counted.

![Scheduler tick: select due keys, rotate them and count each rotation](diagrams/auto_rotation_policy_scheduler-tick.svg)

HSM keys are rotated too, under a different due rule; see [HSM keysets reference — Due rule](hsm_keysets_reference.md#due-rule).

### Attribute changes on auto-rotation

| Attribute                     | Old key                              | New key                             |
| ----------------------------- | ------------------------------------ | ----------------------------------- |
| `Unique Identifier`           | unchanged                            | fresh UUID (or `name@N` for keysets) |
| `State`                       | **Deactivated** (§4.57) if it was Active, unchanged otherwise | Active, or **Pre-Active** until its Activation Date when `Rotate Offset > 0` |
| `Link[ReplacementObjectLink]` | → new key UID                        | —                                   |
| `Link[ReplacedObjectLink]`    | —                                    | → old key UID                       |
| `Rotate Generation`           | unchanged (`0` if it was unset)      | old value + 1                       |
| `Rotate Latest`               | `false`                              | `true`                              |
| `Rotate Date`                 | unchanged                            | timestamp of rotation               |
| `Rotate Interval`             | **set to `0`** (cron skips old key)  | inherited: the scheduler re-arms it on the new key after the rotation |
| `Rotate Automatic`            | unchanged                            | `true`                              |
| `Rotate Name`                 | unchanged                            | inherited from old key              |
| `Rotate Offset`               | unchanged                            | inherited from old key              |
| `Initial Date`                | unchanged                            | now (resets next deadline)          |
| Activation, Process Start, Protect Stop, Deactivation Dates | unchanged | re-dated from the rotation: Activation Date = now + `Rotate Offset`, the others shifted by as much (auto-rotation sends `Rotate Offset` as the `Offset`, 0 when unset), so for a key with an Activation Date the window between them is kept and a later generation never inherits an elapsed Deactivation Date. A key without Activation Date keeps its other dates as they are (an elapsed Deactivation Date stays elapsed), apart from the Activation Date set to now. HSM keys stamp their own dates |
| `Usage Limits` count          | unchanged                            | reset to the Usage Limits Total     |
| `Revocation Reason`           | unchanged                            | not copied                          |
| `Cryptographic Algorithm`     | unchanged                            | copied from old key                 |
| `Cryptographic Length`        | unchanged                            | copied from old key                 |

> **Note:** `Rotate Interval` and `Rotate Offset` are inherited on
> auto-rotation (policy continues on the new key automatically).  On **manual**
> `Re-Key` the interval is set to `0` and the offset is cleared on the new key —
> the operator must re-arm the policy explicitly.
>
> **Limitation of `Rotate Offset > 0`:** the old key is deactivated at the
> rotation and its Name moves to the new key, which stays Pre-Active for
> `Rotate Offset` seconds. During that window the keyset has no usable key
> (an Encrypt or Sign through its name is refused).
> KMIP does not require deactivating the old key at that moment; the KMS does.
> Leave `Rotate Offset` unset (`0`) for a keyset in continuous use.

---

## End-to-end setup

![End-to-end setup: create a keyset key, attach a policy, enable the scheduler](diagrams/auto_rotation_policy_setup-flow.svg)

### Step 1 — Create a key in a keyset

```bash
# SQL key: UID must equal the keyset name
ckms sym keys create --algorithm aes --number-of-bits 256 my-keyset
```

### Step 2 — Attach a rotation policy

```bash
ckms sym keys set-rotation-policy \
    --key-id   my-keyset \
    --rotation-name my-keyset \
    --interval 3600      \
    --offset   60
```

### Step 3 — Enable the server scheduler

In `kms.toml`:

```toml
auto_rotation_check_interval_secs = 300
```

The scheduler will rotate `my-keyset` for the first time roughly `3600`
seconds after its `Initial Date`, and every `3600` seconds thereafter; the
`60`-second offset only delays the Activation Date of each new key.

---

## Disabling auto-rotation on a key

Set `Rotate Interval` to `0`:

```bash
ckms sym keys set-rotation-policy --key-id my-keyset --interval 0
```

This prevents the scheduler from selecting the key without removing any other
keyset metadata.

---

## Keyset chain depth warning

When a `Decrypt` or `Verify` call resolves a keyset name (e.g. `my-keyset`)
rather than an explicit key UID, the server walks the generation chain
newest-to-oldest until one generation succeeds.  A very deep chain indicates
that many ciphertexts are still bound to old key generations — a signal that
client-side re-encryption may be overdue.

To surface this, configure `keyset_warn_depth` in `kms.toml`:

```toml
# Emit a server warning when decryption succeeds at chain depth >= this value.
# Default: 5.
keyset_warn_depth = 5
```

Or via the CLI flag:

```bash
cosmian_kms --keyset-warn-depth 5
```

When the threshold is reached, the server emits a `WARN` log line:

```text
Decrypt: keyset chain depth 5 ≥ warn threshold 5 for uid my-keyset@0;
consider re-encrypting with the latest key
```

!!! note "Traversal is unbounded"
    The chain walk has no hard limit.  All key generations remain reachable
    (subject to KMIP state rules).  `keyset_warn_depth` is purely a
    monitoring hint — it never prevents a decryption from succeeding.

---

## Observability

The server increments the OpenTelemetry counter `kms.key.auto_rotation` with
the labels `uid`, `algorithm` and `outcome` (`success` or `failure`) on every
auto-rotation attempt.  Use your
OTel-compatible backend (Prometheus + Grafana, Datadog, …) to:

- Alert on unexpected gaps in rotation activity.
- Audit which keys were rotated and when.
- Track rotation throughput across the fleet.

See [Monitoring](../../configuration/monitoring-setup.md) for the full OTel setup guide.
