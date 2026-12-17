# Auto-Rotation Policy

Eviden KMS supports **scheduled, policy-driven key rotation** for SQL-backed
symmetric keys and asymmetric key pairs.  A per-key *rotation policy* is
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

All rotation-policy state is stored as vendor-extension KMIP attributes on
the key object itself:

| Attribute             | Type            | Mutable | Description                                                                          |
| --------------------- | --------------- | :-----: | ------------------------------------------------------------------------------------ |
| `x-rotate-interval`   | `i64` (seconds) | ✅      | How often to rotate.  `0` disables auto-rotation.                                   |
| `x-rotate-name`       | `string`        | ✅      | Keyset name this key belongs to (see [Key Rotation — Keysets](index.md#keysets)). |
| `x-rotate-offset`     | `i64` (seconds) | ✅      | Offset of every automatic re-key (KMIP 2.1 §4.54): the new key activates this many seconds after the rotation. `0` when unset. |
| `x-rotate-generation` | `i32`           | ❌      | Incremented on every rotation; `0` for never-rotated keys. **Server-managed.**       |
| `x-rotate-date`       | `datetime`      | ❌      | Timestamp of the last rotation. **Server-managed.**                                  |
| `x-rotate-latest`     | `bool`          | ❌      | `true` on the most-recent keyset member; `false` on all older keys. **Server-managed.** |
| `x-rotate-automatic`  | `bool`          | ✅      | Set with `SetAttribute` or `ModifyAttribute` only; `AddAttribute` and `DeleteAttribute` are refused. |

### Read-only attributes

`x-rotate-generation`, `x-rotate-date`, and `x-rotate-latest` are set
exclusively by the server during the `Re-Key` operation.  Any attempt to
change them is rejected: `AddAttribute` and `SetAttribute` return
`Read_Only_Attribute`, `ModifyAttribute` and `DeleteAttribute` return
`Attribute_Read_Only`.

Changing `x-rotate-interval` needs ownership of the key or an explicit grant
of the edit operation; a `Get` grant is not enough (`Permission_Denied`).

These restrictions maintain two invariants relied on by the scheduler and the
keyset resolution logic:

- **Monotonic generation counter** — `x-rotate-generation` starts at `0` and
  increments by exactly `1` per rotation.  Within a keyset the generation is
  unique and strictly increasing, which lets the scheduler and client tooling
  identify the current key without inspecting every member.
- **Authoritative rotation timestamp** — `x-rotate-date` is the only reliable
  source for "when was this key last rotated".  The scheduler computes the next
  trigger as `x-rotate-date + x-rotate-interval` (previously rotated) or
  `initial_date + x-rotate-interval` (never rotated).
  External modifications to `x-rotate-date` would cause missed or premature
  rotations.

---

## What each field is for

Four fields shape the life of a rotating key. They answer four different
questions and do not replace one another.

| Field | Question it answers | Who acts on it |
| ----- | ------------------- | -------------- |
| `x-rotate-interval` (`Rotate Interval`) | **When** is the key replaced? | The scheduler |
| `x-rotate-offset` (`Rotate Offset`) | **When does the replacement start** being usable, counted from the rotation? | The re-key the scheduler performs |
| `Activation Date` | **From when** may the key be used? | The key lifecycle (Pre-Active → Active) |
| `Deactivation Date` | **Until when** may the key protect new data? | The key lifecycle (Active → Deactivated) |

- **`x-rotate-interval` — the rotation trigger.** The number of seconds after
  which a key is replaced, counted from the last rotation (`x-rotate-date`) or,
  for a key never rotated, from its `Initial Date` (KMIP 2.1 §4.51). Setting it
  above `0` arms the schedule; `0` disarms it. It is the only field that makes
  the scheduler rotate a key.
- **`x-rotate-offset` — the activation delay of the replacement.** The Offset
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

Use `ckms sym keys set-rotation-policy` (or `SetAttribute` for key pairs) to
configure the mutable attributes on an existing key:

```bash
# Rotate every hour; each new key activates 60 seconds after its rotation
ckms sym keys set-rotation-policy \
    --key-id  my-keyset   \
    --interval 3600       \
    --offset   60         \
    --rotation-name my-keyset
```

`SetAttribute` initialises `x-rotate-generation = 0` and
`x-rotate-latest = true` on the key.  Every subsequent `Re-Key` increments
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

Set the interval to a value **smaller than the shortest `x-rotate-interval`**
on any key — otherwise some rotations will be delayed by up to one scheduler
period.

### HSM backend + KEK

The scheduler works with any database backend.  If the server is started with
a `--key-encryption-key`, KEK-wrapped keys are rotated the same as plain keys
(the server unwraps in memory, generates fresh material, re-wraps):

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

1. Queries all **Active** symmetric keys and private keys whose
   `x-rotate-interval > 0`, plus **Pre-Active** ones with an Activation Date:
   a Pre-Active key joins the schedule once its Activation Date has passed,
   without anyone having to use it first. Holding it back until then is a
   server policy, not a KMIP rule: `Re-Key` only accepts Active, Deactivated
   and Compromised keys, and a Pre-Active key becomes Active at its
   Activation Date (KMIP 2.1 §4.57).
2. For each candidate, computes the next rotation deadline:
   - **Previously rotated key:** `x-rotate-date + x-rotate-interval`
   - **Never-rotated key with Initial Date:** `initial_date + x-rotate-interval`
3. Rotates every key whose deadline is in the past.
4. Emits an OpenTelemetry counter `kms.key.auto_rotation` labelled with `uid`
   and `algorithm` for each successful rotation.

![Scheduler tick: select due keys, rotate them and count each rotation](diagrams/auto_rotation_policy_scheduler-tick.svg)

HSM keys are rotated too, under a different due rule; see [HSM keysets reference — Due rule](hsm_keysets_reference.md#due-rule).

### Attribute changes on auto-rotation

| Attribute                     | Old key                              | New key                             |
| ----------------------------- | ------------------------------------ | ----------------------------------- |
| `Unique Identifier`           | unchanged                            | fresh UUID (or `name@N` for keysets) |
| `State`                       | **Deactivated** (§4.57) if it was Active, unchanged otherwise | Active, or **Pre-Active** until its Activation Date when `x-rotate-offset > 0` |
| `Link[ReplacementObjectLink]` | → new key UID                        | —                                   |
| `Link[ReplacedObjectLink]`    | —                                    | → old key UID                       |
| `x-rotate-generation`         | unchanged                            | old value + 1                       |
| `x-rotate-date`               | unchanged                            | timestamp of rotation               |
| `x-rotate-interval`           | **set to `0`** (cron skips old key)  | **inherited** from old key          |
| `x-rotate-name`               | unchanged                            | inherited from old key              |
| `x-rotate-offset`             | unchanged                            | inherited from old key              |
| `x-initial-date`              | cleared                              | set to now (resets next deadline)   |
| Activation, Process Start, Protect Stop, Deactivation Dates | unchanged | re-dated from the rotation: Activation Date = now + `x-rotate-offset`, the others shifted by as much (auto-rotation sends `x-rotate-offset` as the `Offset`, 0 when unset), so for a key with an Activation Date the window between them is kept and a later generation never inherits an elapsed Deactivation Date. A key without Activation Date keeps its other dates as they are (an elapsed Deactivation Date stays elapsed), apart from the Activation Date set to now. HSM keys stamp their own dates |
| `Usage Limits` count          | unchanged                            | reset to the Usage Limits Total     |
| `Revocation Reason`           | unchanged                            | not copied                          |
| `Cryptographic Algorithm`     | unchanged                            | copied from old key                 |
| `Cryptographic Length`        | unchanged                            | copied from old key                 |

> **Note:** `x-rotate-interval` and `x-rotate-offset` are inherited on
> auto-rotation (policy continues on the new key automatically).  On **manual**
> `Re-Key` the interval is set to `0` and the offset is cleared on the new key —
> the operator must re-arm the policy explicitly.
>
> **Limitation of `x-rotate-offset > 0`:** the old key is deactivated at the
> rotation and its Name moves to the new key, which stays Pre-Active for
> `x-rotate-offset` seconds. During that window the keyset has no usable key
> (an Encrypt or Sign through its name is refused).
> KMIP does not require deactivating the old key at that moment; the KMS does.
> Leave `x-rotate-offset` unset (`0`) for a keyset in continuous use.

---

## End-to-end setup

![End-to-end setup: create a keyset key, attach a policy, enable the scheduler](diagrams/auto_rotation_policy_setup-flow.svg)

### Step 1 — Create a key in a keyset

```bash
# SQL key: UID must equal the keyset name
ckms sym keys create --key-id my-keyset --algorithm aes --length 256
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

The scheduler will rotate `my-keyset` for the first time roughly `60 + 3600`
seconds after its `Initial Date`, and every `3600` seconds thereafter.

---

## Disabling auto-rotation on a key

Set `x-rotate-interval` to `0`:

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
# Default: 5.  0 disables the warning.
keyset_warn_depth = 5
```

Or via the CLI flag:

```bash
cosmian_kms --keyset-warn-depth 5
```

When the threshold is reached, the server emits a `WARN` log line:

```text
Decrypt: keyset chain depth 5 >= warn threshold 5 for uid my-keyset@0;
consider re-encrypting with the latest key
```

!!! note "Traversal is unbounded"
    The chain walk has no hard limit.  All key generations remain reachable
    (subject to KMIP state rules).  `keyset_warn_depth` is purely a
    monitoring hint — it never prevents a decryption from succeeding.

---

## Observability

The server increments the OpenTelemetry counter `kms.key.auto_rotation` with
labels `uid` and `algorithm` on every successful auto-rotation.  Use your
OTel-compatible backend (Prometheus + Grafana, Datadog, …) to:

- Alert on unexpected gaps in rotation activity.
- Audit which keys were rotated and when.
- Track rotation throughput across the fleet.

See [Monitoring](../../configuration/monitoring-setup.md) for the full OTel setup guide.
