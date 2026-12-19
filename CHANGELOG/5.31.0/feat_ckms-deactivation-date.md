## Features

### CLI
- Add `ckms attributes set|modify|delete --deactivation-date <unix-seconds>` to set the KMIP Deactivation Date of an object. Once the date has passed the object becomes Deactivated and can no longer protect data (KMIP 2.1 §4.57).
- Add `--activation-date <unix-seconds>` and `--deactivation-date <unix-seconds>` to the object creation commands: `sym|rsa|ec|pqc|pgp|fpe keys create`, `cc keys create-master-key-pair|create-user-key`, `secret-data create` and `opaque-object create`. A future activation date creates the object Pre-Active; a past deactivation date creates it Deactivated. They also apply when the object is created from supplied bytes (`--bytes-b64`, `--value`, `opaque-object`), where the activation date used to be forced to the creation time.

### HSM
- `GetAttributes` on an HSM key (`hsm::…`) now returns the read-only vendor attribute `hsm-label`: the raw PKCS#11 `CKA_LABEL` as stored on the token (UTF-8 text, or lowercase hex when the label is not UTF-8). It is not copied to the next generation by `ReKey`, and `ckms attributes get --id hsm::…` lists it.

### Web UI
- The Locate "Details" dialog of an HSM key shows the raw `CKA_LABEL` as a copyable "HSM label (CKA_LABEL)" line (English, French and Chinese) and lists the key's tags, which `GetAttributes` omits unless requested. The keyset (`RotateName`, `RotateGeneration`), rotation schedule and validity dates decoded from the label stay in the attribute list.
- Add optional Activation Date and Deactivation Date pickers to the create forms of symmetric, RSA, EC, PQC, PGP and FPE keys, Covercrypt master and user keys, secret data and opaque objects, matching the new `ckms` creation options.
- Web UI: setting an Activation or Deactivation Date in Attributes Set no longer fails with "a character literal was not valid"; the WASM attribute builder now parses the Unix-seconds value the UI and the CLI send.
- The "SSH Certificate" and "SSH CA & Roles" menus are now one "SSH" menu with two entries; the pages moved to `/ui/ssh/certificate` and `/ui/ssh/ca`.

## Bug Fixes

### HSM
- `SetAttribute`, `AddAttribute` and `ModifyAttribute` of an Activation or Deactivation Date on an HSM key (`hsm::…`) used to return success while nothing was stored or enforced, so the key never deactivated. The dates are now stored in `CKA_START_DATE` / `CKA_END_DATE` at day granularity (UTC; a future Activation Date rounds up, a Deactivation Date is truncated, and both read back at midnight UTC) and enforced: a deactivated HSM key no longer protects data but still decrypts. `Create` / `CreateKeyPair` forward the dates the same way (a key pair needs the same dates on both halves). `Feature_Not_Supported` is returned only when the HSM cannot store dates.
- The KMS auto-rotation schedule of an HSM key is now stored in its `CKA_LABEL` instead of the date attributes, freeing them for validity dates; keys armed by an earlier version keep rotating. `ReKey` deactivates the previous generation.
- HSM keys are not counted by the `kms.keys.expiring_soon.count` metric.

### Auto-rotation
- Each generation created by the auto-rotation scheduler is now dated from its rotation (`Offset` = the key's Rotate Offset, 0 when unset; KMIP 2.1 Re-key / Re-key Key Pair / Re-certify): Activation Date = now + Offset, and, for a key with an Activation Date, Process Start, Protect Stop and Deactivation Dates shifted by as much. Before, every generation inherited the first key's Deactivation Date, so once it had elapsed every new generation was born Deactivated. HSM keys are unchanged (they stamp their own dates).
- **Behaviour change:** the Rotate Offset (`ckms ... set-rotation-policy --offset`) is the Offset of every automatic re-key (KMIP 2.1 §4.54), kept by each generation, instead of a delay of the first rotation: the schedule is `Initial Date + Rotate Interval` (§4.51). **Upgrade action:** a key armed with an offset > 0 now gets a Pre-Active replacement for that many seconds, and its keyset has no usable key meanwhile (the old key is deactivated and its Name moves to the replacement); unset the offset to keep a keyset in continuous use. An Offset that moves a date out of the supported range now fails the re-key with an error instead of panicking.
- A Pre-Active key with an Activation Date and a rotation policy is now picked up by the scheduler once its Activation Date has passed. Before, only Active keys were selected, and a Pre-Active key becomes Active lazily, on access, so a key nobody used was never rotated. An HSM keyset head whose Activation Date (`CKA_START_DATE`) is still ahead is not rotated.

### Web UI
- The symmetric, RSA, EC and PQC key creation forms no longer fail with "Cannot convert null to a BigInt" when the rotation interval or offset field was cleared, and destroy the key (pair) they just created when applying its rotation policy fails, instead of leaving it behind.

### Server
- A missing HSM object (for example a `key_encryption_key` that does not exist on the token) now fails with `Item_Not_Found` (HTTP 422) and a message naming the missing `CKA_ID` / `CKA_LABEL`, and the server key encryption key when it is that key, instead of an HTTP 500 "Object not found".
- `Locate` applies the time-based lifecycle transitions (Pre-Active → Active at the Activation Date, → Deactivated at the Deactivation Date, KMIP 2.1 §4.57) to the objects it matches and persists them. Before, an object nobody had used since its date passed was still reported, and filtered by `State`, as Pre-Active or Active.
- `Activate` on a Pre-Active HSM key no longer fails with "unsupported HSM atomic operation".

### CLI
- `ckms attributes get` now returns the `RotateAutomatic`, `RotateDate` (milliseconds), `RotateGeneration`, `RotateInterval`, `RotateLatest`, `RotateName` and `RotateOffset` attributes of a key; they were silently dropped, whether selected with `--attribute` or not.
- `ckms attributes get` (and the Web UI attribute view, which shares the same parser through WASM) now returns the `DeactivationDate` attribute; it was silently dropped. It is returned in milliseconds, like `ActivationDate`.
- The help text of `--activation-date` said "milliseconds" while the value has always been parsed as Unix **seconds**; the help now says seconds.

### Upgrade notes

- HSM keysets: the auto-rotation schedule now lives in the tagged `CKA_LABEL`. After a downgrade to a release that reads it from `CKA_START_DATE`/`CKA_END_DATE`, schedules armed by this version are not seen and auto-rotation stops until re-armed. Keys armed by an older release keep rotating after the upgrade.
