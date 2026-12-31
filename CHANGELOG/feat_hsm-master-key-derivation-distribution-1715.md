## Features

### HSM key distribution (#1715)
- KMIP `DeriveKey` with the `NIST800-108-C` method derives a key inside an HSM from a derive-only master key (SP 800-108r1 counter mode, CMAC-AES-256), with an operator-supplied counter and label. The derived key never leaves the HSM in the clear: it is stored in the KMS wrapped under a distribution KEK that the key ceremony provisioned on every HSM, and marked `hsm-bound`.
- KMIP `Import` into an `hsm::` unique identifier with `Key Wrap Type = Not Wrapped` unwraps such a blob inside the target HSM (`C_UnwrapKey`, AES-KWP) into a sensitive, non-extractable token key. Export or Get of an `hsm-bound` key returns the wrapped blob as stored.
- Re-Key of a derived key derives the next counter from the latest generation of its master key.
- HSM AES keys created with the `DeriveKey` usage mask (and no other) are derive-only master keys.
- HSM models declare their support in `HsmCapabilities::key_distribution`; a model without key-template support refuses these operations. Kryoptic and Proteccio take part; neither stores the templates, so on them only the KMS-side guarantee level applies.

### CLI
- `ckms derive-key --derivation-method nist800-108-c --key-id hsm::<model>::<slot>::<id> --counter <n> [--label <text>] --wrapping-key-id <hsm key>` derives a key in the HSM and stores it wrapped.
- `ckms sym keys create --key-usage <usage>` (repeatable) sets the usage of the generated key, for example `derive-key` for an HSM master key.
- `ckms sym keys import --unwrap --unwrapping-key-id <hsm key>` imports a wrapped key into an `hsm::` unique identifier, replacing the wrapping key named in the file by the key on the target HSM.

### Web UI
- Derive Key has a `NIST SP 800-108 (counter)` method: master key, counter, label, wrapping key and output length; no salt, IV or digest. It runs in the HSM and returns the wrapped key's identifier.
- Create Symmetric Key has a `Key usage` multi-select, for example `Derive key` only for an HSM master key.
- Import Key has an `Unwrapping key ID` field, shown when `Unwrap before import` is checked, to import an HSM-wrapped key into an `hsm::` identifier on the target HSM.
- The labels exist in English, French and Chinese.

### Guards
- The KMS never opens an `hsm-bound` key, nor any key wrapped under a distribution KEK: Decrypt, unwrapped Export/Get, unwrapped database Import and software Re-Key are refused.
- Destroy of an HSM key that still wraps objects stored in the KMS database is refused (permission denied), for every owner of those objects.
- A derived key can be derived into a database identifier only: an `hsm::` identifier in the Derive Key request is refused. The default unwrap types never apply to an `hsm-bound` key. A master key not marked sensitive is refused.
- Each (master key generation, label, length, counter) is reserved for good in the new `derivation_reservations` table before the HSM derives, across all owners and distribution KEKs, and survives Destroy and Destroy with `remove`: DeriveKey of a reserved tuple is refused without naming the existing key, and Re-Key takes the counter after the highest one reserved.
- Export lifts the Not Extractable check for an `hsm-bound` key only when it is stored wrapped under a distribution KEK; a client-set marker on any other object does not.
- Re-Key of a derived key honours the Offset: the replacement is derived with the next counter and its Activation Date is now + Offset (Pre-Active until then), so scheduled rotation with a Rotate Offset no longer fails. An out-of-range Offset and request attributes are refused.
- Import into an HSM is reserved to the HSM admin, like any other HSM object creation, and a distribution KEK cannot wrap a caller-chosen key (key-wrap Encrypt, or wrapping an object with it): it only wraps inside an HSM, through Derive Key.
- The `hsm-bound`, `derivation-counter` and `derivation-label` markers live under the server's configured vendor identification (`cosmian` by default, `--vendor-identification`): under that identification Set, Add, Modify and Delete Attribute refuse them and a wildcard Delete Attribute keeps them, whatever the identification is ([#1920](https://github.com/Cosmian/kms/issues/1920)).

### Database
- New `derivation_reservations` table (Redis-with-Findex: `derivation_reservations::*` and `derivation_max_counter::*` keys), created at startup; an older KMS ignores it. **Upgrade action:** on a multi-region PostgreSQL/Spock deployment, run `SELECT spock.repset_add_table('default', 'derivation_reservations');` on every node.

## Bug Fixes
- `GetAttributes`, `Get` and `Export` of a retired keyset generation report `Rotate Latest = false`; they returned a stale `true` because Re-Key cleared the rotation flags only on the stored attributes, not on the copy inside the key block.
- `ckms sym keys re-key --key-id` help text describes the key identifier (it described tags).

## Documentation
- Key rotation pages: rotation state is the KMIP 2.1 `Rotate *` attributes; Re-Key covers symmetric keys only and never unwraps a wrapped key; wrapping-key dependants, first auto-rotation time, metric labels and diagrams corrected.
- New KMIP Vendor Attributes page.

## Build
- `mise run test:hsm:kryoptic` configures and initialises a second Kryoptic token (`HSM_SLOT_ID_2`) for the two-slot key distribution test.
