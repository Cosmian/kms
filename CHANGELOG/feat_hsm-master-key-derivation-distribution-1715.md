## Features

### HSM key distribution (#1715)
- KMIP `DeriveKey` with the `NIST800-108-C` method derives a key inside an HSM from a derive-only master key (SP 800-108r1 counter mode, CMAC-AES-256), with an operator-supplied counter and label. The derived key never leaves the HSM in the clear: it is stored in the KMS wrapped under a distribution KEK that the key ceremony provisioned on every HSM, and marked `hsm-bound`.
- KMIP `Import` into an `hsm::` unique identifier with `Key Wrap Type = Not Wrapped` unwraps such a blob inside the target HSM (`C_UnwrapKey`, AES-KWP) into a sensitive, non-extractable token key. Export or Get of an `hsm-bound` key returns the wrapped blob as stored.
- Re-Key of a derived key derives the next counter from the latest generation of its master key.
- HSM AES keys created with the `DeriveKey` usage mask (and no other) are derive-only master keys.
- HSM models declare their support in `HsmCapabilities::key_distribution`; a model without key-template support refuses these operations. Kryoptic stores no templates, so on it only the KMS-side guarantee level applies.

### Guards
- The KMS never opens an `hsm-bound` key, nor any key wrapped under a distribution KEK: Decrypt, unwrapped Export/Get, unwrapped database Import and software Re-Key are refused.

## Build
- `mise run test:hsm:kryoptic` configures and initialises a second Kryoptic token (`HSM_SLOT_ID_2`) for the two-slot key distribution test.
