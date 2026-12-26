# Connecting several HSMs

Eviden KMS can connect to **multiple Hardware Security Modules simultaneously**.
Each HSM instance is independently initialised via PKCS#11 and exposed to the rest
of the server through a unique *routing prefix* derived from its model name.

![Eviden KMS routes each KMIP operation to one of several HSMs by UID prefix](diagrams/multi_hsm_overview.svg)

---

## Routing prefix scheme

Every KMS object stored inside an HSM has a UID of the form:

```text
hsm::<model>::<slot_id>::<key_id>
```

The model name embedded in the prefix allows the server to route any KMIP operation
to the correct HSM without additional configuration.

![KMIP operation routed by UID prefix to the matching HSM](diagrams/multi_hsm_routing.svg)

| Configuration | Prefix | Example UID |
|---|---|---|
| Single `softhsm2` instance | `hsm::softhsm2` | `hsm::softhsm2::0::my-aes-key` |
| Single `utimaco` instance | `hsm::utimaco` | `hsm::utimaco::0::another-key` |
| First of three `softhsm2` instances | `hsm::softhsm2` | `hsm::softhsm2::0::key-a` |
| Second of three `softhsm2` instances | `hsm::softhsm2_1` | `hsm::softhsm2_1::1::key-b` |
| Third of three `softhsm2` instances | `hsm::softhsm2_2` | `hsm::softhsm2_2::2::key-c` |

When the same model appears more than once, the second instance gets the suffix
`_1`, the third `_2`, and so on (e.g. `hsm::softhsm2`, `hsm::softhsm2_1`,
`hsm::softhsm2_2`).

---

## Configuration

### Option A — flat single-HSM CLI flags (backward compatible)

The existing `--hsm-model`, `--hsm-admin`, `--hsm-slot`, and `--hsm-password`
flags continue to work exactly as before.  They configure **one** HSM instance
whose prefix is `hsm`: its keys are addressed as `hsm::<slot_id>::<key_id>`, without the model name.

### Option B — TOML `[[hsm_instances]]` array (multi-HSM)

Add one `[[hsm_instances]]` section per HSM in `kms.toml`.  Both options can be combined: the flat flags add one instance with prefix `hsm`, and each `[[hsm_instances]]` section adds one instance with prefix `hsm::<model>` (suffixed `_1`, `_2`, … for repeated models).

```toml
# First HSM — prefix "hsm::softhsm2"
[[hsm_instances]]
hsm_model    = "softhsm2"
hsm_admin    = ["tech@example.com"]
hsm_slot     = [0]
hsm_password = ["changeme"]

# Second HSM — prefix "hsm::utimaco"
[[hsm_instances]]
hsm_model    = "utimaco"
hsm_admin    = ["tech@example.com"]
hsm_slot     = [0, 1]
hsm_password = ["slot0pass", "slot1pass"]

# Third HSM — same model as first, disambiguated as "hsm::softhsm2_1"
[[hsm_instances]]
hsm_model    = "softhsm2"
hsm_admin    = ["tech@example.com"]
hsm_slot     = [2]
hsm_password = ["anotherpass"]
```

| Field | Description |
|---|---|
| `hsm_model` | HSM model: `luna`, `softhsm2`, `utimaco`, `proteccio`, `crypt2pay`, `smartcardhsm`, `aws_cloudhsm`, `azure_cloud_hsm`, `gcp_cloud_hsm`, `kryoptic`, `idemia_sphere`, `other` |
| `hsm_admin` | List of KMS user identities that have admin rights on this HSM |
| `hsm_slot` | PKCS#11 slot indices to open |
| `hsm_password` | Login passwords for the corresponding slots (same order as `hsm_slot`) |

Create a key on a given HSM by putting its routing prefix in the UID (here the `softhsm2` and `utimaco` instances configured above):

```shell
ckms sym keys create --algorithm aes --number-of-bits 256 hsm::softhsm2::0::key-a
ckms sym keys create --algorithm aes --number-of-bits 256 hsm::utimaco::0::another-key
```

To change these settings (PINs, slots, HSM instances, HSM admins) without restarting the server, see [Reloading the HSM configuration without a restart](hsm_config_reload.md).

---

## Checking HSM status at runtime

The `GET /hsm/status` endpoint returns a JSON array of all configured HSM
instances. Authentication is required (pass the usual credentials):

```bash
curl http://localhost:9998/hsm/status
```

Example response:

```json
[
  {
    "prefix": "hsm::softhsm2",
    "model": "softhsm2",
    "slots": [
      { "slot_id": 0, "accessible": true }
    ]
  },
  {
    "prefix": "hsm::utimaco",
    "model": "utimaco",
    "slots": [
      { "slot_id": 0, "accessible": true },
      { "slot_id": 1, "accessible": false }
    ]
  }
]
```

The same information is available in the **HSM Status** page of the Web UI
(`Objects → HSM Status`).

---

## Supported platforms

HSM support is available on:

- Linux x86\_64 — all models (`luna`, `softhsm2`, `utimaco`, `proteccio`, `crypt2pay`, `smartcardhsm`, `aws_cloudhsm`, `azure_cloud_hsm`, `gcp_cloud_hsm`, `kryoptic`, `idemia_sphere`, `other`)
- Linux arm64 — `softhsm2`, `smartcardhsm`, `aws_cloudhsm`, `other`
- macOS (arm64 / x86\_64) — `softhsm2`, `smartcardhsm`, `kryoptic`, and `idemia_sphere`
- Windows x86\_64 — `idemia_sphere` (the [Idemia SPHERE](idemia_sphere.md) simulator is a Windows DLL), `softhsm2` and `other` (a PKCS#11 DLL named by `OTHER_HSM_PKCS11_LIB`, default `libkmshsm.dll`)

---

## See also

- [Thales Luna setup](luna.md)
- [SoftHSM2 setup](softhsm2.md)
- [Kryoptic setup](kryoptic.md)
- [Utimaco setup](utimaco.md)
- [Proteccio setup](proteccio.md)
- [Idemia SPHERE setup](idemia_sphere.md)
- [AWS CloudHSM setup](aws_cloudhsm.md)
- [Azure Cloud HSM setup](azure_cloud_hsm.md)
- [Keys stored in the HSM](hsm_operations.md)
- [Algorithms supported by each HSM model](algorithm_support.md)
