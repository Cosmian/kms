# Reloading the HSM configuration without a restart

The Eviden KMS can apply a new HSM configuration while it runs: rotate an HSM PIN, add or remove a slot or an HSM, change the HSM admins. The server reads its configuration sources again, validates them as at startup and applies the HSM part only. Running requests keep being served and the KMS is not restarted.

![Eviden KMS reloads its HSM configuration without a restart](diagrams/hsm_config_reload_overview.svg)

## What can be reloaded

A reload applies these settings, and only these:

| Setting | Routing prefix |
|---|---|
| The top-level keys `hsm_model`, `hsm_admin`, `hsm_slot` and `hsm_password` | `hsm` |
| The `[[hsm_instances]]` list (see [Connecting several HSMs](multi_hsm.md)) | `hsm::<model>`, `hsm::<model>_1`, … |

Every other setting, including `key_encryption_key`, `hsm_transport_key`, the database, TLS and authentication settings, keeps its startup value until the next restart.

The server reads its configuration exactly as at startup: the same command line, the same environment and the same configuration file (`-c` or `COSMIAN_KMS_CONF`). `secret://` references are resolved again, so a PIN rotated in a [secret backend](../configuration/secret_backends.md) is picked up. A value given as a command-line flag or an environment variable (for example `KMS_HSM_PASSWORD`) is fixed for the life of the process: to change it with a reload, set it in the configuration file instead.

## Triggering a reload

### Sending SIGHUP (Linux and macOS)

Send `SIGHUP` to the server process. Once the server runs, `SIGHUP` no longer stops it. A `SIGHUP` that arrives during the first moments of startup, before the server installed its handler, still terminates the process: with systemd, wait until the service is up (`systemctl is-active cosmian_kms` prints `active`) before `systemctl reload`.

```bash
# systemd: the shipped cosmian_kms.service runs `kill -HUP $MAINPID` on reload
sudo systemctl reload cosmian_kms

# Docker
docker kill -s HUP <container>

# Kubernetes (the KMS is process 1 of the container)
kubectl exec <pod> -- kill -HUP 1
```

`SIGHUP` returns nothing: read the outcome in the server log or the audit trail (see [Audit events and logs](#audit-events-and-logs)).

### With ckms

The caller must be an active [Crypto Officer](../configuration/authorization/key_ceremony.md):

```bash
ckms server hsm-reload
```

It prints `The HSM configuration is unchanged.`, or `HSM configuration reloaded:` followed by the JSON answer of the server.

### With the REST API

`POST /hsm/reload` takes an empty JSON object as body (`{}` with `Content-Type: application/json`); a request without a JSON body is refused with HTTP 400 by the CSRF protection. Only an active Crypto Officer may call it; when no Crypto Officer is configured, the endpoint is refused to everyone (use `SIGHUP`).

```bash
curl --cacert ca.pem -X POST -H "Authorization: Bearer <TOKEN>" \
  -H 'Content-Type: application/json' -d '{}' \
  https://kms.example.com:9998/hsm/reload
```

| Status | Meaning |
|---|---|
| `200` | Reload applied, or nothing to change. The body lists the changes (below). |
| `400` | The request has no JSON body (CSRF protection). |
| `401` | The caller is not an active Crypto Officer: `an active Crypto Officer is required to reload the HSM configuration`. |
| `422` | Reload refused; the body gives the reason. The previous HSM configuration stays in force. |

The `200` body lists the added and removed HSM instances by prefix and, for each instance kept, the slots added or removed, the slots whose PIN changed and whether its admins changed. `pin_not_verified` appears only when a new PIN could not be checked (see [Rotating a PIN](#rotating-a-pin)). It never contains a PIN.

```json
{
  "added": ["hsm::utimaco"],
  "removed": [],
  "changed": [
    {
      "prefix": "hsm::softhsm2",
      "slots_added": [],
      "slots_removed": [],
      "pin_changed_slots": [0],
      "admins_changed": false
    }
  ]
}
```

### From the Web UI

Open **HSM Status** in the menu and click **Reload configuration**. The button is shown to Crypto Officers. The page then lists what changed, with a warning when a new PIN could not be checked.

## What the server does

1. **Validation.** The whole configuration must be valid as at startup: same parser, same startup checks. A configuration that removes the HSM instance or slot holding `key_encryption_key`, `previous_key_encryption_key` or `hsm_transport_key`, or the PIN of that slot, or that names an unsupported HSM model, is refused. A file that cannot be read or parsed is reported as `cannot load the server configuration (details in the server log)`; the log names the error and its line, never the values of the file. A refused reload changes nothing.
2. **No-op.** When the HSM configuration is identical, the reload succeeds at once: no drain, no HSM login.
3. **Drain.** The slots whose PIN changed and the removed slots are drained: running HSM operations finish and new ones wait. The drain is bounded to 30 seconds; on timeout the reload is refused and nothing changes.
4. **PIN check.** The sessions of a slot whose PIN changed are closed (without `C_Logout`, so another HSM instance sharing the token stays logged in). The KMS then checks the new PIN with exactly one `C_Login` per changed or added slot, without retry. A refused PIN refuses the reload and the previous PIN is restored. The KMS remembers, for each slot, the last PIN the token refused, for 5 minutes: a reload with that same PIN within that time is refused without any `C_Login`, so repeating the reload of a wrong configuration cannot lock the token. Only the last refused PIN is remembered: each different wrong PIN still costs one `C_Login`.
5. **Swap.** The HSM instances, their crypto oracles and object stores are replaced together. The [unwrapped-key cache](hsm_unwrapped_cache.md) and the object cache are emptied. Requests waiting for an HSM session continue on the new slot. HSM admin changes take effect at once.
6. **Wrapping checks.** When `key_encryption_key` or `hsm_transport_key` is configured, the startup checks run again: key encryption key wrapping, [HSM transport key](hsm_transport_key.md) copies in every slot, migration from `previous_key_encryption_key`, binding of stored objects and `rsa-aes-key-wrap` re-wrapping (see [Protecting KMS keys with an HSM key](hsm_wrapping.md)). If one fails, the previous HSM configuration is restored and the reload is reported as failed. Between the swap and the restore, requests can briefly see the new configuration.

The PKCS#11 libraries are never unloaded (no `C_Finalize`). A removed HSM instance stays loaded until the process exits, and is reused if a later reload adds it back.

After a reload, `GET /hsm/status`, the **HSM Status** page and `/health` show the configuration in force.

!!! warning "Check the result of every reload"
    Misspelled keys are not detected. A misspelled top-level HSM key (for example `hsm_passwords` or `hsm_slots`) is ignored, so the reload applies a configuration without that slot or instance. With more `hsm_slot` entries than `hsm_password` entries, the extra slots are dropped. After each reload, check `removed` and `changed` in the answer (or the log line and audit event for `SIGHUP`), or `GET /hsm/status`.

## Rotating a PIN

1. Change the PIN on the HSM with the vendor tools.
2. Put the new PIN in the configuration file (`hsm_password` or the `hsm_password` of the `[[hsm_instances]]` entry), or in the secret backend that a `secret://` reference points to.
3. Trigger a reload.

The answer lists the slot under `pin_changed_slots`.

Network and hardware HSMs check the PIN on the device, so a PIN changed with the vendor tools is seen by the next reload. Software tokens such as [SoftHSM2](softhsm2.md) load the token state when the PKCS#11 library is initialized; the library stays loaded across reloads, so a PIN changed by another process (for example `softhsm2-util` or `pkcs11-tool`) is only seen by the KMS after a restart.

!!! warning "Wrong new PIN"
    Once the PIN is changed on the HSM, the old PIN no longer works. If the new PIN in the configuration is wrong, the reload is refused and the KMS keeps the old PIN, which the HSM now rejects: the operations on that slot fail with login errors until a reload with the right PIN. `/health` only probes that each slot answers, without logging in, so it still reports the slot `UP`: check the reload answer or log, and run an operation on the slot. A reload also clears a PIN rejection latched at startup (a slot started with a wrong PIN) without a restart.

When two HSM instances use the same PKCS#11 library and slot, the session of the other instance keeps the token logged in (closing the sessions of the reconfigured slot does not log it out) and the new PIN cannot be checked. The reload succeeds, logs a warning and lists the slot under `pin_not_verified`.

## Adding or removing a slot or an HSM

Edit `hsm_slot` / `hsm_password` (same order), or add or remove an `[[hsm_instances]]` section, then reload. The answer lists new instances under `added`, removed ones under `removed`, and slot changes of a kept instance under `slots_added` / `slots_removed`.

Prefixes are assigned by position (`hsm::<model>`, then `hsm::<model>_1`, …), so removing an `[[hsm_instances]]` entry changes the prefix of the later entries of the same model; keys are addressed by prefix (see [Connecting several HSMs](multi_hsm.md#routing-prefix-scheme)). Changing the model of an entry is reported as one removal and one addition. A slot or instance that holds `key_encryption_key` or `previous_key_encryption_key` cannot be removed.

## Changing HSM admins

Edit `hsm_admin` (or the `hsm_admin` of the `[[hsm_instances]]` entry) and reload. The new list applies to the next request; the answer shows `"admins_changed": true` for the instance. See [Who can manage and use HSM keys](hsm_authorization.md).

## Audit events and logs

When audit logging is enabled, every reload attempt, successful or not, writes one [audit event](../configuration/audit-events.md#system-events) with operation `hsm:config-reload`:

| Field | Value |
|---|---|
| `user` | `system:sighup` for `SIGHUP` (the process cannot know who sent the signal), otherwise the Crypto Officer who called the API |
| `result` | `Success`, or `Failure` with the reason |
| `details` | JSON with `trigger` (`sighup` or `api`); on success `added`, `removed`, `changed` and `pin_not_verified` (when not empty); `rolled_back` (`true` or `false`) only when the wrapping checks failed after the swap |

The event never contains a PIN. With [fail-closed audit](../configuration/audit-logs.md#fail-closed-audit) (`fail_closed = true`), a `SIGHUP` reload first writes an `audit:intent` record and is refused if it cannot. A call to `POST /hsm/reload` is also audited as an HTTP request.

The server log shows one line per attempt, at `INFO` on success and `WARN` on refusal:

```text
HSM configuration reloaded (sighup): added [...], removed [...], changed [...]; every other setting keeps its startup value
HSM configuration reload refused (api), the previous configuration is kept: <reason>
```

## Clusters

Each KMS node reloads on its own. Update the configuration of every node, then send `SIGHUP` to, or call `POST /hsm/reload` on, each node: a call through a load balancer reaches one node only.

## Windows

Windows has no `SIGHUP`, and the Windows service has no reload control (`sc control` parameter change is not supported). Reload with `ckms server hsm-reload`, `POST /hsm/reload` or the Web UI, or restart the service.
