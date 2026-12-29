---
title: "ADR-2026-12-25: Reload the HSM configuration without reinitializing PKCS#11 libraries"
status: "Accepted"
date: "2026-12-25"
authors: "KMS maintainers"
tags: ["architecture", "decision", "hsm", "operations"]
supersedes: ""
superseded_by: ""
---

# ADR-2026-12-25: Reload the HSM configuration without reinitializing PKCS#11 libraries

## Status

Accepted

## Context

Issue #1794 (part of #1724). Rotating an HSM PIN, adding or removing a slot or an HSM, or changing the HSM admins required a server restart. The HSM state was write-once: `GLOBAL_HSMS`, the `KMS::hsm` and `KMS::hsm_instances` fields and `ServerParams::hsm_instances` never changed after startup. Constraints:

- `HsmLib` calls `C_Finalize` when dropped, and two instances loading the same PKCS#11 module share it: dropping one would finalize the other while requests hold its sessions.
- PKCS#11 login is application-wide per token (PKCS#11 v2.40 §5.6, `C_Login`): a new PIN cannot be checked while a session of the old login is open, and closing the last session logs the application out.
- The startup checks of the key encryption key and of the HSM transport key (`ensure_kek_wrapping`, `ensure_hsm_transport_key`, `migrate_from_previous_kek`, `bind_stored_objects`, `rewrap_with_rsa_aes_key_wrap`) must hold for the new configuration.

## Decision

1. **Triggers.** `SIGHUP` (Unix; `systemctl reload` through `ExecReload`), the authenticated `POST /hsm/reload` route (active Crypto Officer only, JSON body required against CSRF), `ckms server hsm-reload` and a button of the Web UI HSM status page. Windows has no signal: the route, `ckms` or the UI, otherwise a restart.
2. **Source.** A reload reads the configuration sources again exactly as at startup (`ServerParams::config_loader`, set by the binary to `ClapConfig::load_configuration`): same arguments, environment, file and `secret://` resolution. The whole configuration must pass `ServerParams::try_from` and the startup checks; only its HSM part is applied.
3. **No library re-initialization.** An instance whose `(prefix, model)` stays keeps its HSM handle and only its slot table changes (`HSM::reconfigure_slots`). A removed instance closes its slots and stays loaded in a process-wide registry until exit; adding it back reuses it. `C_Finalize` only runs at process exit.
4. **Slots.** Slots whose PIN changed and removed slots are drained (all session permits taken, at most 30 s). The sessions of a changed slot are closed so that the token logs out, then each changed or added slot is logged in once with its new PIN. Any failure restores the previous PINs and changes nothing else.
5. **Atomic swap.** The HSM runtime (instances, HSM handles, health probes) is one `Arc` snapshot swapped under the crypto oracle write lock together with the oracles and the HSM object stores; the object and unwrapped-key caches are emptied.
6. **Checks.** A configuration dropping the slot of the key encryption key is refused before any change. When a key encryption key or an HSM transport key is configured, the five startup checks run after the swap; a failure restores the previous configuration.
7. **Audit.** One `hsm:config-reload` event per attempt (user `system:sighup` or the Crypto Officer), never a PIN.

## Consequences

- Operators rotate PINs and change slots, HSMs and HSM admins without downtime; other settings still need a restart.
- `SIGHUP` no longer terminates the server.
- Runtime readers use `KMS::hsm_runtime()`; `ServerParams::hsm_instances` is the startup value only.
- Between the swap and a rollback, requests may briefly see the new configuration.
- If the PIN was already changed on the HSM and the new configured PIN is wrong, the slot stays unusable until a reload with the right PIN.
- Each node of a cluster reloads separately.

## Alternatives Considered

- **Rebuild the whole `KMS`.** Rejected: drops `HsmLib` handles shared with in-flight requests (`C_Finalize` races).
- **File watcher.** Rejected: partial writes, and no explicit operator intent.
- **Endpoint only, no `SIGHUP`.** Rejected: the usual daemon reload (`systemctl reload`, `docker kill -s HUP`) must work without credentials on the host.

## References

- Issue #1794, #1724.
- PKCS#11 v2.40 §5.4 (`C_Initialize`, `C_Finalize`), §5.6 (`C_Login`, `C_CloseSession`).
- [Reloading the HSM configuration without a restart](../docs/hsm_support/hsm_config_reload.md).
