## Features

### HSM
- Reload the HSM configuration without restarting the server: the `[hsm]` keys and the `[[hsm_instances]]` list (PIN changes, slots and HSM instances added or removed, HSM admins) are read again from the startup configuration sources (`secret://` references included) and applied after a full validation; every other setting keeps its startup value. Affected slots are drained, new PINs are checked with a single login, the HSM instances, crypto oracles and object stores are swapped together, the key encryption key and HSM transport key checks run again, and any failure keeps (or restores) the previous configuration. PKCS#11 libraries are never unloaded. Each attempt writes one `hsm:config-reload` audit event, without any PIN ([#1794](https://github.com/Cosmian/kms/issues/1794))
- A PIN the token refused during a reload is not tried again on that slot for 5 minutes, so that repeated reloads of a wrong configuration cannot lock the HSM user PIN
- `SIGHUP` reloads the HSM configuration (Unix) instead of terminating the server; the packaged `cosmian_kms.service` maps `systemctl reload cosmian_kms` to it

### API
- Add `POST /hsm/reload` (active Crypto Officer only, empty JSON body): reloads the HSM configuration and answers the added, removed and changed HSM instances

### CLI
- Add `ckms server hsm-reload`: reloads the HSM configuration of the server (Crypto Officer) and prints the changes

### Web UI
- HSM Status: **Reload configuration** button (Crypto Officers) showing the changes, with a warning when a new PIN could not be checked

## Bug Fixes

### Config
- A configuration file that cannot be parsed or deserialized is reported with the error (and its line), no longer with the whole file content or the offending value, which could hold a PIN or a password

---

Closes #1794
