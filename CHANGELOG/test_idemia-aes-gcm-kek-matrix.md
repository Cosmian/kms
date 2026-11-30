## Bug Fixes

### Windows installer and service

- **Hardening:** the server installer now installs in `C:\Program Files\Cosmian KMS Server` instead of `%LOCALAPPDATA%\Cosmian KMS Server`. The `CosmianKMS` service runs as `LocalSystem`; from the user-writable directory, any process of the installing user could replace `cosmian_kms.exe` or `kms.toml` and obtain SYSTEM at the next service start. `data`, `logs` and `kms.toml` are now accessible to `SYSTEM` and Administrators only.
- The service used a data path relative to its working directory and created its SQLite database in `C:\Windows\System32\cosmian-kms\sqlite-data`, orphaned by the uninstaller. The installer now sets `root_data_path` and `rolling_log_dir` to `<install dir>\data` and `<install dir>\logs`. **Upgrade action:** nothing to do, the installer copies an existing `C:\Windows\System32\cosmian-kms\sqlite-data` database to `<install dir>\data\sqlite-data` (the original is left in place and can be deleted once the upgraded server is verified) and moves the files of a previous `%LOCALAPPDATA%` install.
- The uninstaller no longer deletes `<install dir>\data` (the key database).
- A fresh install binds `127.0.0.1:9998` instead of `0.0.0.0:9998`, so the service starts without an authentication method. **Upgrade action:** to accept remote clients, set `hostname` in the `[http]` section of `kms.toml`, configure authentication and open the firewall port.
- The service now handles the host `Shutdown` control, stops gracefully, and reports a non-zero exit code when the server fails, so the recovery actions of the service apply (`sc failureflag`).
- `cosmian_kms.exe` run from a console finds the `kms.toml` that sits next to it, as the service does.
- The CLI installer reports when the CNG KSP could not be registered (it runs without elevation) with the elevated command to run, no longer offers to launch `ckms` on the finish page, unregisters the KSP before deleting `ckms.exe`, and the server and CLI uninstallers remove their `PATH` entry without turning `%VAR%` entries of `PATH` into fixed values.

### HSM

- Windows, FIPS build: an OpenSSL-based PKCS#11 library built with mingw (SoftHSM2, the backend of the Idemia SPHERE simulator) no longer fails to log in (`Failed logging in. Return code: 160`, `CKR_PIN_INCORRECT`) on the first HSM operation. The KMS now hides its `OPENSSL_CONF` from the library's `msvcrt.dll` environment before loading it, so the library does not load the KMS's OpenSSL FIPS provider a second time.

## Documentation

- Windows: service management, silent install, upgrade, firewall and uninstall behaviour of the server installer; corrected installation directories (`Cosmian KMS Server`, `Cosmian KMS CLI`), default configuration path and CLI examples.

## CI

- The Windows package smoke test also runs for the non-FIPS server installer and checks the install location, ACLs, data directory and service recovery settings.

## Testing

- Idemia SPHERE simulator: `test_hsm_idemia.ps1 -SimulatorLevel <FIPS|NON_FIPS>` runs a KMS build against either simulator security level (all four FIPS / non-FIPS combinations). All four combinations run the same steps (key-level tests, vectors, startup, shared-server suites, `cosmian_kms.exe` start with KMIP smoke) with an HSM-held AES-GCM key-encryption key; FIPS builds reach the simulator through the IV-generating shim. The `windows-hsm-idemia` CI leg also runs the combination with the other simulator level.
