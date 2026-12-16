# 5.31.0 release notes (full text)

Full text of the branch files consolidated into the 5.31.0 entry of [`CHANGELOG.md`](../../CHANGELOG.md); each section is one archived branch file, unedited except heading levels.


## ci_ekm-sql-server

#### CI

- New CI unit `windows-ekm-sql-server`: the integration suite of [Cosmian/ekm_sql_server](https://github.com/Cosmian/ekm_sql_server) (SQL Server EKM provider DLL, TDE, `ENCRYPTBYKEY`) runs on `windows-2022` against the freshly built KMS over mTLS, with a SQL Server 2022 Developer installed on the runner. It runs when KMIP routes, operations, middlewares, TLS configuration, `kmip`, `crypto`, `access`, `interfaces`, SQLite `server_database` store or `test_data` change; the provider is pinned to a commit (`$EkmRef` in `.mise/scripts/windows/test_ekm_sql_server.ps1`).

#### Bug Fixes

##### Windows installers
- The Windows server and `ckms` installers no longer replace the system or user `PATH` with their own directory when it is longer than 1024 characters (an NSIS string limit made `ReadRegStr` return an empty value). The new `add_path_entry.ps1` appends the install directory to the raw registry value.


## docs_document-azure-ekm-tag-1711

#### Documentation

- Document the `_azure_ekm` system tag in the object tagging reference ([#1711](https://github.com/Cosmian/kms/issues/1711))


## feat_ci-test-coverage-forks-878

#### CI

##### Packaging and releases
- Publish the SBOMs on package.cosmian.com as soon as the four ubuntu-24.04 package legs finish: `packaging.yml` now builds the arm64 and macOS packages in a separate `packages-other` job that `publish-sbom` no longer waits for ([#878](https://github.com/Cosmian/kms/issues/878))
- Publish the `CHANGELOG.md` entry of the tag as the description of the GitHub Release (`release-notes` job of `packaging.yml`, using `.mise/scripts/release/publish_github_release.sh`) ([#878](https://github.com/Cosmian/kms/issues/878))
- Pass the version to `extract_changelog.sh` as awk data instead of interpolating it in the awk program, and match the `## [<version>]` heading literally

##### Test coverage on forks
- Pin with tests that fork pull requests run every database leg (sqlite, PostgreSQL, MySQL, MariaDB, Percona, Redis) and that the nightly run keeps every unit ([#878](https://github.com/Cosmian/kms/issues/878))

---

Closes #878


## feat_ckms-deactivation-date

#### Features

##### CLI
- Add `ckms attributes set|modify|delete --deactivation-date <unix-seconds>` to set the KMIP Deactivation Date of an object. Once the date has passed the object becomes Deactivated and can no longer protect data (KMIP 2.1 §4.57).
- Add `--activation-date <unix-seconds>` and `--deactivation-date <unix-seconds>` to the object creation commands: `sym|rsa|ec|pqc|pgp|fpe keys create`, `cc keys create-master-key-pair|create-user-key`, `secret-data create` and `opaque-object create`. A future activation date creates the object Pre-Active; a past deactivation date creates it Deactivated. They also apply when the object is created from supplied bytes (`--bytes-b64`, `--value`, `opaque-object`), where the activation date used to be forced to the creation time.

##### HSM
- `GetAttributes` on an HSM key (`hsm::…`) now returns the read-only vendor attribute `hsm-label`: the raw PKCS#11 `CKA_LABEL` as stored on the token (UTF-8 text, or lowercase hex when the label is not UTF-8). It is not copied to the next generation by `ReKey`, and `ckms attributes get --id hsm::…` lists it.

##### Web UI
- The Locate "Details" dialog of an HSM key shows the raw `CKA_LABEL` as a copyable "HSM label (CKA_LABEL)" line (English, French and Chinese) and lists the key's tags, which `GetAttributes` omits unless requested. The keyset (`RotateName`, `RotateGeneration`), rotation schedule and validity dates decoded from the label stay in the attribute list.
- Add optional Activation Date and Deactivation Date pickers to the create forms of symmetric, RSA, EC, PQC, PGP and FPE keys, Covercrypt master and user keys, secret data and opaque objects, matching the new `ckms` creation options.
- Web UI: setting an Activation or Deactivation Date in Attributes Set no longer fails with "a character literal was not valid"; the WASM attribute builder now parses the Unix-seconds value the UI and the CLI send.
- The "SSH Certificate" and "SSH CA & Roles" menus are now one "SSH" menu with two entries; the pages moved to `/ui/ssh/certificate` and `/ui/ssh/ca`.

#### Bug Fixes

##### HSM
- `SetAttribute`, `AddAttribute` and `ModifyAttribute` of an Activation or Deactivation Date on an HSM key (`hsm::…`) used to return success while nothing was stored or enforced, so the key never deactivated. The dates are now stored in `CKA_START_DATE` / `CKA_END_DATE` at day granularity (UTC; a future Activation Date rounds up, a Deactivation Date is truncated, and both read back at midnight UTC) and enforced: a deactivated HSM key no longer protects data but still decrypts. `Create` / `CreateKeyPair` forward the dates the same way (a key pair needs the same dates on both halves). `Feature_Not_Supported` is returned only when the HSM cannot store dates.
- The KMS auto-rotation schedule of an HSM key is now stored in its `CKA_LABEL` instead of the date attributes, freeing them for validity dates; keys armed by an earlier version keep rotating. `ReKey` deactivates the previous generation.
- HSM keys are not counted by the `kms.keys.expiring_soon.count` metric.

##### Auto-rotation
- Each generation created by the auto-rotation scheduler is now dated from its rotation (`Offset` = the key's Rotate Offset, 0 when unset; KMIP 2.1 Re-key / Re-key Key Pair / Re-certify): Activation Date = now + Offset, and, for a key with an Activation Date, Process Start, Protect Stop and Deactivation Dates shifted by as much. Before, every generation inherited the first key's Deactivation Date, so once it had elapsed every new generation was born Deactivated. HSM keys are unchanged (they stamp their own dates).
- **Behaviour change:** the Rotate Offset (`ckms ... set-rotation-policy --offset`) is the Offset of every automatic re-key (KMIP 2.1 §4.54), kept by each generation, instead of a delay of the first rotation: the schedule is `Initial Date + Rotate Interval` (§4.51). **Upgrade action:** a key armed with an offset > 0 now gets a Pre-Active replacement for that many seconds, and its keyset has no usable key meanwhile (the old key is deactivated and its Name moves to the replacement); unset the offset to keep a keyset in continuous use. An Offset that moves a date out of the supported range now fails the re-key with an error instead of panicking.
- A Pre-Active key with an Activation Date and a rotation policy is now picked up by the scheduler once its Activation Date has passed. Before, only Active keys were selected, and a Pre-Active key becomes Active lazily, on access, so a key nobody used was never rotated. An HSM keyset head whose Activation Date (`CKA_START_DATE`) is still ahead is not rotated.

##### Web UI
- The symmetric, RSA, EC and PQC key creation forms no longer fail with "Cannot convert null to a BigInt" when the rotation interval or offset field was cleared, and destroy the key (pair) they just created when applying its rotation policy fails, instead of leaving it behind.

##### Server
- A missing HSM object (for example a `key_encryption_key` that does not exist on the token) now fails with `Item_Not_Found` (HTTP 422) and a message naming the missing `CKA_ID` / `CKA_LABEL`, and the server key encryption key when it is that key, instead of an HTTP 500 "Object not found".
- `Locate` applies the time-based lifecycle transitions (Pre-Active → Active at the Activation Date, → Deactivated at the Deactivation Date, KMIP 2.1 §4.57) to the objects it matches and persists them. Before, an object nobody had used since its date passed was still reported, and filtered by `State`, as Pre-Active or Active.
- `Activate` on a Pre-Active HSM key no longer fails with "unsupported HSM atomic operation".

##### CLI
- `ckms attributes get` now returns the `RotateAutomatic`, `RotateDate` (milliseconds), `RotateGeneration`, `RotateInterval`, `RotateLatest`, `RotateName` and `RotateOffset` attributes of a key; they were silently dropped, whether selected with `--attribute` or not.
- `ckms attributes get` (and the Web UI attribute view, which shares the same parser through WASM) now returns the `DeactivationDate` attribute; it was silently dropped. It is returned in milliseconds, like `ActivationDate`.
- The help text of `--activation-date` said "milliseconds" while the value has always been parsed as Unix **seconds**; the help now says seconds.

##### Upgrade notes

- HSM keysets: the auto-rotation schedule now lives in the tagged `CKA_LABEL`. After a downgrade to a release that reads it from `CKA_START_DATE`/`CKA_END_DATE`, schedules armed by this version are not seen and auto-rotation stops until re-armed. Keys armed by an older release keep rotating after the upgrade.


## feat_default-curve-p384

#### Features

##### Elliptic curves
- NIST P-384 is now the default curve of `ckms ec keys create` and `ckms ssh ca create`, and is preselected in the Web UI EC key creation and SSH CA forms. NIST P-256 is labelled "legacy" (CLI help, Web UI curve lists); it remains fully supported and can still be selected with `--curve nist-p256`.

#### Bug Fixes

##### CLI
- `ckms ec sign --curve` is now optional and has no default. When omitted, no digest parameters are sent and the server default (SHA-256) or the key's stored parameters apply, which matches `ckms ec sign-verify` for any key curve. Pass `--curve` only to select the digest of a P-384 (SHA-384) or P-521 (SHA-512) key.

#### Build

- Upgrade `serde_json` from 1.0.154 to 1.0.157 to fix RUSTSEC-2026-0649 and RUSTSEC-2026-0650.


## feat_docs-tables-too-wide-1626

#### Documentation

- Tables with long first-column text, such as on "Upgrading to 5.30", now wrap inside the content column instead of scrolling horizontally ([#1626](https://github.com/Cosmian/kms/issues/1626)).


## feat_ekm_rotation_sync

#### Features

##### Azure EKM

- Mark keys bound to Azure EKM with the protected `_azure_ekm` system tag, set on `/metadata`, `/wrapkey` and `/unwrapkey` and carried to rotated keys. Keys that already hold a `*.managedhsmclient.azure.net` grant are recognised without any migration ([#1540](https://github.com/Cosmian/kms/issues/1540))
- Refuse to destroy an Azure EKM key that was not explicitly revoked, since data that Azure wrapped under it can no longer be unwrapped once it is destroyed. Revoking a key retired by rotation now records its revocation reason, which lifts the refusal
- Document the Azure EKM rotation behaviour (replacement key identifiers, access grants and destruction) in the Azure EKM guide

#### Bug Fixes

##### Azure EKM

- Give a rotated Azure EKM key a UUID identifier instead of `name@N`, which Azure Managed HSM rejects (`^[A-Za-z0-9-]{1,64}$`). The keyset keeps resolving through `name@latest`
- Serve `sensitive` and non-extractable AES-256 and RSA keys on `/metadata`: the key material is no longer read through the KMIP `Get` operation, which refuses them. A Deactivated or Destroyed key now gets `403 KeyDisabled` instead of a server error

---

Closes #1540


## feat_expiry-alert-cron

#### Features

##### Monitoring

- Expiry alert: a background job logs one `WARN` line per object about to expire, in a `key=value` format any log tool (ELK, Splunk, Loki, rsyslog, journald, Vector, Fluent Bit) can parse. It covers every object with a Deactivation Date and, for certificates, the X.509 `notAfter` (the earliest of the two is reported). Each check logs every object expiring within `expiry_alert_horizon_days` (default 30), then an `INFO` summary line with `event="expiry_check"`. The first check runs at startup. The job keeps no state, so a restart or a cluster needs no setup; each node logs once per interval, so deduplicate on `uid`. Follower regions of a multi-region deployment do not run it.

  ```text
  WARN ... event="object_expiring" uid="63dba88e-…" object_type="SymmetricKey" expiry_source="deactivation_date" expires_at="2026-12-16T09:35:42Z" days_left=2 [expiry-alert] SymmetricKey 63dba88e-… expires in 2 day(s) at 2026-12-16T09:35:42Z (deactivation_date)
  ```

  When audit is enabled, each `WARN` line is also recorded in the audit trail as an `expiry:object-expiring` event (`user` `"server"`, `object_uid` set, the same fields in `details`).

  New server settings: `expiry_alert_check_interval_secs` (`--expiry-alert-check-interval-secs`, default 86400; `0` disables the job, otherwise at least 60) and `expiry_alert_horizon_days` (`--expiry-alert-horizon-days`, default 30). **Note:** the job is enabled by default; set `expiry_alert_check_interval_secs = 0` to turn it off.


## feat_haproxy-pkcs11-852

#### Features

- HAProxy integration (#852): HAProxy terminates TLS with a private key held only in the KMS, through the OpenSSL 3 `pkcs11-provider` and `libcosmian_pkcs11`. New integration page `integrations/network/haproxy.md`. Current limits (TLS 1.2 with RSA PKCS#1 v1.5, single-process HAProxy without `-W`/`-D`) are documented there and tracked in #1583 and #1584.

#### Testing

- Added `mise run test:pkcs11:haproxy` (`test_haproxy.sh`): provisions an RSA-2048 key pair and certificate in the KMS with the shared `.mise/lib/pkcs11_tls.sh` helpers, starts HAProxy in front of a local HTTP backend with a `pkcs11:` URI as key, checks that `curl` completes a verified handshake served by a KMIP `Sign`, and that the handshake fails once the KMS is stopped.
- Added `WITH_HAPROXY=1` to `shell.nix` and the nix-shell environment pass-through.


## feat_helm-multi-region

#### Features

##### Helm chart

- Add the `kms.regionRole` value (`leader` or `follower`, rendered as `KMS_REGION_ROLE`) for a multi-region active-active
  deployment. It is empty by default (single region, the rendered Deployment is unchanged). The chart refuses any other
  value, and `follower` on the `sqlite` and `redis-findex` backends ([#1662](https://github.com/Cosmian/kms/issues/1662)).
- Add example values for a leader and a follower region in `charts/cosmian-kms/examples/multi-region/`: PostgreSQL URL
  from a Secret, two replicas, a `PodDisruptionBudget` and a soft `topologySpreadConstraints` over the zones. See
  [Kubernetes — Helm Chart Deployment](../documentation/docs/integrations/kubernetes/helm.md#multi-region-active-active).
- Add `mise run test:k8s:multi-region`, run in CI (non-FIPS) by the `helm-multi-region` job of `packaging-kubernetes.yml`:
  the chart is deployed as a leader and a follower on two kind clusters against two pgEdge/Spock nodes; a key created in
  one region is readable in the other, and CRL generation answers HTTP 422 on the follower.

---

Closes #1662


## feat_hsm-key-exchange-key-list

#### Features

##### HSM

- Check `hsm_transport_key` at startup: the server refuses to start when a slot of a configured HSM instance holds no copy of the generation in use of the transport key (the newest one, or the previous one while the newest is still `PreActive`). Until now the first Encrypt or Decrypt on a sensitive HSM key of that slot failed instead. **Upgrade action:** load the copy of the transport key (AES key, or public key of the RSA/EC pair) on every configured slot before restarting, and create the transport key on a KMS started without `hsm_transport_key`.

#### Documentation

##### HSM

- HSM Support: "Protecting KMS keys with an HSM key" is now a direct entry of the section; new page "The unwrapped objects cache" (settings `unwrapped_cache_max_age`, `unwrapped_cache_max_size`, `unwrapped_cache_max_ttl`, `disable_unwrapped_cache`, security trade-off, use by `hsm_transport_key`); overview diagram on "HSM key authorization"; `ckms` command examples on the HSM key, authorization, KEK, tagging, multi-HSM and vendor pages.
- HSM Support regrouped in three themes (connecting an HSM, keys stored in the HSM, protecting KMS keys with an HSM key) with clearer page titles; new page "Running HSM AES keys in the KMS" listing every condition that triggers `C_WrapKey` for `hsm_transport_key`; multi-HSM prefixes, the unwrapped cache units (minutes) and the `hsm_transport_key` example corrected; unsupported `object_cache_*` settings removed from the cache page.


## feat_kek-rsa-aes-key-wrap

#### Features

##### Server
- Add `rsa-aes-key-wrap` to `key_encryption_key_wrapping_algorithm` (`--key-encryption-key-wrapping-algorithm`, `KMS_KEY_ENCRYPTION_KEY_WRAPPING_ALGORITHM`). With an HSM RSA key encryption key, every object is wrapped with `CKM_RSA_AES_KEY_WRAP` whatever its size, so the HSM only receives a random 32-byte AES key and an AES key never reaches the HSM in clear. Until now an object that fits one RSA-OAEP block (an AES-256 key with its row binding, for instance) was sent to the HSM with plain RSA-OAEP. The value is opt-in: the previous release cannot read `CKM_RSA_AES_KEY_WRAP` from an HSM key encryption key, so the default is unchanged and a downgrade needs the pre-upgrade backup (see the database tables documentation)
- ReKey of a key wrapped with `CKM_RSA_AES_KEY_WRAP` by an HSM key encryption key no longer fails with "Padding method None not supported for RSA"
- Export (and Get) of a `sensitive` HSM symmetric key with a Key Wrapping Specification is no longer refused with `Sensitive`: the HSM wraps the key itself (`C_WrapKey`) and the KMS returns the raw wrapped block, so the key never transits in clear between the HSM and the KMS. The mechanism is the requested one: RSA-OAEP (SHA-256, or SHA-1 in non-FIPS builds) or `CKM_RSA_AES_KEY_WRAP` (RSA with padding `None`) under a KMS RSA public key that the HSM holds as a trusted key (`CKA_ID` or `CKA_LABEL` is the public key UID), or AES-KWP / AES-KW under an HSM AES key, or RSA-OAEP / `CKM_RSA_AES_KEY_WRAP` under an HSM RSA public key, of the same slot. Imported back, the key stays wrapped in the database and is unwrapped with the private key or the HSM key, then served from the unwrapped cache. A non-extractable key is refused as `Sensitive`; an HSM private key as wrapping key, or an algorithm that `C_WrapKey` does not offer, is refused. The `HSM` and `CryptoOracle` interfaces gain an optional `wrap_key` method taking a `KeyWrapAlgorithm` (PKCS#11 implementation in the base HSM crate)
- Add `key_encryption_key_wrapping_algorithm = "ecdh-aes-key-wrap"` for an HSM EC P-384 key encryption key: each object is AES-KWP wrapped under a key derived by ECDH (ANSI X9.63 SHA-256 KDF) between an ephemeral server key and the KEK; at a cache miss the HSM re-derives it (`C_DeriveKey`) and returns it only AES-KW wrapped under a second ECDH-derived key, so neither the key material nor its wrapping key crosses the KMS-HSM channel in clear. The server checks it at startup with one round trip. The `HSM` and `CryptoOracle` interfaces gain an optional `rewrap_under_ecdh` method.
- Switching an HSM RSA `key_encryption_key` to `rsa-aes-key-wrap` re-wraps, at the next start, every object it still protects with plain RSA-OAEP (one last `C_Decrypt` each), under the `rewrap-rsa-aes-key-wrap` cluster lock and the `kek_rsa_aes_rewrapped` marker; startup fails if a row cannot be re-wrapped and the next start retries it.
- With `ecdh-aes-key-wrap`, `POST /v1/crypto/decrypt` (`RSA-OAEP`, `RSA-OAEP-256`) recovers the JWE CEK with an RSA-OAEP `C_UnwrapKey` in the HSM and receives it only AES-KW wrapped under an ECDH-derived key, so the CEK never crosses the KMS-HSM channel in clear. The HSM RSA private key needs `CKA_UNWRAP` and must be on the slot and HSM instance of `key_encryption_key`; there is no `C_Decrypt` fallback, and a key that does not meet this fails with `422 decryption_failed`. The `HSM` and `CryptoOracle` interfaces gain an optional `rewrap_rsa_oaep_under_ecdh` method
- Changing `key_encryption_key` no longer locks users out of stored keys: at the next start, every object still wrapped by the previous key encryption key is re-wrapped once under the new one, bound to its row, under the `migrate-key-encryption-key` cluster lock and the `kek_migrated_from` marker. The previous key encryption key is the new `previous_key_encryption_key` setting (`--previous-key-encryption-key`, `KMS_PREVIOUS_KEY_ENCRYPTION_KEY`) or, when unset, the key named by the `kek_row_bound` marker (written since 5.30.0). Until re-wrapped, its rows are readable like the current KEK's (bound to their row), and importing a key it wrapped needs a `Decrypt` grant on it. Any row that cannot be re-wrapped fails startup and is retried at the next start. Stop every replica before the first start with the new key encryption key: rolling upgrades are not supported
- The server log now says why a `Get` of a `Deactivated` object (for instance the previous version of a rotated key) is refused with `Permission_Denied`; the client still receives the generic `DENIED`
- Add `hsm_transport_key` (`--hsm-transport-key`, `KMS_HSM_TRANSPORT_KEY`): the UID of a KMS certificate, RSA or NIST EC key pair, or AES key of which the HSM holds a copy; its rotations (ReKey, ReKeyKeyPair, ReCertify, auto-rotation) are followed through `ReplacementObjectLink`, the previous generation standing in until a slot holds the copy of the new one. Encrypt and Decrypt with a sensitive HSM AES key then run in the KMS: the HSM wraps the key under that copy (`C_WrapKey`: RSA-OAEP SHA-256, `CKM_ECDH_AES_KEY_WRAP` or AES key wrap), the KMS unwraps it and caches it in memory only. A key the HSM refuses to wrap because it is not extractable is still used inside the HSM. The `KeyWrapAlgorithm` interface gains `EcdhAesKeyWrapSha256`

##### HSM

- A KMIP `CreateKeyPair` of algorithm `ECDH` on a NIST curve and an HSM UID now creates a key-agreement key: the HSM private key gets `CKA_DERIVE` instead of `CKA_SIGN` (as X25519 already did). `EC` and `ECDSA` keys stay signing keys

##### CLI

- Add `--usage <sign|key-agreement|sign-and-key-agreement>` to `ckms ec keys create` (default `sign-and-key-agreement`, unchanged behaviour); `key-agreement` on an HSM UID creates a derive-only ECDH key, e.g. an `ecdh-aes-key-wrap` key encryption key

##### UI

- Add a Usage selector (sign, key agreement, both) to the EC key pair creation form, matching `ckms ec keys create --usage`

#### Bug Fixes

##### API

- Importing a PKCS#12 now links its private key to the public key (`PublicKeyLink`), which `hsm_transport_key` needs to find the HSM copy of a certificate key.

- JOSE (`/v1/crypto/encrypt`, `/decrypt`, `/unwrap`, and the public JWK members returned by `/v1/crypto/keys`) and `/.well-known/jwks.json` no longer fail or silently skip keys when a server `key_encryption_key` is set: they read the unwrapped key. Until now any KEK made RSA-OAEP encryption to an imported public key fail, software-key decryption fail, and the JWKS publish no key

#### Documentation

- The HSM documentation page `hsm_operations.md` is split into one page per topic (authorization, wrapping, KMIP operations, PKCS#11 compatibility); links to anchors that moved must follow
- The page "Wrapping KMS keys with an HSM key" is now "Symmetric KEK", the ECDH page is "ECDH KEK", and the new "RSA KEK" page covers `rsa-oaep` and `rsa-aes-key-wrap`
- The "ECDH KEK" page gains a "Renew the key encryption key" procedure: create a new HSM EC P-384 key under a new UID, restart every replica with it as `key_encryption_key`, then destroy the old pair once the start logs `re-wrapped N stored objects from the previous key encryption key … (0 failed)`. A new key under the same UID makes every stored object unreadable
- The "HSM Key Rotation" pages (overview, how-to, reference, explanation) are now listed under "HSM Support" in the documentation menu instead of KMIP Support → Operations → Key rotation; the page URLs are unchanged
- The "Protecting KMS keys with an HSM key" page states that the TLS channel opened by the vendor PKCS#11 library (`ssl="on"` for Crypt2pay, `SSL=1` for Proteccio, NTLS for Luna) already protects every KMS-HSM exchange, provided TLS is enabled in that library configuration. Its table and diagram no longer ask "KEY IN CLEAR?" but show what reaches the HSM inside TLS
- The "Protecting KMS keys with an HSM key" page gains a section on `hsm_transport_key`: the supported transport keys, how the HSM copy is loaded, rotation and the AES-GCM invocation count
- The Kryoptic and Crypt2Pay tasks gain a two-process test for `hsm_transport_key` with an RSA certificate (non-FIPS; `crypt2pay_provision_transport_key`, then the server `test_hsm_transport_key_certificate`, then `crypt2pay_destroy_transport_key`): a key loaded with `C_CreateObject` is only visible to a later process on Crypt2Pay
- The "Security Audit (OWASP)" and "Multi-Framework Security Audit" pages are removed, with the `mise run audit`, `audit:owasp` and `audit:multi` tasks and their scripts; `audit:cargo-fix` and `audit:npm` remain


## feat_kerberos-pkinit-mit-kdc-847

#### Features

- Kerberos PKINIT integration (#847): a user gets a TGT from an MIT KDC with a certificate and a private key held only in the KMS, through `kinit` and `libcosmian_pkcs11`. New integration page `integrations/os/kerberos_pkinit.md`, which states that the KDC master key stash cannot be protected by the KMS (MIT krb5 has no KMIP or PKCS#11 hook for it). Current limits (RSA keys with PKCS#1 v1.5 signatures only, certificates exposed through the `gnupg-card`/`disk-encryption` tags, no fork after the module is loaded) are documented there and tracked in #1583 and #1584.

#### Testing

- Added `mise run test:pkcs11:kerberos-pkinit` (`test_kerberos_pkinit.sh`): runs an MIT KDC and `kinit` in a Docker container; checks a TGT obtained with a key signed by a KMIP `Sign`, and refusals for a principal without certificate, an unmapped certificate, a certificate the KDC does not trust, another user's certificate, a revoked certificate, a revoked private key and a stopped KMS.


## feat_kms-self-upgrade

#### Features

- Server: new `cosmian_kms upgrade` command upgrades a Linux deb/rpm installation managed by systemd from `https://package.cosmian.com/kms/` (latest release, or `--to X.Y.Z`). Packages are verified against the embedded Cosmian GPG key; `/etc/cosmian`, `/usr/local/cosmian`, the database (SQLite copy, `pg_dump`, `mysqldump`) and the service state are backed up and fully restored if any step fails; `--rollback <session>` recovers an interrupted upgrade.


## feat_mongodb-csfle-kmip-856

#### Testing

- MongoDB CSFLE with the KMIP provider: `mise run test:interop:mongodb` (non-FIPS, Docker, Python 3.12) runs `pymongo[encryption]` explicit encryption against a MongoDB Community container and the KMS over mutual TLS. It checks that the data encryption key references a Secret Data object held by the KMS, that a field is encrypted and decrypted, that a KMIP client without a TLS client certificate is refused, and that decryption fails once the key is destroyed on the KMS. The Python dependencies are hash-pinned in `requirements-mongodb-csfle.txt`.

#### Documentation

- MongoDB integration page: new section on explicit encryption, which works on MongoDB Community (automatic encryption still requires Enterprise or Atlas), with the key-holding model, the TLS server-certificate SAN requirement and the automated test.


## feat_nfs-ganesha-kmip-fscrypt-1241

#### Features

##### NFS-Ganesha kmip_fscrypt integration (#1241)

- New integration page [NFS-Ganesha](documentation/docs/integrations/storage/nfs_ganesha.md): how to feed fscrypt master keys of CephFS exports from the KMS through the NFS-Ganesha `kmip_fscrypt` plugin, with the supported versions and the limitations found while testing (keys must be imported, not generated).

#### Testing

- `mise run test:interop:nfs-ganesha`: a real NFS-Ganesha V15.13 (built from source with the `kmip_fscrypt` plugin) and a single-node Ceph 21 cluster run in Docker against a KMS over mutual-TLS KMIP. The test checks that the plugin Gets the key, that the export root becomes encrypted, that the same key unlocks it after a restart, and that a different key, an unknown key and no key are all refused.


## feat_nginx-pkcs11-851

#### Features

- Nginx integration (#851): nginx terminates TLS with a private key held only in the KMS, through the OpenSSL 3 `pkcs11-provider` and `libcosmian_pkcs11`. New integration page `integrations/network/nginx.md`. Current limits (TLS 1.2 with RSA PKCS#1 v1.5, `master_process off`) are documented there and tracked in #1583 and #1584.

#### Testing

- Added `mise run test:pkcs11:nginx` (`test_nginx.sh`): provisions an RSA-2048 key pair and certificate in the KMS, starts nginx with a `pkcs11:` URI as `ssl_certificate_key`, checks that `curl` completes a verified handshake served by a KMIP `Sign`, and that the handshake fails once the KMS is stopped.
- Added the reusable `.mise/lib/pkcs11_tls.sh` helper (`pkcs11_tls_provision_key_cert`, `pkcs11_tls_write_openssl_conf`, `pkcs11_tls_start_kms`) for the other PKCS#11 TLS integrations; added `WITH_NGINX=1` to `shell.nix`.


## feat_pam-pkcs11-848

#### Features

- PAM smart-card login integration (#848): a login authenticates with a certificate and a private key held only in the KMS, through `pam_pkcs11` and `libcosmian_pkcs11`. New integration page `integrations/os/pam_pkcs11.md`. Current limits (RSA keys with PKCS#1 v1.5 signatures only, certificates exposed through the `gnupg-card`/`disk-encryption` tags, no fork after the module is loaded) are documented there and tracked in #1583 and #1584.

#### Testing

- Added `mise run test:pkcs11:pam-pkcs11` (`test_pam_pkcs11.sh`): runs `pamtester` against a `pam_pkcs11`-only PAM service in a Docker container; checks a successful login served by a KMIP `Sign`, and refusals for a login without certificate, an unmapped certificate, an untrusted certificate, an expired certificate, a revoked certificate, a revoked private key and a stopped KMS.


## feat_postgresql-pg-tde-854

#### Testing

- Added `test:interop:percona-pg-tde`, a live test of Percona PostgreSQL 17 `pg_tde` against the KMS over KMIP/mTLS: principal key registration, `tde_heap` encryption on disk, key retrieval after a restart, and failure without the KMS.
- Added `test_postgres_pg_tde_2_2`, replaying the `pg_tde` 2.2 KMIP requests (`Locate`, `Register`, `Get` + `GetAttributes` batch) captured from the live test.

#### Documentation

- Percona `pg_tde` page: described the automated integration test and the Docker image it uses.

---

Closes #854


## feat_pqc_tls_groups_and_policy_preset

#### Features

##### Config

- Add `tls_groups` (`--tls-groups`, `KMS_TLS_GROUPS`, `[tls] tls_groups`) to set the TLS key-exchange groups of the HTTPS and KMIP socket listeners, e.g. `X25519MLKEM768:SecP256r1MLKEM768` for hybrid post-quantum key exchange in TLS 1.3 (TLS 1.2 DHE is not restricted by the list; list only TLS 1.3 `tls_cipher_suites` to close it). When unset, the OpenSSL default groups apply. An unknown group makes the server fail at startup ([#1670](https://github.com/Cosmian/kms/issues/1670))
- Add the matching `tls_groups` option to the `ckms` client configuration (`[http_config]`) and to the `ckms configure` wizard; an unknown group makes client creation fail ([#1670](https://github.com/Cosmian/kms/issues/1670))

##### KMIP / Crypto

- Add the `PQC` KMIP policy preset (`kmip.policy_id = "PQC"`): refuses RSA, EC, ECDSA, ECDH and Ed25519 keys, AES below 256 bits and hashes below SHA-384, and allows ML-KEM-768/1024, X25519MLKEM768, ML-DSA-65/87 and SLH-DSA 192/256 parameter sets. The policy is enforced on every use, so stored classical keys are refused while it is active ([#1672](https://github.com/Cosmian/kms/issues/1672))

##### Documentation

- Add the how-to "Migrating to post-quantum cryptography" and the supplier page "Post-quantum readiness"; document `tls_groups` and the `PQC` policy

#### Bug Fixes

##### KMIP / Crypto

- Allow SLH-DSA keys under the `DEFAULT` KMIP policy: all twelve SLH-DSA parameter sets were refused as "Algorithm out of policy scope" under every enforced policy. They are now in the `DEFAULT` allowlist, and SLH-DSA public keys are identified from their SubjectPublicKeyInfo, so Certify from an SLH-DSA key or CSR is judged by the policy instead of refused as unknown

##### Documentation

- State the OpenSSL FIPS provider version (3.5.9) in the agent instructions, and correct the `pqc_tls.toml` fixture comment: an ML-DSA-44 TLS server certificate also works with the FIPS provider

---

Closes #1670
Closes #1672


## feat_publish-crypt2pay-hsm-benchmarks-1423

#### Documentation

- Publish the Crypt2Pay HSM-delegated benchmark (ECDSA P-256, Ed25519, Ed448, RSA-2048 signatures) with a Crypt2Pay HSM overview page ([#1423](https://github.com/Cosmian/kms/issues/1423)).


## feat_refactor_ui_duplicated_code

#### Bug Fixes

##### Web UI

- Accept unprefixed hexadecimal and line-wrapped Base64 signature files when verifying RSA and EC signatures.
- Restrict rotation intervals and offsets to whole numbers in key creation and certificate forms.


## feat_release-commit-signing-kms-keys-1386

#### Features

- Release and commit signing with keys held by the KMS (#1386): git commits and tags (OpenPGP through `gnupg-pkcs11-scd`, or SSH through `ssh-agent`), an apt repository (`InRelease`, `Release.gpg`) and RPM packages (`rpmsign`) are signed with a key that never leaves the KMS and verify with public material only. New integration page `integrations/gnupg/release_signing.md`. Current limits (RSA and ECDSA PKCS#1 v1.5 signatures only, certificates exposed through the `gnupg-card` tag, no fork after the module is loaded) are documented there and tracked in #1583 and #1584.

#### Bug Fixes

- `libcosmian_pkcs11` (Linux) printed its "module logging at ..." banner on stdout; hosts that speak a protocol on stdout (`gnupg-pkcs11-scd` under `gpg-agent`, `ssh-pkcs11-helper` under `ssh-agent`) rejected it (`Invalid IPC response`, `communication with agent failed`). The banner now goes to stderr.

#### Testing

- Added `mise run test:pkcs11:release-signing` (`test_release_signing.sh`): runs `gpg-agent` with `gnupg-pkcs11-scd`, `ssh-agent`, git, apt and rpm in a Docker container; checks signed and verified git commits and tags (GnuPG and SSH), apt repository and RPM with a KMIP `Sign` for each, and refusals for a tampered commit, tag, repository file and RPM payload, verification with another key, a revoked private key and a stopped KMS.


## feat_replace-hand-written-implementations-1513

#### Bug Fixes

- Server: a PostgreSQL connection refused or reset while acquiring a pooled connection is now retried like the other transient failures; retries are decided from the SQLSTATE or the I/O error kind instead of matching error text.
- Server: `certificatePolicies` extensions accept CPS URLs of 64 KiB and above (the length was truncated), and the CRL distribution point extension accepts URIs of 64 KiB and above. Policy OIDs with fewer than 3 arcs, a first arc above 2, a second arc above 39, an arc above `u32::MAX`, an arc that const-oid 0.9 cannot DER-encode (128, 16384–16511, 2^21, …), an encoding of 39 bytes or more, or a non-ASCII CPS URL are rejected with an error instead of being signed wrongly.
- Server: the CRL distribution point URL put in issued certificates percent-encodes the issuer identifier and punycodes the host, so it is always ASCII.
- Server: malformed DER ECDSA signatures (non-minimal integers, oversized lengths) are rejected by OpenSSL in the JOSE routes, the HSM sign/verify path and the PKCS#11 provider.
- Windows CNG KSP: PEM private keys without a matching `BEGIN`/`END` armor, and public keys that OpenSSL cannot parse or validate, are rejected.

#### Refactor

- Replaced hand-written implementations with crates already in the workspace: `thiserror` and `strum` for error and enum boilerplate, `bitflags` for `KeyUsageFlags`, `x509-cert` for `certificatePolicies` and CRL distribution points, `openssl` `EcdsaSig` for ECDSA signature conversion, `moka` for the SPIRE token cache and the CRL fetch cache, `ssh-encoding` for SSH wire fields, actix `HttpDate` for CRL HTTP dates, hyper-util `Tunnel` for HTTP proxy CONNECT, `openssl`/`pem` in the CNG KSP, `windows-sys` definitions for the Windows FFI, `clap` `ValueEnum` for CLI value enums.
- The CRL fetch cache evicts with `TinyLFU` inside its 64 MiB budget instead of oldest-first; a freshly fetched CRL may not be admitted (it is still used for the request that fetched it).
- A custom proxy `Proxy-Authorization` header that is not a valid HTTP header value is rejected instead of being written raw.
- `ckms`: invalid `--type`, `-m`, `-o` values are reported by clap (`invalid value 'x' for '--type'`) and `--help` lists the possible values.

---

Refs #1513


## feat_rustsec-autofix

#### Build

##### CI

- New daily workflow `maint-rustsec-autofix.yml`: bumps crates reported by `cargo audit` to their newest semver-compatible release, records the matching unaudited `cargo vet` exemptions and opens one pull request (never auto-merged). Advisories without a compatible patched release are tracked in a single issue.
- Apt installs on GitHub-hosted runners now retry when the Ubuntu mirror is mid-sync (`File has unexpected size`), through the new `.github/actions/setup/apt-install` action.


## feat_sbom-psirt-minimum-fields

#### Features

##### Build

- SBOMs (`sbom/**/bom.cdx.json` and every output of `mise run sbom:generate`) now carry the Eviden PSIRT minimum fields: `metadata.authors`, and on each component `group` (CPE vendor) and `supplier.name` (CPE vendor when no supplier is known). New step `.mise/scripts/sbom/enrich_psirt.py`, run after the CPE enrichment.
- `mise run sbom:psirt-delivery <version>` builds into `Data Protection/KMS/Eviden KMS <version>/` and adds the PSIRT fields to SBOMs of tags that predate them.
- `mise run sbom:psirt-delivery <version> --push` commits the delivery on `main` of the PSIRT repo and pushes it; it no longer creates a `kms-<version>-sbom` branch or opens a PR.
- `mise run sbom:psirt-delivery` follows PSIRT Tooling V4: the SBOM is `Eviden KMS.json` (was `Eviden KMS_sbom.cdx.json`), the Product Information `Eviden KMS.CSV` has no trailing comma per line and writes owner, security officer and notification recipients as `[Name|mailto:email]`; `--push` replaces the product folder so stale files are removed.


## feat_scylladb-encryption-at-rest-823

#### Features

- ScyllaDB encryption at rest (tables and commitlog) with the KMS as KMIP host: new integration page `integrations/databases/scylladb.md` (configuration, verification, troubleshooting).

#### Testing

- Added `test:interop:scylladb`, a live test of ScyllaDB (`scylladb/scylla` image, no licence key) against the KMS over KMIP/mTLS: control writes in clear, then `system_info_encryption` and a table with `scylla_encryption_options` using the KMS (`Create`, `Activate`, `Locate`, `Get` + `GetAttributes`), no plaintext in the commitlog or in the encrypted table SSTables, key retrieval after a restart, and failure without the KMS.


## feat_shared-kmip-json-ttlv-helper-1377

#### Testing

- Shared stdlib KMIP JSON-TTLV test helper `.mise/scripts/lib/kmip_json.py` (moved from `.mise/scripts/test/db/kmip_json_client.py`): `post` (plain HTTP, TLS, mTLS, optional `RequestMessage` envelope), `wait_ready`, `find_all`/`find_first` (same semantics as the Rust vector runner), `load_vector` (`{{name}}`, `{{hex:name}}`, `{{$ENV}}` substitution of `test_data/vectors/**` requests), payload builders, and the cross-version attribute normalizer with its known per-version differences. Bash scripts use it through `python3 kmip_json.py post|find|wait-ready`.
- Migrated `verify_db_upgrade.py`, `generate_db_migration_fixtures.sh`, `test_jose.sh` and `test_secret_cosmian_kms.sh` to it; `test_kmip_json.py` is its self-check, run by `test:db:upgrade`.


## feat_signed-timestamped-audit-checkpoints-1373

#### Features

##### Configuration

- `cosmian_kms configure` now has an audit step (inside step 8, "Logging and audit configuration"): it enables the audit log, selects the file or PostgreSQL backend, and configures signed checkpoints (signing key UID, event and time intervals, optional RFC 3161 TSA URL, validated like the server does).

##### Audit Logging

- Signed audit checkpoints accept an ML-DSA (FIPS 204) signing key as well as EC, RSA and Ed25519 ([#1373](https://github.com/Cosmian/kms/issues/1373)).
- `ckms audit verify --checkpoint-key` now verifies the PostgreSQL audit backend too (per instance and generation, `NO CHECKPOINT` when an instance has none), and can be repeated to verify a log across signing-key rotations.

#### Bug Fixes

##### Audit Logging

- `ckms audit verify --tsa-ca` now fails when the file contains no PEM certificate (for example a DER CA); it used to be accepted and silently turned the timestamp authority check off.


## feat_sops-integration-vault-transit-openpgp-1385

#### Documentation

##### Integrations

- Document SOPS encryption with the KMS Vault Transit and OpenPGP key sources, including the
  existing GnuPG/PKCS#11 setup and the dependency on Transit encrypt/decrypt support ([#1385](https://github.com/Cosmian/kms/issues/1385)).
- Document how to register a `gnupg-pkcs11-scd` key non-interactively with `gpg --generate-key`
  and a `Key-Grip` parameter.

#### Testing

##### Interoperability

- Add a non-FIPS CI interoperability task covering SOPS Vault Transit and OpenPGP
  encryption, decryption, and key rotation.

#### Bug Fixes

##### PKCS#11

- The Cosmian PKCS#11 provider no longer writes its "logging to file" notice on stdout but on
  stderr, so hosts that speak a protocol on stdout (such as `gnupg-pkcs11-scd` behind
  `gpg-agent`) no longer reject the module with `Invalid IPC response`.


## feat_strict_system_tags_issue

#### Security

- Reject `_`-prefixed user tags and tag edits by users holding only a `Get` grant across all operations that set tags (COSMIAN-2026-086).

#### Bug Fixes

##### KMIP

- Harden the `_`-prefixed system-tag boundary across object creation (`Create`, `CreateKeyPair`, `DeriveKey`, `CreateSplitKey`, `JoinSplitKey`), certificate issuance/renewal (`Certify`, `ReCertify`), replace-mode `Import`, and duplicate `(vendor_id, "tag")` vendor attributes ([#1544](https://github.com/Cosmian/kms/issues/1544)).
- Route KMIP `AddAttribute`, `SetAttribute`, `ModifyAttribute`, and `DeleteAttribute` edits on `(vendor_id, "tag")` through optimistic version-checked DB tag updates, keeping valid user-tag edits backward-compatible while sealing `_`-prefixed system tags, rejecting `Get`-only grantees, and using version-checked writes on REST `/v1/crypto/keys/{kid}/tags` ([#1544](https://github.com/Cosmian/kms/issues/1544)).
- Add protected `_split_key_*` system markers alongside legacy split-key discovery tags and index database tags consistently on split-key creation/join, key derivation, and KV deletion ([#1544](https://github.com/Cosmian/kms/issues/1544)).


## feat_strongswan-ipsec-ikev2-849

#### Features

- strongSwan IPsec/IKEv2 integration (#849): two strongSwan peers authenticate IKEv2 with RSA certificates whose private keys are held only in the KMS, through strongSwan's `pkcs11` plugin and `libcosmian_pkcs11`. New integration page `integrations/network/strongswan.md`. Current limits (RSA PKCS#1 v1.5 signatures only, single-process `charon-systemd`) are documented there and tracked in #1583 and #1584.

#### Testing

- Added `mise run test:pkcs11:strongswan` (`test_strongswan.sh`): runs two `charon-systemd` peers in Linux network namespaces inside a privileged Docker container, checks that an IKE SA and a CHILD_SA are established with KMS-held keys (KMS log shows `Sign`), that pings cross the ESP tunnel, and that no new IKE SA can be established once the KMS is stopped.
- `pkcs11_tls_start_kms` and `pkcs11_tls_provision_key_cert` (`.mise/lib/pkcs11_tls.sh`) accept `PKCS11_TLS_KMS_HOST` and `PKCS11_TLS_CERT_CN`/`_SAN`/`_EKU` (defaults unchanged).


## feat_stunnel-pkcs11-850

#### Features

- stunnel integration (#850): stunnel terminates TLS with a private key held only in the KMS, through the OpenSSL 3 `pkcs11-provider` and `libcosmian_pkcs11`. New integration page `integrations/network/stunnel.md`. Current limits (TLS 1.2 with RSA PKCS#1 v1.5, thread-model stunnel) are documented there and tracked in #1583 and #1584.

#### Testing

- Added `mise run test:pkcs11:stunnel` (`test_stunnel.sh`): provisions an RSA-2048 key pair and certificate in the KMS with the shared `.mise/lib/pkcs11_tls.sh` helpers, starts stunnel in front of a local HTTP backend with a `pkcs11:` URI as `key`, checks that `curl` completes a verified handshake served by a KMIP `Sign`, and that the handshake fails once the KMS is stopped.
- Added `WITH_STUNNEL=1` to `shell.nix` and the nix-shell environment pass-through.


## feat_support-bundle

#### Features

##### Support

- New `GET /support/bundle` endpoint, `ckms server support-bundle [-o FILE]` command and Web UI page "Support Bundle" (Crypto Officers only): download a `.tar.gz` for Eviden support with a manifest, the server configuration, health, cluster and HSM status, and the newest rolling log files. Passwords, PINs, tokens, keys and connection credentials are removed; user names, e-mail addresses and IP addresses are replaced by pseudonyms derived from a per-bundle random salt. When file logging is disabled, the manifest says so and the service logs must be attached separately.
- New `cosmian_kms [-c kms.toml] --support-bundle` option: builds the same support bundle on the KMS host from its configuration and log files and writes `kms-support-bundle-<UTC timestamp>.tar.gz` in the current directory, then exits. No Crypto Officer or login is required (host access is the trust boundary); the database, HSMs and telemetry are never opened, so health and cluster status are marked "not collected". The manifest records how the bundle was generated (`generated_by`).

##### Logging

- Rolling daily log files are now written by default (`kms.YYYY-MM-DD` in `/var/log/cosmian` on Linux, `%LOCALAPPDATA%\Cosmian KMS Server` on Windows, `~/Library/Logs` on macOS), so logs can be read from files instead of `journalctl`. **Upgrade action:** none for the packaged service; to keep the previous console-only behavior set `rolling_log_dir = ""` (or pass `--rolling-log-dir ""`, or set `KMS_ROLLING_LOG_DIR=`). The server does not delete old files: rotate them with `logrotate`. The default `rolling_log_name` is `kms`, as the code always used (the help text said `cosmian_kms`). The configuration wizard now offers file logging by default, and an empty directory means "disabled".

#### Documentation

- New "Support bundle" page under a new "Troubleshooting & support" menu entry, covering every way to get the bundle (Web UI, `ckms`, `GET /support/bundle`, `cosmian_kms --support-bundle`). The documentation menu is reorganised: Configuration is split into Server configuration, Databases, Security, Web UI, Observability and Audit & SIEM; CLI & Web UI follows Troubleshooting & support; the KMIP operations are nested under "Operations".


## fix_ci-docker-oracle-windows-pnpm-ws

#### Build

- Web UI: override `ws` to `^8.23.0` (GHSA-37g9-w4hg-h9qr, memory exhaustion through unbounded automatic pong responses); the lock file now resolves `ws@8.23.0`.
- Windows UI builds (`windows_ui.ps1`, `test_ui.ps1`): install with `pnpm --package-import-method=copy` so that `tsc -b` no longer fails with TS6231 when the runner volume is ReFS.


## fix_ci-support-bundle-publish-grype

#### Bug Fixes

##### Server
- `GET /support/bundle` answered 500 ("application data is not configured correctly") because the handler extracted `Data<Arc<KMS>>` while the server registers `Data<KMS>`.

#### Build

- `cargo publish` of `cosmian_kms_server` compiles again: the `upgrade` command's signing key is embedded from a copy inside the crate (kept in sync with `nix/signing-keys/` by a unit test) instead of a path outside it.
- The Docker image scan fetches the Grype vulnerability database with retries and fails if it cannot, instead of scanning without it.


## fix_code_review_for_issue_1549

#### Bug Fixes

##### Database
- Record the in-flight target version (`upgrading_to`) before startup DDL or migration steps run (including on unversioned 5.15–5.29 SQL databases) and clear it on completion. Binaries that read this marker can refuse a crashed newer upgrade before `db_version` advances. Fence Redis migration metadata writes against the active lease token ([#1549](https://github.com/Cosmian/kms/issues/1549)).
- Read `MIN_COMPATIBLE_VERSION` from `migrate.rs` in the database upgrade gate script instead of hardcoding `5.30.0`, and deduplicate the startup parameter reads in `Migrate::bootstrap` ([#1549](https://github.com/Cosmian/kms/issues/1549)).


## fix_code_review_for_issue_1550

#### Bug Fixes

##### Server
- Wait for the peer replica holding the `bind-stored-objects` startup lock to set `kek_row_bound` (or release the lock on failure) before opening HTTP/KMIP traffic, instead of skipping the wait and serving unbound KEK rows ([#1550](https://github.com/Cosmian/kms/issues/1550)).

#### Documentation

- Align the `tables.md` row-binding downgrade instructions with `kek_row_bound` (including `kms::parameter::kek_row_bound` on Redis-with-Findex) ([#1550](https://github.com/Cosmian/kms/issues/1550)).


## fix_delete-attribute-name-empty-list-1558

#### Bug Fixes

- `DeleteAttribute` on `Name` no longer leaves an empty name list when the last name is removed; the attribute is dropped, so `GetAttributes` no longer fails with `missing field NameValue` (#1558).

#### Testing

- Added `test_issue_1558_delete_only_name_then_get_attributes` (`ckms` integration test).


## fix_doc-broken-links

#### Documentation

##### Bug Fixes
- Fix dead or stale links reported by the weekly external link audit: `rust-openssl` issue 2147 (repository moved), `Cosmian/test_data` configs (default branch is `develop`, `pem_cert_auth.toml` is `pem_cert.toml`), vSphere standard key provider page, RFC 5280 Delta CRL section (§5.2.4), Google service account and Microsoft sensitivity labels anchors


## fix_exhaustive-test-set-attribute-1463

#### Testing

- Re-enabled the exhaustive `test_set_attribute` (`ckms` integration test): key usages are passed in kebab-case as the CLI requires, and the test now asserts that `CryptographicUsageMask` cannot be deleted by the client and `ActivationDate` cannot be set on an Active object (#1463).


## fix_fix_rotate_kmip_type

#### Bug Fixes

##### KMIP
- Encode and decode the KMIP 2.1 `Rotate Name` (`0x42016F`) attribute as its §4.53 `Structure` (`RotateNameValue` + `RotateNameType`) on TTLV wire interfaces while preserving legacy `TextString` input and flat `$.RotateName` database JSON storage; reject `RotateNameType::URI` writes across object-creation and attribute operations with `Feature Not Supported` until structured storage lands in [#1650](https://github.com/Cosmian/kms/issues/1650). **Upgrade action:** upgrade `ckms` and the `cosmian.kms` Ansible collection alongside the KMS server when calling `GetAttributes`, `Get`, or `Export` on rotated keys ([#1645](https://github.com/Cosmian/kms/issues/1645))
- Accept a `Rotate Name` `Locate` filter without `Rotate Name Value` (KMIP 2.1 §6.1.28): it matches every object that has a rotate name; a `Rotate Name` without value is refused on writes with `Invalid Attribute Value` ([#1645](https://github.com/Cosmian/kms/issues/1645))
- Honor the `Rotate Name` filter in `Locate` across SQL, HSM, and Redis-with-Findex `find_all` backends instead of ignoring the predicate ([#1645](https://github.com/Cosmian/kms/issues/1645))

##### Integrations
- Update the Ansible `kms_rotation_policy` module to read and write KMIP 2.1 structured `RotateName` attributes while remaining idempotent against legacy scalar values ([#1645](https://github.com/Cosmian/kms/issues/1645))

#### Documentation

- Document the `Rotate Name` `Locate` behavior: a `URI` filter matches no object, and on Redis-with-Findex a filter without `Rotate Name Value` must be combined with another attribute filter ([#1645](https://github.com/Cosmian/kms/issues/1645))

---

Closes #1645


## fix_kmip-version-gated-fields-1730

#### Bug Fixes

##### KMIP
- KMIP 1.x Get no longer embeds in the Key Value the attributes PyKMIP-based clients cannot decode (Random Number Generator, Alternative Name, Key Value Present, Key Value Location, PKCS#12 Friendly Name, Description, Comment). Since 5.30.0 every Get failed on such clients (e.g. VAST Data 5.6) because of the Random Number Generator attribute set on every key. Get Attributes still returns these attributes (#1730).
- KMIP 1.3 clients no longer receive the `Authenticated Encryption Tag` field, which KMIP defines only from 1.4 (§2.1.23): for KMIP 1.0–1.3 the tag is appended to the Encrypt `Data` and split off the Decrypt `Data`, as already done for 1.0–1.2 (#1730).
- KMIP 1.0–1.3 Query responses list only the operations and object types defined by the client's minor version (Discover Versions and Re-key Key Pair from 1.1; Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, RNG Retrieve/Seed, Hash, Create/Join Split Key and PGP Key from 1.2; Import and Export from 1.4) (#1730).
- KMIP 1.0–1.3 clients no longer receive Result Reasons their minor version does not define: Sensitive and Not Extractable become Permission Denied, Object Already Exists becomes Invalid Field, Key Value Not Present becomes Illegal Operation (before 1.2), Attestation Required/Failed become Authentication Not Successful (before 1.2) and Encoding Option Error becomes Invalid Field (1.0) (#1730).
- KMIP 2.0 clients no longer receive the KMIP 2.1-only Result Reasons Constraint Violation and Duplicate Process Request (now Invalid Field) and Unknown Object Group (now Item Not Found) (#1730).
- KMIP 1.3 Decrypt without Cryptographic Parameters (ECB/CBC) keeps its whole `Data`; the last 16 bytes are no longer taken for an AES-GCM tag (#1730).


## fix_kmip_compliance_bug_1683

#### Bug Fixes

##### KMIP

- Strip KMIP 2.1-only `Rotate*` attributes (`RotateAutomatic`, `RotateDate`, `RotateGeneration`, `RotateInterval`, `RotateLatest`, `RotateName`, `RotateOffset`) from KMIP 2.0 `Get`, `GetAttributes`, `GetAttributeList`, and `Export` responses ([#1683](https://github.com/Cosmian/kms/issues/1683)).
- Refuse KMIP 2.x `RequestMessage` headers with `AsynchronousIndicator = Mandatory` with `Feature Not Supported` before redeeming `Login` tickets, instead of running batch items synchronously ([#1683](https://github.com/Cosmian/kms/issues/1683)).


## fix_kmip_compliance_bug_1684

#### Bug Fixes

##### KMIP

- Support `KeyFormatType::X509` (SPKI DER) in public-key `Get` and `Export` ([#1684](https://github.com/Cosmian/kms/issues/1684)).
- Support `TransparentDSAPublicKey` and `Id::DSA` (`PKCS8` / `X509` / default `Get` and `Export`, `CryptographicAlgorithm::DSA` normalization, and registration digests), and return `KeyFormatTypeNotSupported` for mismatched public-key format conversions ([#1684](https://github.com/Cosmian/kms/issues/1684)).
- Document PKCS#12 `<id>_pk` extraction and `PublicKeyLink` linking from `<id>_sk` (code and test landed in [#1678](https://github.com/Cosmian/kms/pull/1678)) ([#1684](https://github.com/Cosmian/kms/issues/1684)).


## fix_prerelease-5-31-0-audit

#### Security

- Restrict the Windows installer's interactive-upgrade backup (`<install dir>.upgrade-backup`: `kms.toml`, data, logs) to `SYSTEM` and Administrators before anything is copied; a stale or pre-created backup directory is removed first (COSMIAN-2026-087).
  **Upgrade action:** after an interactive upgrade from 5.30.0 on Windows, delete any remaining `<install dir>.upgrade-backup` directory and rotate the secrets of the previous `kms.toml`.

#### Bug Fixes

##### KMIP

- `SetAttribute`, `ModifyAttribute` and `AddAttribute` reject a Deactivation Date change on an object that is not Pre-Active or Active (`Wrong_Key_Lifecycle_State`, KMIP 2.1 §4.18). This closes the re-activation of a Deactivated HSM key by moving its end date.
- `Create Split Key` honours a client-supplied `Sensitive` attribute on the shares (default stays `Sensitive=true`, documented deviation from KMIP 2.1 §4.55).
- `Validate` rejects certificates that carry `noRevAvail` together with a CA `basicConstraints`, CRL Distribution Points, Freshest CRL or an OCSP AIA entry (RFC 9608 §3).
- JOSE public-key import no longer echoes duplicate `key_ops` values (RFC 7517 §4.3).

##### Azure EKM

- The key lineage follows a `ReplacementObjectLink` only when the successor confirms it with a `ReplacedObjectLink` back, so a link planted by a client with an attribute-edit grant is no longer followed.

##### HSM

- The AES-GCM invocation cap (SP 800-38D §8.3) is enforced for HSM keys used through `hsm_transport_key`; counters are stored in the shared database under the HSM uid (no schema change; the startup orphan purge skips `hsm::` uids).
- An HSM administrator has rights only on keys of its own HSM instance (KMIP access check and `Locate`).
- `hsm_transport_key` requires RSA >= 2048 bits, EC P-256/P-384/P-521, or AES 128/192/256.

##### Crypto

- FIPS builds refuse RSA-OAEP with SHA-1 in the ECDH re-wrap path used by JOSE `RSA-OAEP` decrypt.
- Secret backends truncate HTTP error bodies to 512 bytes; the Azure AD token error carries no body.

##### Support bundle and logging

- Support bundles (`cosmian_kms --support-bundle`, `ckms server support-bundle`) are written owner-only (0600) and never over an existing file or symlink.
- The support-bundle scrubber also redacts quoted JSON keys, multi-line `Some(...)` values, quoted values with spaces and `redis://:password@host` URLs.
- A rolling log directory created by the server is 0750 on Unix.
- Rolling log files are bounded by the new `rolling_log_max_files` option (`--rolling-log-max-files`, `KMS_ROLLING_LOG_MAX_FILES`, default 30, `0` keeps every file); old daily files are pruned at startup and then hourly.
  **Upgrade action:** set `rolling_log_max_files = 0` to keep every log file, as in 5.30.0.

##### Windows

- The Windows installers launch PowerShell from `%SystemRoot%\System32` instead of searching `PATH`.
- Windows readiness (#1692): on Windows the default `tmp_path` is under `root_data_path`, the default UI directory is the install directory's `ui`, and the installer sets `rolling_log_dir` for the `LocalSystem` service. The support-bundle documentation no longer points Windows logs to `%LOCALAPPDATA%`.
- CNG key storage provider: private-key buffers are zeroized, a persisted key's export policy can no longer be widened through `NCryptSetProperty`, `NCryptEnumAlgorithms` null-checks its output pointers, `NCryptFreeBuffer` frees key-name buffers with the right layout, and every `unsafe` block of `provider.rs` documents its invariant.

##### Client

- `HttpClientConfig` debug output redacts tokens, passwords and custom headers.

##### Helm

- The chart exported `KMS_SERVER_WORKERS`, which the server does not read; the value is now `kms.httpWorkers` and exports `KMS_HTTP_WORKERS`.
  **Upgrade action:** rename `kms.serverWorkers` to `kms.httpWorkers` in your values file.
- New `kms.multiRegion` value: when `true`, the chart refuses an empty `kms.regionRole`, so a region cannot silently start as a second leader. The multi-region examples create the database Secret from a file instead of a command-line password.

#### Features

##### Configuration

- `resources/kms.toml` documents the 5.30.0 and 5.31.0 options (`tls_groups`, `hsm_transport_key`, `previous_key_encryption_key`, audit, rolling log) and the configuration wizard asks for `previous_key_encryption_key`.

#### Documentation

- Replication and downgrade notes for the `kek_rsa_aes_rewrapped` and `kek_migrated_from` markers and the three KEK job locks; corrected `ckms` commands (rotation, CSI, operator pages), worker option, MySQL client-certificate example, Ansible README row, 21 test-task entries.

#### Testing

- Non-regression vectors for #1701 (mandatory Asynchronous Indicator, rotate attributes stripped for 2.0), #1702 (Get of X.509 public key), #1574 (DeleteAttribute of the last Name), #1649 (system-tag rejections), the Deactivation Date guard, RFC 9608 conflicting extensions and split-key `Sensitive`; complete `tls_groups` client fixture in `test_data`.


## fix_threat-model-high-findings

#### Bug Fixes

##### KMIP

- A request message shares one CPU budget between its items (PBKDF2 iterations x blocks, RSA key generation): an oversized batch now fails its later items with `Server_Limit_Exceeded` instead of saturating the blocking pool. The first costly item of a message always runs; an unsupported RSA size does not use up the budget. CPU-heavy work (RSA key generation from 3072 bits, PBKDF2 above 1 M iterations x blocks) waits at most 30 s for one of as many permits as the server has cores, then fails with `Server_Limit_Exceeded`; cheaper work (EC and PQC key pairs, RSA-2048, small PBKDF2) does not wait. A multi-item batch response is capped at 64 MiB (`Response_Too_Large`; items after the cap are refused unexecuted), `Log` messages at 64 KiB and `Locate` filters at 32 tags.
  **Upgrade action:** a client that packs many RSA-4096 key-pair or PBKDF2 operations into one KMIP message must split it (the budget covers about 54 RSA-4096 key pairs, or 300 M PBKDF2 iterations, per message) and retry on `Server_Limit_Exceeded`.

##### HSM

- A token that refuses the configured PIN (`CKR_PIN_INCORRECT`, `CKR_PIN_LOCKED`, `CKR_PIN_EXPIRED`, ...) is no longer retried on every request: the slot reports the failure until the server restarts, so requests cannot lock the token.
  **Upgrade action:** after correcting an HSM PIN, restart the server.

##### Authentication

- The server logs a warning at startup for every `jwt_auth_provider` configured without an audience: such a provider accepts any token it issued to another application for the same user.
  **Upgrade action:** set the audience of each provider (`issuer,jwks_uri,audience`).

## fix_ui-dependabot-minimatch

#### Build

- Web UI: override `minimatch` to `^11.0.8` (GHSA-cf2h-pxjq-68xw, GHSA-c859-jr93-m5j4) and `cross-spawn` to `7.1.2` (GHSA-ghv9-86vm-4v8m) under an exact-version release-age exclusion in `ui/.npmrc`, to be removed once 7.1.2 is older than 7 days; the pre-push `npm-audit` hook now also runs when `ui/src` TypeScript/React files change.


## refactor_ci_tree

#### Build

##### Packaging

- GitHub Releases now carry only the non-FIPS packages (server and CLI binaries, APK, PKCS#11 zip, Windows executables). FIPS packages remain published on package.cosmian.com.

##### CI

- `mise` no longer downloads the `usage` binary from GitHub releases at run time: the `[tools]` table is removed from `mise.toml` and bench tasks use the standard `#!/usr/bin/env bash` shebang. This fixes intermittent `Checksum mismatch` failures on the first `mise run` of a CI job. A pre-commit hook (`no-mise-tool-downloads`) prevents reintroducing it.


## refactor_native-design-smells

#### Refactor

##### KMIP
- `KmipOperation` parsing and display now use `strum` (`snake_case`, same strings as before). The persisted forms (serde names, `u8` discriminants) are unchanged. A bad operation name given to the CLI (the `--operations` argument of the `ckms access-rights` grant commands) now reports `Matching variant not found` instead of `Could not parse an operation`.
- The three KMIP bitmask types (`CryptographicUsageMask`, `ProtectionStorageMasks`, `StorageStatusMask`) share one serde helper; the TTLV and JSON representations are unchanged.

##### CLI
- The hex-valued arguments of `hash`, `mac`, `rng` and `derive-key` are validated by one shared parser; the error text is unchanged.

##### UI
- Tokenize and FPE pages use the shared action-state hook; upload handlers read files with `Blob.arrayBuffer()`; the dark-mode preference is read before the first render instead of after mount.

#### Build

- `default.nix` reads the workspace version with `builtins.fromTOML`.
- Package signing (`sign_packages`) moved to `.mise/lib/package_signing.sh`, sourced by the packaging scripts instead of being extracted with `sed`.

#### Bug Fixes

##### UI
- Saving a decrypted file now writes the exact decrypted bytes; binary files were previously decoded as text and corrupted.


## test_intune-cng-ci-oaep

#### Testing

##### CNG KSP
- Fail the `windows-cng-ksp` CI leg when the runner is not Administrator instead of silently skipping KSP registration and the Intune tests
- Add an OAEP SHA-256/384/512 interop test between .NET `RSACng` and the Cosmian KMS Key Storage Provider, including a check that a ciphertext made with one OAEP hash does not decrypt under another
- Add an Intune `New-IntuneUserPfxCertificate` round-trip test: the PFX password encrypted by the Intune module is decrypted through the KSP
- Add the `test_rsa_encrypt_decrypt_oaep_sha384_sha512` unit test in `cosmian_cng`


## test_pgedge-negative-scenarios

#### Bug Fixes

##### Database
- PostgreSQL: a database that accepts the connection but never answers (frozen host, paused container) no longer blocks KMIP requests and server start forever. Getting a pooled connection now fails after at most 30 s waiting for a free connection, 5 s creating one and 1 s recycling one. A query already running when the database freezes is not interrupted.

#### Build

- Add the `test_pgedge_partition_negative` and `test_pgedge_region_outage_negative` multi-region tests (replication partition, region database stopped, restarted, paused or unreachable at startup) to `mise run test:db:pgedge` and `mise run test:db:multi-region-guards`.
