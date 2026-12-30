# Test scripts

Helper scripts, fixtures and tools called by the MISE test tasks under `.mise/tasks/test/`.
Each subfolder mirrors one task group, so a task `.mise/tasks/test/<group>/<leaf>` calls scripts in `.mise/scripts/test/<group>/`.
The task documentation (scenarios, diagrams) lives in [`.mise/tasks/test/README.md`](../../tasks/test/README.md).

## Layout

|Folder|Task group|Contents|
|---|---|---|
|`obs/`|`test:obs`|Audit log, CEF, SIEM (syslog, Filebeat, Fluent Bit) and monitoring scenarios; audit schema fixtures (`fixtures/`); `requirements-audit-compat.*`, `requirements-cef.*`|
|`cloud/`|`test:cloud`|Azure EKM, AWS XKS (local and remote) and secret-backend (AWS, Azure, Vault, Cosmian KMS) scenarios|
|`hsm/`|`test:hsm`|PKCS#11 IV shim, GCM IV probe, Crypt2pay inotify shim, Nix helper re-entry test|
|`pkcs11/`|`test:pkcs11`|PKCS#11 conformance and check tools, GnuPG, LUKS, OpenSSH, VeraCrypt scenarios; `requirements-pkcs11-check.*`|
|`interop/`|`test:interop`|Database TDE (ASE, Db2, EDB, IRIS), JOSE, KMIP Go, MongoDB CSFLE, NFS Ganesha, PyKMIP, Python client, SOPS, SSH certificate, secret-rotation scenarios; `openbao/` scripts; `kmipkit/` KMIPKit regression gate (`compare.sh`, `expected.tsv`); `requirements-jose.*`, `requirements-mongodb-csfle.*`, `requirements-python-client.*`|
|`pki/`|`test:pki`|EST and SCEP interoperability scenarios, SCEP capture proxy, `certificatePolicies/` OpenSSL configs|
|`authz/`|`test:authz`|OPA RBAC end-to-end scenario (OPA policy checks, KMIP requests against OPA, Authentication Verifier test vectors)|
|`spire/`|`test:spire`|SPIRE PKI grant helper|
|`ui/`|`test:ui`|Web UI Playwright harnesses (standard, Auth Verifier, OIDC, SAML) and the `saml_sso/` Keycloak stack|
|`pkg/`|`test:pkg`|Docker image smoke, scan and Oracle tests, Alpine musl test, load-balancer shutdown test, CBOM and SBOM tests (run by `sbom:test`); `requirements-sbom.*`|
|`k8s/`|`test:k8s`|Kubernetes HSM image checks|
|`db/`|`test:db`, `test:db:upgrade`, `test:db:backup-restore`|Database upgrade gate, backup/restore runner, seed/verify tool and its KMIP JSON client, migration fixture generator|
|`vectors/`|`dev:vectors-*`|Test vector maintenance tools (rekey vector generator, unused JSON finder)|

## Rules

1. A script lives in the folder of the `.mise/tasks/test/<group>/` task that calls it (`vectors/` for the `dev:vectors-*` tools).
2. Helpers, fixtures, configs and a `requirements-*.in`/`.txt` pair sit next to the scripts that use them.
3. A shell helper used by two or more groups goes in `.mise/lib/`; any other shared file goes in `.mise/scripts/test/common/` (created when first needed).
4. Add every new `requirements-*.txt` to the `python-dependency-audit` list of `.github/workflows/supply-chain.yml`; outside `interop/`, `obs/` and `pkcs11/`, also add its folder to the `pip` directories of `.github/dependabot.yml`.
5. Moving or adding a script means updating `.github/ci-paths.toml`; check with `mise run dev:ci-changes --self-test`.
6. Paths that climb out of the folder (`${SCRIPT_DIR}/../…`) need one more `../` per extra nesting level (`openbao/`, `kmipkit/`, `saml_sso/`).
