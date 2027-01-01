# CI workflows

## File layout

GitHub runs only files placed directly in `.github/workflows/` (subfolders are ignored), so workflows are grouped by filename prefix and composite actions by folder. New files follow the same scheme.

|Prefix|Role|Files|
|---|---|---|
|entry points|triggered by events; call the rest|`main.yml`, `nightly.yml`, `release.yml`|
|`test-*`, `supply-chain.yml`|tests and dependency audits|`test-all.yml`, `test-group.yml`, `test-ansible.yml`, `supply-chain.yml`|
|`packaging*`|build, sign, test and publish packages and images|`packaging.yml`, `packaging-apk.yml`, `packaging-docker.yml`, `packaging-kubernetes.yml`, `packaging-tests.yml`, `packaging-windows.yml`|
|`generated-*`|regenerate committed files; only `generated-commit.yml` pushes|`generated-commit.yml`, `generated-docs.yml`, `generated-nix-hashes.yml`, `generated-sbom.yml`|
|`publish-*`|publish to external registries|`publish-cargo.yml`, `publish-ansible-galaxy.yml`|
|`perf-*`|benchmarks and profiling|`perf-benchmark.yml`, `perf-flamegraph.yml`|
|`maint-*`|repository maintenance|`maint-linkcheck.yml`, `maint-cache-cleanup.yml`, `maint-rustsec-autofix.yml`|

|Folder|Actions|
|---|---|
|`.github/actions/setup/`|`install-mise`, `install-rust`, `setup-nix`, `setup-nix-mise`, `cleanup-runner`, `cache-openssl-buildrs`, `setup-go-kmip`, `apt-install`|
|`.github/actions/windows/`|`build-static-openssl`, `vs-ninja`|
|`.github/actions/k8s/`|`docker-login-ghcr`, `setup-helm-minikube`|
|`.github/actions/release/`|`push-package-cosmian`, `sign-artifacts`|
|`.github/actions/release-setup/`|toolchain and credential probe of the credential-free release builder, loaded by the credential-free builders: the shared `release-prepare.yml` (`setup-action: true`), `generated-docs.yml` and `maint-rustsec-autofix.yml`|
|`.github/actions/legs/`|one action per `test-group.yml` leg|

Apt installs on GitHub-hosted runners go through `.github/actions/setup/apt-install` (retries when the Ubuntu mirror is mid-sync); never write a bare `apt-get update` in a workflow step.

## Test pipeline (`main.yml`)

`main.yml` is the PR / tag / nightly test pipeline. The `test` job calls `test-all.yml`, which runs every CI unit as a leg of one matrix, each leg through `test-group.yml` (`test / <unit> …` rows):
`main.yml` -> `supply-chain.yml`, `test-all.yml` -> `test-group.yml` / `publish-cargo.yml`. The CLA is enforced by the hosted CLA Assistant GitHub App (`license/cla` status), not by a workflow.
Packaging and releases: see [Packaging pipeline](#packaging-pipeline-nightlyyml).

### Triggers and concurrency

|Trigger|Runs|Cancelled by a newer push|
|---|---|---|
|`pull_request`|everything except the upstream-only jobs on fork PRs (the database legs, none of which needs a secret, run on fork PRs)|yes, per PR branch|
|tag push (`**`)|everything, plus real `cargo publish` and the production documentation deploy|no|
|`schedule` (daily 03:00 UTC, default branch)|everything the nightly set contains (see below)|no|
|`workflow_dispatch`|same as `schedule`|no|

Only PRs share a concurrency group (`ci-CI-<head_ref>`). Every other event gets a unique group.

```mermaid
flowchart LR
    Main["main.yml<br/>pull_request · tags · schedule 03:00 UTC · dispatch"]
    Supply["supply-chain.yml<br/>cargo vet · pip-audit · govulncheck · npm audit"]
    TestAll["test-all.yml<br/>suites matrix (ci_changes.py)"]
    Group["test-group.yml<br/>one job per leg"]
    Pub["publish-cargo.yml<br/>tags only"]
    Main --> Supply & TestAll
    TestAll --> Group
    TestAll --> Pub
```

### Jobs of `main.yml`

```mermaid
flowchart TB
    Main["main.yml"]
    Changes["changes<br/>ci_changes.py builds the suites matrix"]
    subgraph Static["Static checks"]
        Deny["Security Audit (cargo-deny)"]
        Supply["supply-chain (supply-chain.yml)<br/>cargo vet · pip-audit · govulncheck · npm audit"]
    end
    PubDoc["public_documentation<br/>staging on develop · prod on tags"]
    TestAll["test (test-all.yml)<br/>one leg per unit: tests · clippy · machete · no-nix · forward-proxy · docs · publish dry run · windows"]
    Main --> Changes & Static & PubDoc
    Changes --> TestAll
```

### `test-all.yml`

```mermaid
flowchart TB
    Cache["nix-dev-shell-cache<br/>FIPS provider + main OpenSSL + SoftHSM2 built once per Nix input hash"]
    Suites["test-suites<br/>one leg per triggered unit of ci-paths.toml, each run by test-group.yml<br/>(Nix, plain or Windows setup)"]
    Publish["cargo-publish<br/>tags only"]
    Cache --> Suites
    Suites --> Publish
```

`cargo-publish` (tags only) needs the whole `test-suites` matrix, not a hand-picked list of jobs: any failed or cancelled leg blocks the crates.io publish.

Every leg of `test-suites` waits for `nix-dev-shell-cache`, so a cache miss delays all legs, including the macOS, Windows, clippy and documentation ones, until the Nix closure is built.

Every CI unit that tests something (database, HSM, interop, UI, cloud, clippy, machete, no-nix, forward proxy, documentation build, publish dry run, XKS, PKI on macOS, Windows jobs) is a leg of the single `test-suites` matrix job, run by the reusable `test-group.yml`. `ci_changes.py` builds the matrix from `.github/ci-paths.toml`: a leg is `{suite, variant, runner, setup, bench, timeout, lock, environment}`, one per runner and variant of each running unit, so a unit that does not run has no row. Pull requests keep the units their changed files trigger; schedule, tags and dispatch never read the diff and keep every unit whose `events` list them. `upstream` units (cloud, XKS, real HSMs) are dropped outside `Cosmian/kms` and on fork PRs, `no-fork-pr` units (Windows, publish dry run) on fork PRs only. The only skipped row of a PR run is `cargo-publish`, which really publishes on tags and waits for every leg.

A unit with `setup = "nix"` (the default) runs one group of `.mise/tasks/test` (`mise run test:<group> --variant <variant>`, i.e. the group's `_default`, which runs its listed leaves through `run_test_leaves` and reports every failing leaf) in the Nix dev shell. A leaf checks its own prerequisites and exits 77 when it cannot run, which counts as a skip (see `.mise/tasks/test/README.md`). Groups whose leaves are all non-FIPS only (`pkcs11`, `spire`) declare `non-fips` only. The `skip` input exports `TEST_SKIP_LEAVES`, a list of `<group>:<leaf>` ids the group must not run. The `k8s` and `pkg` groups run in `packaging-docker.yml`. A leaf no group lists runs locally only. The other units (`plain` and `windows` setups, and `xks-remote`) run their own composite action `.github/actions/legs/<unit>/` from `test-group.yml` (the `db:*` units also run `legs/db`). CI wiring triggers no leg except the shared setup (`ci_setup` in `ci-paths.toml`: `test-all.yml`, `test-group.yml` and the toolchain actions), which runs one leg per setup path (`forward-proxy`, `interop:pykmip`, `pki-macos`, `windows-est`).

The `secrets:` expressions of `test-suites` scope each secret to its legs: the EDB and IRIS tokens for `interop:*` legs, the Splunk password for `obs`, the Google, AWS and Azure test credentials for `cloud`, the XKS credentials for `xks-remote`, the HSM and VPN credentials for the real HSM legs, `PAT_TOKEN` for `build-documentation` on PRs. `ui` runs without cloud or test secrets, because it executes `pnpm install`.

No job logs in to Docker Hub: GitHub-hosted runners pull public Docker Hub images without a rate limit, while a login moves every job onto the account's shared 200-pulls/6 h quota.

In the `cloud` and real-HSM legs a task whose required `env:` variables are unset (a deleted or renamed secret, a typo in the mapping) fails instead of skipping, because its upstream gate calls `print_error` when `CI=true`, so a green leg proves its tasks ran. A unit's `lock` (`hsm-proteccio`, `hsm-crypt2pay`, `xks-remote`) is its concurrency group: the HSMs refuse concurrent runs, and `test-k8s-hsm` in `packaging-docker.yml` (also never on pull requests) shares the groups. A leg's `bench` is the list of HSM models whose benchmarks run after its tests, off pull requests. Pull requests cover the HSM code paths with the software simulators of the `hsm` legs (`softhsm2`, `utimaco`, `crypt2pay-simulator`, `kryoptic`).

A leaf that fails only when grouped (port, Docker or environment leak) or only in one variant: add its `<group>:<leaf>` id to the `skip` input of its leg, with a one-line reason comment.

### PR versus nightly

"Nightly" means any non-PR event (schedule, dispatch, tags).

|Item|PR|Nightly / tags|
|---|---|---|
|`test-all.yml` (job `test` of `main.yml`)|the legs the changed files trigger (Dependabot PRs: clippy, machete, no-nix, forward-proxy, docs only)|every unit whose `events` list the event|
|real HSMs (`hsm:crypt2pay`, `hsm:proteccio`, `test-k8s-hsm`)|no legs (software simulators run)|run (upstream repository only)|
|DB jobs other than sqlite|`cosmian_kms_server_database` DB tests plus the lib tests of the six crates that start `test_kms_server`|same|
|sqlite job|whole workspace `--lib --bins --tests` once per variant|same|
|HSM benches (`bench:pkcs11`, `bench:hsm`)|skipped|run|
|Windows `cargo test`|quick: `test_kms_server` and `ckms` excluded (covered on Linux); no Windows legs on fork PRs|full|
|`cargo-publish-dry-run`|`--no-verify` (no compile); none on fork PRs|full `--all-features` compile, not on tags (the real publish runs there)|
|`xks-remote`|no legs|run (upstream repository only)|
|Linux "No Nix" legs|run|run|

Separately, `packaging-kubernetes.yml` runs the full Kubernetes Minikube E2E matrix on pull requests that touch Kubernetes code, charts, or their build/test infrastructure. Package and chart publishing remain restricted to tags and manual runs.

The DB scoping also applies locally: `mise run test:db:psql`, `test:db:mysql`, `test:db:percona`, `test:db:mariadb` and `test:db:redis` no longer run DB-independent server, crypto and KMIP unit tests. Use `test:db:sqlite` for the full workspace suite.

A nightly failure notifies only the GitHub user who last edited the `main.yml` cron line. `maint-rustsec-autofix.yml` (daily 04:30 UTC) opens one PR for fixable RustSec advisories and reports the ones it cannot fix in the tracking issue "RustSec advisories needing a manual bump".

### Caches

Produced by the workflows themselves. GitHub's LRU eviction (10 GB per repository) and 7-day inactivity
eviction replace the former `cleanup` job, which deleted every cache after each run.
`maint-cache-cleanup.yml` (manual dispatch) remains for manual purges.

|Key prefix|Content|Producer|Approximate size|
|---|---|---|---|
|`nix-dev-shell-<os>-<arch>-<input hash>`|NAR export of the source-built Nix closure (FIPS provider and main OpenSSL, FIPS bootstrap, SoftHSM2, Utimaco)|`nix-dev-shell-cache` job in `test-all.yml`; consumers use `setup-nix` with `dev-shell-cache: 'true'`|0.2 to 0.6 GB estimated (the job logs the exact size)|
|`openssl-buildrs-<os>-<arch>-<variant>-<hash of crypto/build.rs>`|`target/openssl-*` prefixes installed by `crate/crypto/build.rs`|first job that builds it (`cache-openssl-buildrs`)|23 to 30 MB per prefix|
|`vcpkg-<os>-<image version>-<hash of vcpkg.json>`|vcpkg binary cache of the static OpenSSL port|first Windows job (`build-static-openssl`)|tens of MB|

The Nix key hashes `shell.nix`, `nix/openssl.nix`, `nix/openssl-fips-bootstrap.*`, `nix/softhsm2.nix`, `nix/utimaco.nix`, `crate/crypto/openssl_versions.json` (the OpenSSL versions and hashes read by `nix/openssl.nix`) and `.mise/lib/common.sh` (which contains the nixpkgs `PIN_URL`). Keep the three key copies synchronized: restore in `setup-nix/action.yml`, and lookup/save in `test-all.yml`.

Not cached on purpose: cargo `target/` (multi-GB, 8 variant sets), Nix outputs of packaging and Docker builds
(vendor hashes must be revalidated on every build).

Cache scope: a run reads the caches of its own branch, of the default branch (`develop`) and, on a PR, of its base
branch. A PR against `main` therefore still reads the `develop` caches; the producer job builds the Nix closure only
when the key (the hash of the Nix inputs) differs from every readable entry. A cache saved by a PR is readable only
from that PR's merge ref.

### Local composite actions

|Action|Inputs|What it does|Callers|
|---|---|---|---|
|`setup/cleanup-runner`|none|Frees 20 to 30 GB on hosted Linux runners|`setup/setup-nix-mise` (input `cleanup-runner`), `publish-cargo.yml`, `legs/cargo-publish-dry-run`|
|`setup/setup-nix`|`extra-nix-config`, `dev-shell-cache`|Installs Nix, warms the pinned nixpkgs, optionally imports the cached dev-shell closure|`setup-nix-mise`, `nix-dev-shell-cache`, `perf-benchmark.yml`|
|`setup/install-mise`|none|Installs the pinned, checksum-verified mise binary|`setup-nix-mise`, several jobs|
|`setup/setup-nix-mise`|`cleanup-runner`, `extra-nix-config`, `dev-shell-cache`|Optional cleanup, then Nix, then mise (requires a prior checkout)|`test-all.yml`, packaging workflows, `generated-nix-hashes.yml`|
|`setup/cache-openssl-buildrs`|`variant`|Caches `target/openssl-*` built by `crate/crypto/build.rs`|`test-all.yml`, `test-group.yml`|
|`windows/build-static-openssl`|none|Windows vcpkg static OpenSSL with retries and a vcpkg binary cache|`test-group.yml`, `packaging-windows.yml`|
|`windows/vs-ninja`|none|Puts Visual Studio's Ninja on PATH so vcpkg does not download it|`test-group.yml`|
|`legs/<unit>`|per unit (secrets and `variant`)|The unit's own steps of a `test-group.yml` leg (13 units), plus `legs/db` (database service environment of the `db:*` legs)|`test-group.yml`|
|`k8s/docker-login-ghcr`|`github-token`|Logs in to ghcr.io|`packaging-docker.yml`|
|`release/sign-artifacts`|`directory`, `gpg-private-key`, `passphrase`|Imports the package-signing key and detached-signs every package in `directory`; used only by the isolated `sign-*` jobs (build jobs hold no signing secret)|`packaging.yml`, `packaging-apk.yml`, `packaging-kubernetes.yml`|
|`setup/setup-go-kmip`|none|Installs the Go version of `.mise/scripts/kmip-go/go.mod`|`supply-chain.yml`, `legs/pki-macos`, `legs/windows-est`|
|`k8s/setup-helm-minikube`|none|Installs Helm and starts Minikube (docker driver, Kubernetes v1.32.0)|`packaging-docker.yml`, `packaging-kubernetes.yml`|
|`release/push-package-cosmian`|`subdir`, `files` or `directory`, `version-dir`, `known-hosts`, `ssh-private-key`|Uploads with a write-only restricted rsync key (`.mise/scripts/release/push_package.sh`) to `package.cosmian.com` under the branch (or tag, or `version-dir`) directory; output `remote-dir`|`packaging.yml`, `packaging-apk.yml`, `packaging-kubernetes.yml`, `perf-benchmark.yml`, `perf-flamegraph.yml`|

Upload callers pass the trusted host key from `vars.PACKAGE_COSMIAN_SSH_KNOWN_HOSTS` and the dedicated key `secrets.PACKAGE_COSMIAN_SSH_PRIVATE_KEY`. Missing or mismatched keys fail the upload; SSH host-key verification is never disabled by this action.

Publish jobs run on fresh `ubuntu-24.04` runners in the `package-publish` environment (no job container, no host-mounted key), download artifacts under `${{ runner.temp }}/package-artifacts` (never over the checkout that holds the uploader) and upload only plain regular files.

#### Credential boundaries (release, publish, upload)

|Credential|Held by|Never present in|
|---|---|---|
|`PAT_TOKEN`|`generated-commit.yml` (last step only), `maint-rustsec-autofix.yml` `open-pr` (no checkout), `release.yml` `prepare` and `finish` (shared `release-prepare.yml`/`release-finish.yml`), dispatch/wait steps|jobs that build, generate docs or hashes, or compile (`generate-nix-hashes`, `generate-docs`, `retrieve-sbom`, `maint-rustsec-autofix.yml` `fix`)|
|`CRATES_IO`|`publish-cargo.yml` `publish` job (environment `crates-io`, `--no-verify`)|`verify` (the compiling `--dry-run`)|
|PyPI trusted-publishing OIDC token (no stored secret)|`python-client.yml` `publish-pypi` job (environment `pypi`, tags only)|`build-wheels` (compiles the extension)|
|`PACKAGE_COSMIAN_SSH_PRIVATE_KEY`|publish jobs in environment `package-publish`|every build, test and Git job|

Builders upload a data-only `changes.patch`; `generated-commit.yml` applies it onto the same commit, takes its helper scripts from the workflow's own commit (never from `base-sha`), requires `base-sha` to be reachable from the target branch or the default branch (`check_base_lineage.sh`), accepts only plain-file changes at the caller's exact paths (`validate_generated_changes.py`), transplants that single commit onto the branch tip and pushes without force. `mise run dev:ci-security` (supply-chain job `release-security`) tests these boundaries, and `.mise/scripts/dev/test_release_security.py --probe` runs in the builders to prove dependency code sees no release credential.

Administrator prerequisites (not creatable from the repository): environments `crates-io` (required reviewers; `CRATES_IO` is stored ONLY as an environment secret: delete it at repository and organization level, otherwise any workflow can read it and the reviewer gate protects nothing) and `package-publish` (secret `PACKAGE_COSMIAN_SSH_PRIVATE_KEY`); on `package.cosmian.com` a dedicated account `kms-ci-upload` (write access to `/mnt/package/kms` only, `/bin/dash` shell) whose authorized key is prefixed with `restrict,command="/usr/bin/rrsync -wo -munge -no-del -no-lock /mnt/package/kms"` (check the installed rrsync path); `PAT_TOKEN` must be available to the repository.

## Packaging pipeline (`nightly.yml`)

`nightly.yml` builds, signs, tests and publishes the packages. The test pipeline of
`main.yml` is described in [Test pipeline](#test-pipeline-mainyml).

### Triggers

`nightly.yml` runs on the schedule (daily 00:00 UTC, on `develop`), on tags and on manual
dispatch. Bot commits from `generated-nix-hashes.yml`, `generated-docs.yml` and `generated-sbom.yml` (pushed by `generated-commit.yml`, the Git-only publisher) carry `[skip ci]`, so they do not
re-trigger it. All jobs are restricted to `Cosmian/kms`: they need secrets that forks do not have.

`main.yml` runs the full nightly test set at 03:00 UTC, three hours after the packaging cron (see [PR versus nightly](#pr-versus-nightly)). The two workflows are independent.

```mermaid
flowchart TB
    Nightly["nightly.yml<br/>schedule 00:00 UTC · tags · dispatch"]
    Hashes["generated-nix-hashes.yml<br/>ubuntu-24.04 · macos-15 · commits with skip ci"]
    Docs["generated-docs.yml<br/>docs · CBOM · licenses · log index · commits with skip ci"]
    Trigger["generated-sbom.yml<br/>dispatch packaging.yml · wait · commit SBOMs with skip ci"]
    Pkg["packaging.yml"]
    Nightly -- "branch refs" --> Hashes --> Docs --> Trigger --> Pkg
    Nightly -- "tag refs" --> Pkg
    subgraph PkgJobs["packaging.yml jobs"]
        Packages["packages and<br/>packages-other<br/>deb · rpm · dmg<br/>pkcs11 zip · SBOMs"]
        RelNotes["release-notes<br/>tags: CHANGELOG entry<br/>as release description"]
        PubRel["publish-release<br/>package.cosmian.com · GitHub release on tags"]
        PubSbom["publish-sbom"]
        PkgTests["tests<br/>packaging-tests.yml"]
        WinPkg["windows-package<br/>packaging-windows.yml: build · sign · test"]
        WinPkgFips["windows-package-fips<br/>packaging-windows.yml (variant fips): build · sign · install test"]
        Docker["docker<br/>packaging-docker.yml: images then manifests"]
        K8s["kubernetes<br/>packaging-kubernetes.yml: e2e · helm chart E2E · helm multi-region · plugin packages · chart publish"]
        Apk["apk<br/>packaging-apk.yml: apk then publish-apk"]
        Mon["build-monitoring-archive then publish-monitoring"]
    end
    Pkg --> Packages & RelNotes & WinPkg & WinPkgFips & Docker & K8s & Apk & Mon
    Packages --> PubSbom
    Packages --> PubRel & PkgTests
```

### Matrices

|Job|Matrix|
|---|---|
|`packages` (also builds the SBOMs)|ubuntu-24.04 × fips / non-fips × static / dynamic|
|`packages-other`|2 runners (ubuntu-24.04-arm, macos-15) × fips / non-fips × static / dynamic|
|`packaging-tests`|7 distributions × 2 architectures|
|docker images|fips / non-fips × amd64 / arm64|
|apk|fips / non-fips × 2 architectures|

### Builds and caches

The deb/rpm server and CLI builds (`.mise/scripts/package/package_common.sh`) and the PKCS#11 ZIP CLI build (`package_pkcs11_zip.sh`) disable Nix substituters to revalidate vendor hashes from source. APK, macOS DMG, UI and Kubernetes builds retain their existing substituter behavior. Packaging does not import the dev-shell cache from `main.yml`.

SBOMs (`mise run sbom:generate --target server|ckms`) describe the packaged build: they reuse the
`result-server-<variant>-<link>` and `result-cli-<variant>-<link>` links that packaging created in the same
job instead of rebuilding the server and CLI.

### SBOM and release notes

`publish-sbom` needs only `packages` (the ubuntu-24.04 legs, where the SBOMs are generated), not the slower arm64 and
macOS legs of `packages-other`, so SBOMs reach package.cosmian.com as soon as those four legs finish. Signing and the
packaging tests still wait for both jobs.

On a tag, `release-notes` runs `.mise/scripts/release/publish_github_release.sh`: it extracts the `## [<tag>]` entry of
`CHANGELOG.md` and creates (or edits) the GitHub Release with it as description, before any asset upload job attaches
files. The asset uploads keep that description. When `CHANGELOG.md` has no entry for the tag, the description is a link
to the release page and the job logs a warning.
