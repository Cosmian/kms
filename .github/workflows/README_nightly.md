# CI workflows: nightly packaging

`nightly.yml` builds, signs, tests and publishes the packages. The test pipeline of
`main.yml` is described in [README_main.md](README_main.md).

## Triggers

`nightly.yml` runs on the schedule (daily 00:00 UTC), on pushes to `develop` and `main`, on tags and on manual
dispatch. Bot commits from `nix-update-hashes.yml`, `update-generated-docs.yml` and `package-and-commit-sbom.yml` (pushed by `commit-generated.yml`, the Git-only publisher) carry `[skip ci]`, so they do not
re-trigger it. All jobs are restricted to `Cosmian/kms`: they need secrets that forks do not have.

`main.yml` runs the full nightly test set at 03:00 UTC, three hours after the packaging cron (see "PR versus nightly" in `README_main.md`). The two workflows are independent.

```mermaid
flowchart TB
    Nightly["nightly.yml<br/>schedule 00:00 UTC · push develop/main · tags · dispatch"]
    Hashes["nix-update-hashes.yml<br/>ubuntu-24.04 · macos-15 · commits with skip ci"]
    Docs["update-generated-docs.yml<br/>docs · CBOM · licenses · log index · commits with skip ci"]
    Trigger["package-and-commit-sbom.yml<br/>dispatch packaging.yml · wait · commit SBOMs with skip ci"]
    Pkg["packaging.yml"]
    Nightly -- "branch refs" --> Hashes --> Docs --> Trigger --> Pkg
    Nightly -- "tag refs" --> Pkg
    subgraph PkgJobs["packaging.yml jobs"]
        Packages["packages and<br/>packages-other<br/>deb · rpm · dmg<br/>pkcs11 zip · SBOMs"]
        RelNotes["release-notes<br/>tags: CHANGELOG entry<br/>as release description"]
        PubRel["publish-release<br/>package.cosmian.com · GitHub release on tags"]
        PubSbom["publish-sbom"]
        PkgTests["tests<br/>packaging-tests.yml"]
        WinPkg["windows-package<br/>build_windows.yml: build · sign · test"]
        WinPkgFips["windows-package-fips<br/>build_windows.yml (variant fips): build · sign · install test"]
        Docker["docker<br/>packaging-docker.yml: images then manifests"]
        K8s["kubernetes<br/>packaging-kubernetes.yml: e2e · helm chart E2E · plugin packages · chart publish"]
        Apk["apk<br/>packaging-apk.yml: apk then publish-apk"]
        Mon["build-monitoring-archive then publish-monitoring"]
    end
    Pkg --> Packages & RelNotes & WinPkg & WinPkgFips & Docker & K8s & Apk & Mon
    Packages --> PubSbom
    Packages --> PubRel & PkgTests
```

## Matrices

|Job|Matrix|
|---|---|
|`packages` (also builds the SBOMs)|ubuntu-24.04 × fips / non-fips × static / dynamic|
|`packages-other`|2 runners (ubuntu-24.04-arm, macos-15) × fips / non-fips × static / dynamic|
|`packaging-tests`|7 distributions × 2 architectures|
|docker images|fips / non-fips × amd64 / arm64|
|apk|fips / non-fips × 2 architectures|

## Builds and caches

The deb/rpm server and CLI builds (`.mise/scripts/package/package_common.sh`) and the PKCS#11 ZIP CLI build (`package_pkcs11_zip.sh`) disable Nix substituters to revalidate vendor hashes from source. APK, macOS DMG, UI and Kubernetes builds retain their existing substituter behavior. Packaging does not import the dev-shell cache from `main.yml`.

SBOMs (`mise run sbom:generate --target server|ckms`) describe the packaged build: they reuse the
`result-server-<variant>-<link>` and `result-cli-<variant>-<link>` links that packaging created in the same
job instead of rebuilding the server and CLI.

## SBOM and release notes

`publish-sbom` needs only `packages` (the ubuntu-24.04 legs, where the SBOMs are generated), not the slower arm64 and
macOS legs of `packages-other`, so SBOMs reach package.cosmian.com as soon as those four legs finish. Signing and the
packaging tests still wait for both jobs.

On a tag, `release-notes` runs `.mise/scripts/release/publish_github_release.sh`: it extracts the `## [<tag>]` entry of
`CHANGELOG.md` and creates (or edits) the GitHub Release with it as description, before any asset upload job attaches
files. The asset uploads keep that description. When `CHANGELOG.md` has no entry for the tag, the description is a link
to the release page and the job logs a warning.
