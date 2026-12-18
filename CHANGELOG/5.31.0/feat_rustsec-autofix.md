## Build

### CI

- New daily workflow `maint-rustsec-autofix.yml`: bumps crates reported by `cargo audit` to their newest semver-compatible release, records the matching unaudited `cargo vet` exemptions and opens one pull request (never auto-merged). Advisories without a compatible patched release are tracked in a single issue.
- Apt installs on GitHub-hosted runners now retry when the Ubuntu mirror is mid-sync (`File has unexpected size`), through the new `.github/actions/setup/apt-install` action.
