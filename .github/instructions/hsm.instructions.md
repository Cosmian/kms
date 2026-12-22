---
name: 'HSM Backend'
description: 'Keep the PKCS#11 loader, HSM model enum, wizard, test vectors, and CI matrix in sync when adding an HSM backend'
applyTo: 'crate/hsm/**/*.rs'
---

# HSM backend sync

A new HSM backend spans the loader crate, the model enum, the wizard, test vectors, and the CI
matrix.

## Checklist

- [ ] PKCS#11 loader crate in `crate/hsm/<model>/`, listed in `REPOSITORY.md` (HSM crates)
- [ ] The HSM added to `documentation/docs/images/hsm_support_galaxy.svg` (README "HSM support"), and its setup guide linked from `documentation/docs/hsm_support/introduction/index.md`
- [ ] HSM model enum updated in `crate/server/src/config/` or `crate/hsm/base_hsm/`
- [ ] Wizard step in `crate/server/src/config/wizard/hsm_wizard.rs`
- [ ] Test vectors in `test_data/vectors/hsm/<scenario>/`
- [ ] CI added to `.github/workflows/test-all.yml` and `.github/ci-paths.toml` (software HSMs: list the leaf in `.mise/tasks/test/hsm/_default` and add the model to the `bench` of `[units.hsm]`; real hardware: add a `hsm:<model>` unit with `lock`, `upstream = true` and `events` to `.github/ci-paths.toml`, its secrets in `test-all.yml` and `test-group.yml`, plus `skip` it in the `skip:` of `test-suites`), and the upstream `env:` gate (`print_error` when `CI=true` and a secret is unset, then `skip_test`) in `.mise/tasks/test/hsm/<model>` for hardware HSMs

> Rule 4.13 of `/kms-sync-rules`.
