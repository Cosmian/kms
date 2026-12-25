## CI

### Packaging and releases
- Publish the SBOMs on package.cosmian.com as soon as the four ubuntu-24.04 package legs finish: `packaging.yml` now builds the arm64 and macOS packages in a separate `packages-other` job that `publish-sbom` no longer waits for ([#878](https://github.com/Cosmian/kms/issues/878))
- Publish the `CHANGELOG.md` entry of the tag as the description of the GitHub Release (`release-notes` job of `packaging.yml`, using `.mise/scripts/release/publish_github_release.sh`) ([#878](https://github.com/Cosmian/kms/issues/878))
- Pass the version to `extract_changelog.sh` as awk data instead of interpolating it in the awk program, and match the `## [<version>]` heading literally

### Test coverage on forks
- Pin with tests that fork pull requests run every database leg (sqlite, PostgreSQL, MySQL, MariaDB, Percona, Redis) and that the nightly run keeps every unit ([#878](https://github.com/Cosmian/kms/issues/878))

---

Closes #878
