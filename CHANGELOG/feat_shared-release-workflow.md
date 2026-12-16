## Build

### Release
- Run the Git-flow part of `release.yml` (version bump, `release/<version>` branch, merges into `main` and `develop`, tag) through the shared `release-prepare.yml` and `release-finish.yml` workflows of `Cosmian/reusable_workflows`; the dispatch inputs and the operator procedure are unchanged
- Resume an interrupted release by dispatching `release.yml` again with the same versions: when the tag and `release/<version>` already exist, only the Git-flow finalization runs
- The release preparation commit is now `build: prepare release <version>` (was `build: release <version>`)
