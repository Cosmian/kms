#!/usr/bin/env bash
set -euo pipefail

# Exercise only disposable repositories: no remotes, protected branches or tags.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf -- "${WORK_DIR:?}"' EXIT

# main = base + previous release commits; release/test diverges from base.
setup_case() {
  local scenario="$1"
  mkdir "${WORK_DIR}/${scenario}"
  cd "${WORK_DIR}/${scenario}"
  git init -q -b main
  git config user.name 'Release merge test'
  git config user.email 'release-merge-test@example.invalid'
  git config commit.gpgsign false
  printf 'version = "1"\n' >Cargo.toml
  printf 'base\n' >sbom.json
  git add .
  git commit -qm base
  git branch release/test
  printf 'version = "2"\n' >Cargo.toml
  printf 'main sbom\n' >sbom.json
  printf 'old\n' >only-on-main.txt
  git add .
  git commit -qm 'build: release 1'
  printf 'main sbom 2\n' >sbom.json
  git add .
  git commit -qm 'build: update SBOM reports for 1 [skip ci]'
  printf 'docs\n' >docs-generated.txt
  git add .
  git commit -qm 'docs: regenerate generated files for 1 [skip ci]'
  if [[ "${scenario}" == hotfix ]]; then
    printf 'hotfix\n' >hotfix.txt
    git add .
    git commit -qm 'fix: urgent hotfix'
  fi
  MAIN_HEAD="$(git rev-parse HEAD)"
  git checkout -q release/test
  printf 'version = "3"\n' >Cargo.toml
  printf 'release sbom\n' >sbom.json
  git add .
  git commit -qm 'build: release 3'
  RELEASE_HEAD="$(git rev-parse HEAD)"
  git checkout -q main
}

# (a) conflicting files + (b) main-only file: tree identical to release, two parents.
setup_case generated-only
bash "${SCRIPT_DIR}/merge_into_main.sh" release/test
[[ "$(git rev-parse HEAD^1)" == "${MAIN_HEAD}" ]]
[[ "$(git rev-parse HEAD^2)" == "${RELEASE_HEAD}" ]]
git diff --exit-code HEAD release/test
[[ ! -e only-on-main.txt ]]
[[ ! -e docs-generated.txt ]]
[[ -z "$(git status --porcelain)" ]]

# (c) a non-release commit on main must fail loudly and leave main untouched.
setup_case hotfix
if bash "${SCRIPT_DIR}/merge_into_main.sh" release/test; then
  echo 'ERROR: hotfix scenario unexpectedly succeeded' >&2
  exit 1
fi
[[ "$(git rev-parse HEAD)" == "${MAIN_HEAD}" ]]
[[ -z "$(git status --porcelain)" ]]

# (d) main already merged an older build of the same version (tag push failed, release branch
# rebuilt from a newer develop): equal versions, different trees -> re-merge; equal trees -> no-op.
setup_case rebuilt
bash "${SCRIPT_DIR}/merge_into_main.sh" release/test >/dev/null
git checkout -q -b release/rebuilt release/test~1
printf 'feature\n' >develop-feature.txt
git add .
git commit -qm 'feat: landed on develop after the first build'
printf 'version = "3"\n' >Cargo.toml
printf 'rebuilt sbom\n' >sbom.json
git add .
git commit -qm 'build: release 3'
git checkout -q main
OLD_MERGE="$(git rev-parse HEAD)"
bash "${SCRIPT_DIR}/merge_into_main.sh" release/rebuilt
[[ "$(git rev-parse HEAD^1)" == "${OLD_MERGE}" ]]
git diff --exit-code HEAD release/rebuilt
REBUILT_MERGE="$(git rev-parse HEAD)"
bash "${SCRIPT_DIR}/merge_into_main.sh" release/rebuilt
[[ "$(git rev-parse HEAD)" == "${REBUILT_MERGE}" ]]
[[ -z "$(git status --porcelain)" ]]
printf 'Release main-merge regression checks passed.\n'
