#!/usr/bin/env bash
set -euo pipefail

# Run from the repository root on main. The release tree wins entirely: main only holds
# previous releases (version bump, SBOMs, Nix hashes) that conflict with regenerated files.
RELEASE_REF="${1:?Usage: merge_into_main.sh <release-ref>}"

# Already merged (re-run after a later step failed). Compare trees, not versions: a release branch
# rebuilt by a new dispatch keeps the version but may carry a different tree, which must be merged.
if git diff --quiet HEAD "${RELEASE_REF}"; then
  echo "main already has the ${RELEASE_REF} tree; nothing to merge."
  exit 0
fi

# Refuse anything else on main (e.g. a hotfix never merged into develop): the release tree would drop it.
# Allowed subjects are the commits of a previous release run: release.yml, generated-nix-hashes.yml,
# generated-docs.yml and generated-sbom.yml. "for " keeps nightly docs commits (no version) refused.
EXTRA="$(git log --no-merges --format='%h %s' "${RELEASE_REF}..HEAD" |
  grep -vE ' (build: (release |add SBOM reports for |update SBOM reports for |update Nix vendor hashes )|docs: regenerate generated files for )' || true)"
if [[ -n "${EXTRA}" ]]; then
  echo "ERROR: main has commits absent from ${RELEASE_REF}; merge manually:" >&2
  echo "${EXTRA}" >&2
  exit 1
fi

# Merge commit keeps both parents; the tree is exactly the release's (files only on main are removed).
git merge --no-ff --no-commit -s ours "${RELEASE_REF}"
git read-tree -u --reset "${RELEASE_REF}"
git commit -m "build: merge ${RELEASE_REF#origin/} into main"
