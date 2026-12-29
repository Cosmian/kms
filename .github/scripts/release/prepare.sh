#!/usr/bin/env bash
# Version bump run by the shared release-prepare.yml workflow of
# Cosmian/reusable_workflows, in a builder that holds no credential.
# Environment: OLD_VERSION, NEW_VERSION.
set -euo pipefail

: "${OLD_VERSION:?}" "${NEW_VERSION:?}"

workspace_version() {
  grep -A 20 '^\[workspace\.package\]' Cargo.toml | grep '^version' | head -1 |
    sed -E 's/^version[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/'
}

current="$(workspace_version)"
if [[ "$current" != "$OLD_VERSION" ]]; then
  echo "ERROR: old_version '$OLD_VERSION' does not match workspace Cargo.toml version '$current'" >&2
  exit 1
fi

# --ci skips the pre-commit hooks section (nix-build-all, cbom, release-docker-build-ui):
# the dedicated jobs of release.yml regenerate those files on the release branch.
mise run release:bump --ci "$OLD_VERSION" "$NEW_VERSION"

# Refreshes the workspace entries of Cargo.lock only: no compilation, so no
# dependency build script or proc macro runs in this job.
cargo update --workspace
