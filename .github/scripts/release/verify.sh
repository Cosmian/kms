#!/usr/bin/env bash
# Checks the result of prepare.sh. Environment: NEW_VERSION.
set -euo pipefail

: "${NEW_VERSION:?}"

actual="$(grep -A 20 '^\[workspace\.package\]' Cargo.toml | grep '^version' | head -1 |
  sed -E 's/^version[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/')"
if [[ "$actual" != "$NEW_VERSION" ]]; then
  echo "ERROR: workspace version is '$actual' after the bump, expected '$NEW_VERSION'" >&2
  exit 1
fi
