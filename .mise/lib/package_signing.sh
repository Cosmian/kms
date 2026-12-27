#!/usr/bin/env bash
# .mise/lib/package_signing.sh — GPG signing of release packages.
#
# Source this from a packaging script:
#   source "${REPO_ROOT}/.mise/lib/package_signing.sh"
#
# Provides:
#   sign_packages <dir> <pattern>   sign every matching file in <dir>
#   sign_packages <file>            sign a single file (e.g. a DMG)
#
# Reads: REPO_ROOT, REQUIRE_SIGNING, GPG_SIGNING_KEY, GPG_SIGNING_KEY_PASSPHRASE

# ── Guard against double-sourcing ─────────────────────────────────────────────
[ -n "${_MISE_PACKAGE_SIGNING_SH_LOADED:-}" ] && return 0
_MISE_PACKAGE_SIGNING_SH_LOADED=1

# 2.6) Sign packages with GPG if signing key is available
# Usage: sign_packages <dir> <pattern>
#   or:  sign_packages <file_path>  (for single file like DMG)
sign_packages() {
  local target="$1"
  local pattern="${2:-}"

  local keys_dir="$REPO_ROOT/nix/signing-keys"
  local key_id_file="$keys_dir/key-id.txt"

  # Determine if signing is required. Default: optional (build jobs hold no signing secret).
  # The isolated sign jobs force signing with REQUIRE_SIGNING=1 (.mise/scripts/package/sign_artifacts.sh).
  local require_signing="0"
  if [ "${REQUIRE_SIGNING:-}" = "1" ]; then
    require_signing="1"
  fi

  # Signing is mandatory - fail if no key is configured
  if [ ! -f "$key_id_file" ]; then
    if [ "$require_signing" = "1" ]; then
      echo "ERROR: No signing key found at $key_id_file" >&2
      echo "Package signing is mandatory (REQUIRE_SIGNING=1)." >&2
      echo "Generate a signing key with: bash nix/scripts/generate_signing_key.sh" >&2
      exit 1
    else
      echo "Signing skipped: no key-id.txt present (set REQUIRE_SIGNING=1 to enforce)"
      return 0
    fi
  fi

  local key_id
  key_id=$(tr -d ' \t\r\n' <"$key_id_file")

  if [ -z "$key_id" ]; then
    if [ "$require_signing" = "1" ]; then
      echo "ERROR: Empty key ID in $key_id_file" >&2
      exit 1
    else
      echo "Signing skipped: empty key ID (set REQUIRE_SIGNING=1 to enforce)"
      return 0
    fi
  fi

  # Check if passphrase is available
  if [ -z "${GPG_SIGNING_KEY_PASSPHRASE:-}" ]; then
    if [ "$require_signing" = "1" ]; then
      echo "ERROR: GPG_SIGNING_KEY_PASSPHRASE environment variable is not set" >&2
      echo "Package signing is mandatory (REQUIRE_SIGNING=1)." >&2
      exit 1
    else
      echo "Signing skipped: GPG_SIGNING_KEY_PASSPHRASE not set (set REQUIRE_SIGNING=1 to enforce)"
      return 0
    fi
  fi

  # Import private key if not already in keyring
  local private_key="$keys_dir/cosmian-kms-private.asc"
  # If GPG_SIGNING_KEY env var is set, write it to the private key file and import immediately
  if [ -n "${GPG_SIGNING_KEY:-}" ]; then
    echo "Writing GPG_SIGNING_KEY to $private_key..."
    printf '%s\n' "$GPG_SIGNING_KEY" >"$private_key"
    echo "Importing signing key $key_id from GPG_SIGNING_KEY environment variable..."
    gpg --batch --import "$private_key" 2>/dev/null || {
      echo "ERROR: Failed to import GPG key from GPG_SIGNING_KEY environment variable" >&2
      exit 1
    }
  else
    # Check if the key is already imported (e.g., by CI action)
    if ! gpg --list-secret-keys "$key_id" >/dev/null 2>&1; then
      # Key not in keyring and GPG_SIGNING_KEY not set - try importing from file
      if [ -f "$private_key" ]; then
        echo "Importing signing key $key_id from $private_key..."
        gpg --batch --import "$private_key" 2>/dev/null || {
          echo "ERROR: Failed to import GPG key from $private_key" >&2
          exit 1
        }
      else
        if [ "$require_signing" = "1" ]; then
          echo "ERROR: Signing key $key_id not found in GPG keyring and $private_key does not exist" >&2
          echo "Either set GPG_SIGNING_KEY environment variable or ensure key is already imported" >&2
          exit 1
        else
          echo "Signing skipped: no private key available (set REQUIRE_SIGNING=1 to enforce)"
          return 0
        fi
      fi
    else
      echo "Using signing key $key_id already present in GPG keyring"
    fi
  fi

  # Determine if target is a directory or a file
  local files_to_sign=()
  if [ -d "$target" ]; then
    # Directory mode: sign all files matching pattern
    if [ -z "$pattern" ]; then
      echo "ERROR: Pattern required when signing directory" >&2
      exit 1
    fi
    echo "Signing packages in $target matching $pattern with key $key_id..."
    for pkg in "$target"/$pattern; do
      [ -e "$pkg" ] && files_to_sign+=("$pkg")
    done
  elif [ -f "$target" ]; then
    # Single file mode
    echo "Signing package with key $key_id..."
    files_to_sign=("$target")
  else
    echo "ERROR: Target not found: $target" >&2
    exit 1
  fi

  # Sign each file
  for pkg in "${files_to_sign[@]}"; do
    local sig="${pkg}.asc"

    # Remove old signature if present
    rm -f "$sig"

    # Create detached ASCII-armored signature
    # Use --pinentry-mode loopback to avoid terminal/GUI prompts in non-interactive contexts
    echo "$GPG_SIGNING_KEY_PASSPHRASE" | gpg --batch --yes --pinentry-mode loopback \
      --passphrase-fd 0 --armor --detach-sign --local-user "$key_id" "$pkg"

    if [ -f "$sig" ]; then
      echo "  Signed: $(basename "$pkg") -> $(basename "$sig")"

      # Verify the signature immediately
      if gpg --verify "$sig" "$pkg" 2>&1 | grep -q "Good signature"; then
        echo "  ✓ Signature verified successfully"
      else
        echo "  ERROR: Signature verification failed for $(basename "$pkg")" >&2
        exit 1
      fi
    else
      echo "  ERROR: Failed to create signature for $(basename "$pkg")" >&2
      exit 1
    fi
  done
}
