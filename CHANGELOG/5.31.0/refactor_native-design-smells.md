## Refactor

### KMIP
- `KmipOperation` parsing and display now use `strum` (`snake_case`, same strings as before). The persisted forms (serde names, `u8` discriminants) are unchanged. A bad operation name given to the CLI (the `--operations` argument of the `ckms access-rights` grant commands) now reports `Matching variant not found` instead of `Could not parse an operation`.
- The three KMIP bitmask types (`CryptographicUsageMask`, `ProtectionStorageMasks`, `StorageStatusMask`) share one serde helper; the TTLV and JSON representations are unchanged.

### CLI
- The hex-valued arguments of `hash`, `mac`, `rng` and `derive-key` are validated by one shared parser; the error text is unchanged.

### UI
- Tokenize and FPE pages use the shared action-state hook; upload handlers read files with `Blob.arrayBuffer()`; the dark-mode preference is read before the first render instead of after mount.

## Build

- `default.nix` reads the workspace version with `builtins.fromTOML`.
- Package signing (`sign_packages`) moved to `.mise/lib/package_signing.sh`, sourced by the packaging scripts instead of being extracted with `sed`.

## Bug Fixes

### UI
- Saving a decrypted file now writes the exact decrypted bytes; binary files were previously decoded as text and corrupted.
