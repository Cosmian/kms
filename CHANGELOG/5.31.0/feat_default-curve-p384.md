## Features

### Elliptic curves
- NIST P-384 is now the default curve of `ckms ec keys create` and `ckms ssh ca create`, and is preselected in the Web UI EC key creation and SSH CA forms. NIST P-256 is labelled "legacy" (CLI help, Web UI curve lists); it remains fully supported and can still be selected with `--curve nist-p256`.

## Bug Fixes

### CLI
- `ckms ec sign --curve` is now optional and has no default. When omitted, no digest parameters are sent and the server default (SHA-256) or the key's stored parameters apply, which matches `ckms ec sign-verify` for any key curve. Pass `--curve` only to select the digest of a P-384 (SHA-384) or P-521 (SHA-512) key.

## Build

- Upgrade `serde_json` from 1.0.154 to 1.0.157 to fix RUSTSEC-2026-0649 and RUSTSEC-2026-0650.
