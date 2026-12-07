## Features

- Release and commit signing with keys held by the KMS (#1386): git commits and tags (OpenPGP through `gnupg-pkcs11-scd`, or SSH through `ssh-agent`), an apt repository (`InRelease`, `Release.gpg`) and RPM packages (`rpmsign`) are signed with a key that never leaves the KMS and verify with public material only. New integration page `integrations/gnupg/release_signing.md`. Current limits (RSA and ECDSA PKCS#1 v1.5 signatures only, certificates exposed through the `gnupg-card` tag, no fork after the module is loaded) are documented there and tracked in #1583 and #1584.

## Bug Fixes

- `libcosmian_pkcs11` (Linux) printed its "module logging at ..." banner on stdout; hosts that speak a protocol on stdout (`gnupg-pkcs11-scd` under `gpg-agent`, `ssh-pkcs11-helper` under `ssh-agent`) rejected it (`Invalid IPC response`, `communication with agent failed`). The banner now goes to stderr.

## Testing

- Added `mise run test:pkcs11:release-signing` (`test_release_signing.sh`): runs `gpg-agent` with `gnupg-pkcs11-scd`, `ssh-agent`, git, apt and rpm in a Docker container; checks signed and verified git commits and tags (GnuPG and SSH), apt repository and RPM with a KMIP `Sign` for each, and refusals for a tampered commit, tag, repository file and RPM payload, verification with another key, a revoked private key and a stopped KMS.
