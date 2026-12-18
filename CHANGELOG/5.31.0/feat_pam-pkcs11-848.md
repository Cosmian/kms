## Features

- PAM smart-card login integration (#848): a login authenticates with a certificate and a private key held only in the KMS, through `pam_pkcs11` and `libcosmian_pkcs11`. New integration page `integrations/os/pam_pkcs11.md`. Current limits (RSA keys with PKCS#1 v1.5 signatures only, certificates exposed through the `gnupg-card`/`disk-encryption` tags, no fork after the module is loaded) are documented there and tracked in #1583 and #1584.

## Testing

- Added `mise run test:pkcs11:pam-pkcs11` (`test_pam_pkcs11.sh`): runs `pamtester` against a `pam_pkcs11`-only PAM service in a Docker container; checks a successful login served by a KMIP `Sign`, and refusals for a login without certificate, an unmapped certificate, an untrusted certificate, an expired certificate, a revoked certificate, a revoked private key and a stopped KMS.
