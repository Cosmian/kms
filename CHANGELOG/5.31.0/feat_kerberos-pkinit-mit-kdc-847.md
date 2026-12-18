## Features

- Kerberos PKINIT integration (#847): a user gets a TGT from an MIT KDC with a certificate and a private key held only in the KMS, through `kinit` and `libcosmian_pkcs11`. New integration page `integrations/os/kerberos_pkinit.md`, which states that the KDC master key stash cannot be protected by the KMS (MIT krb5 has no KMIP or PKCS#11 hook for it). Current limits (RSA keys with PKCS#1 v1.5 signatures only, certificates exposed through the `gnupg-card`/`disk-encryption` tags, no fork after the module is loaded) are documented there and tracked in #1583 and #1584.

## Testing

- Added `mise run test:pkcs11:kerberos-pkinit` (`test_kerberos_pkinit.sh`): runs an MIT KDC and `kinit` in a Docker container; checks a TGT obtained with a key signed by a KMIP `Sign`, and refusals for a principal without certificate, an unmapped certificate, a certificate the KDC does not trust, another user's certificate, a revoked certificate, a revoked private key and a stopped KMS.
