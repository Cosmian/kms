## Features

- strongSwan IPsec/IKEv2 integration (#849): two strongSwan peers authenticate IKEv2 with RSA certificates whose private keys are held only in the KMS, through strongSwan's `pkcs11` plugin and `libcosmian_pkcs11`. New integration page `integrations/network/strongswan.md`. Current limits (RSA PKCS#1 v1.5 signatures only, single-process `charon-systemd`) are documented there and tracked in #1583 and #1584.

## Testing

- Added `mise run test:pkcs11:strongswan` (`test_strongswan.sh`): runs two `charon-systemd` peers in Linux network namespaces inside a privileged Docker container, checks that an IKE SA and a CHILD_SA are established with KMS-held keys (KMS log shows `Sign`), that pings cross the ESP tunnel, and that no new IKE SA can be established once the KMS is stopped.
- `pkcs11_tls_start_kms` and `pkcs11_tls_provision_key_cert` (`.mise/lib/pkcs11_tls.sh`) accept `PKCS11_TLS_KMS_HOST` and `PKCS11_TLS_CERT_CN`/`_SAN`/`_EKU` (defaults unchanged).
