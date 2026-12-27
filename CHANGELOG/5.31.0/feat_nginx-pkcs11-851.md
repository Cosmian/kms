## Features

- Nginx integration (#851): nginx terminates TLS with a private key held only in the KMS, through the OpenSSL 3 `pkcs11-provider` and `libcosmian_pkcs11`. New integration page `integrations/network/nginx.md`. Current limits (TLS 1.2 with RSA PKCS#1 v1.5, `master_process off`) are documented there and tracked in #1583 and #1584.

## Testing

- Added `mise run test:pkcs11:nginx` (`test_nginx.sh`): provisions an RSA-2048 key pair and certificate in the KMS, starts nginx with a `pkcs11:` URI as `ssl_certificate_key`, checks that `curl` completes a verified handshake served by a KMIP `Sign`, and that the handshake fails once the KMS is stopped.
- Added the reusable `.mise/lib/pkcs11_tls.sh` helper (`pkcs11_tls_provision_key_cert`, `pkcs11_tls_write_openssl_conf`, `pkcs11_tls_start_kms`) for the other PKCS#11 TLS integrations; added `WITH_NGINX=1` to `shell.nix`.
