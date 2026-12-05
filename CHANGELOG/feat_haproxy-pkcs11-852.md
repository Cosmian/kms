## Features

- HAProxy integration (#852): HAProxy terminates TLS with a private key held only in the KMS, through the OpenSSL 3 `pkcs11-provider` and `libcosmian_pkcs11`. New integration page `integrations/network/haproxy.md`. Current limits (TLS 1.2 with RSA PKCS#1 v1.5, single-process HAProxy without `-W`/`-D`) are documented there and tracked in #1583 and #1584.

## Testing

- Added `mise run test:pkcs11:haproxy` (`test_haproxy.sh`): provisions an RSA-2048 key pair and certificate in the KMS with the shared `.mise/lib/pkcs11_tls.sh` helpers, starts HAProxy in front of a local HTTP backend with a `pkcs11:` URI as key, checks that `curl` completes a verified handshake served by a KMIP `Sign`, and that the handshake fails once the KMS is stopped.
- Added `WITH_HAPROXY=1` to `shell.nix` and the nix-shell environment pass-through.
