## Features

### Server
- CMS (RFC 5652) REST endpoints with keys that never leave the KMS ([#1140](https://github.com/Cosmian/kms/issues/1140)): `POST /v1/cms/sign` builds a `SignedData` (attached or detached; SHA-256, SHA-384 or SHA-512) with a KMS private key and the certificate linked to it, `POST /v1/cms/verify` checks signatures and the signer chain against a trusted CA certificate of the KMS, `POST /v1/cms/envelope` builds an `EnvelopedData` (AES-128/192/256-CBC, RSAES-OAEP key transport) for KMS certificates, and `POST /v1/cms/open` opens one with a KMS RSA private key. Signing and opening go through the same checks as KMIP `Sign` and `Decrypt` (rights, state, usage mask, usage limits, algorithm policy). Bodies are JSON, bounded to 8 MiB; opening answers one uniform error for every decryption failure. Results interoperate with `openssl cms`.
- New reusable `cosmian_kms_crypto::openssl::cms` module (sign, verify, envelope, open) for the CMC endpoint ([#1141](https://github.com/Cosmian/kms/issues/1141)).

- Every CMS operation is checked by the KMIP algorithm policy like a KMIP `Sign`, `Encrypt` or `Decrypt`: signature scheme and hash, key-transport scheme with its OAEP/MGF1 hashes and content cipher (AES-CBC, with its key size checked against `aes_key_sizes`), read from the message being verified or opened as well as chosen when signing or enveloping; the keys of recipients and signers are checked as well; refused algorithms answer `422`.

### Clients
- `ckms cms sign|verify|envelope|open`. Like the other decrypt commands, `ckms cms open` writes the decrypted content
  readable by its owner only (mode 0600 on Linux/macOS; an existing file is reset to 0600).
- Web UI: Certificates > CMS, with the hash and content encryption algorithm choices of `ckms`, translated in English, French, Simplified Chinese and Japanese.

## Testing

- Server: structures made by the endpoint are verified and decrypted by `openssl cms`, and structures made by `openssl cms` are verified and opened by the endpoint; tamper detection, wrong key, missing `sign` or `decrypt` right, malformed requests.
- Server: a `SignedData` from a certificate whose key is `id-RSASSA-PSS` (RFC 4055) verifies, also under an algorithm policy.
- Test vector `fips/kmip_operations/cms_rest_endpoints`: sign/verify and envelope/open round trips, an `openssl cms` `EnvelopedData` opened, malformed messages (`400`), SHA-1 and DES-EDE3-CBC (`422`). The vector runner reads the members of plain JSON REST answers in `assert_fields` and `capture`.
- Test vector `fips/kmip_operations/cms_policy_aes_key_size`: under a `CUSTOM` policy with `aes_key_sizes = ["256"]`, an AES-128-CBC envelope request and an AES-128-CBC message from `openssl cms` are refused (`422`); AES-256-CBC still works.
- `ckms`: `cms sign|verify|envelope|open` against the shared test server.
- Web UI: Playwright `certificates-cms.spec.ts` (sign/verify attached and detached, envelope/open, wrong key).

## Bug Fixes

- Algorithm policy: an `id-RSASSA-PSS` (RFC 4055) public key, as a CMS signer or in a `Certify` CSR, is checked like an RSA key (allowed algorithm, RSA key sizes, CSR signature algorithm) instead of being refused as an unknown key type.

## Documentation

- New page "CMS signatures and envelopes (RFC 5652)" under PKI Support.

---
Closes #1140
