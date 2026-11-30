## Features

### Server
- CMC (Certificate Management over CMS, RFC 5272) endpoint ([#1141](https://github.com/Cosmian/kms/issues/1141)): `POST /cmc` (`application/pkcs7-mime`, RFC 5273 HTTP binding) takes a CMS `SignedData` carrying a Full PKI Request (PKCS#10 or CRMF certification requests, `revokeRequest` control) or a Simple PKI Request, verifies the CMS signature and the proof of possession of each request, issues through the regular KMIP `Certify` pipeline (CA rights, algorithm policy, key kill-switch apply) and answers a signed Full PKI Response (or a certificates-only message for a Simple PKI Request). Revocation goes through `Revoke`. Bounded to 32 controls, 16 requests, 8 signers; a refused part is reported in the response status. Off by default: `[cmc] cmc_enabled`, `cmc_ca_uid`.
- New `cosmian_kms_crypto::openssl::cmc` module (PKIData parsing, CRMF/PKCS#10 proof of possession, PKIResponse building).
- EST and SCEP now refuse a disabled CA key when loading their CA material.

## Testing

- Server: requests built and signed with `openssl cms`, responses verified by `openssl cms`; success (PKCS#10, CRMF, Simple), tampered request, failed proof of possession, unauthorised caller, disabled CA key, replay, malformed input, control and request caps, revocation.

## Documentation

- New page "Certificate Management over CMS (RFC 5272)" under PKI Support; `POST /cmc` in the OpenAPI spec; `[cmc]` in the server configuration reference.

---
Closes #1141
