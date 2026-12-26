## Features

### Server
- CMC (Certificate Management over CMS, RFC 5272) endpoint ([#1141](https://github.com/Cosmian/kms/issues/1141)): `POST /cmc` (`application/pkcs7-mime`, RFC 5273 HTTP binding) takes a CMS `SignedData` carrying a Full PKI Request (PKCS#10 or CRMF certification requests, `revokeRequest` controls, all looked up in one search of the CA's certificates) or a Simple PKI Request, also accepted as a bare PKCS#10 request (`application/pkcs10`), verifies the CMS signature and the proof of possession of each request, issues through the regular KMIP `Certify` pipeline (CA rights, algorithm policy, key kill-switch apply) and answers a signed Full PKI Response (or a certificates-only message for a Simple PKI Request). Revocation goes through `Revoke`. Bounded to 32 controls, 16 requests, 8 signers; a refused part is reported in the response status. A message whose signature does not verify gets HTTP 400, not the `badMessageCheck` response of RFC 5272 §3.2.1.3.4 (documented deviation). Off by default: `[cmc] cmc_enabled`, `cmc_ca_uid`, `cmc_template`. Every request goes through the `cmc_template` certificate template (like EST/SCEP): a PKCS#10 request cannot obtain a CA certificate or an extension the template does not allow, key and subject are checked for CRMF too, and issued certificates carry the enrolled-certificate policy. A CRMF key whose `Certify` is refused is deleted again; a CRMF proof of possession whose signature algorithm does not match the key fails with `badAlg`.
- New `cosmian_kms_crypto::openssl::cmc` module (PKIData parsing, CRMF/PKCS#10 proof of possession, PKIResponse building).

## Testing

- Server: requests built and signed with `openssl cms`, responses verified by `openssl cms`; template enforcement (CA, keyCertSign and disallowed extensions refused, CRMF subject checked, no key left after a refused `Certify`); success (PKCS#10, CRMF, Simple, bare PKCS#10), several revocations in one message, tampered request, failed proof of possession, unauthorised caller, disabled CA key, replay, malformed input, control and request caps, revocation.

## Documentation

- New page "Certificate Management over CMS (RFC 5272)" under PKI Support; `POST /cmc` in the OpenAPI spec; `[cmc]` in the server configuration reference.

---
Closes #1141
