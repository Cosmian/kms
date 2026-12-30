# Certificate Management over CMS (RFC 5272)

The KMS answers **CMC** ([RFC 5272]) certificate requests: a client sends a CMS `SignedData` that
carries one or more certification requests, and receives a CMS `SignedData` carrying the issued
certificates and the status of each request. CMC is the enrolment protocol behind PIV (FIPS 201)
card issuance, Microsoft ADCS auto-enrolment and several TPM attestation flows.

Certificates are issued by the regular KMIP `Certify` pipeline: the CA access rights, the
algorithm policy and the key kill-switch apply exactly as for a direct `Certify`. Every
certification request is first checked against a
[certificate template](pki-enrollment.md#certificate-templates)
(`cmc_template`), so a request cannot obtain a CA certificate or an extension the template does
not allow.

![Eviden KMS CMC (RFC 5272) certificate management](diagrams/pki-cmc_overview.svg)

## Protocol

`POST /cmc` carries a DER CMS message, or a bare DER PKCS#10 request, and returns a DER CMS
message ([RFC 5273], Section 4, "HTTP/HTTPS-Based Protocol", and Section 3, Table 1, for the
media types):

```text
POST /cmc
Content-Type: application/pkcs7-mime; smime-type=CMC-request     <- DER SignedData
          or: application/pkcs10                                 <- DER PKCS#10 request

200 OK
Content-Type: application/pkcs7-mime; smime-type=CMC-response    -> DER SignedData (PKIResponse)
```

![CMC request handled by the Eviden KMS](diagrams/pki-cmc_request-flow.svg)

- The endpoint is on the main KMS listener and answers `404` until `cmc_enabled = true`.
- Callers authenticate like for any other KMS request. The identity of the requester is the
  authenticated KMS user, not the signer certificate of the CMS message, which only proves
  possession of the key that signed it.
- The caller needs the **`certify`** right on the CA certificate (`cmc_ca_uid`) and on its
  private key, and the **`create`** right when `crypto_officer_users` is set. Issued certificates
  belong to the caller. A caller without the right on the CA learns nothing about its request.

## Configuration

```toml
[cmc]
cmc_enabled = true
cmc_ca_uid = "<CA certificate id>"
cmc_template = "cmc"

[templates.cmc]
allow_any_identity = true   # or subject_cn_regex = "..."
allowed_ekus = ["clientAuth"]
```

The CA certificate must have its private key linked to it and held by the KMS (not an HSM key).
It signs every certificate issued through CMC and every response: when the CA certificate
has a `keyUsage` extension, it must include `digitalSignature` (as well as `keyCertSign`), or
Full PKI Responses are signed with a key the certificate does not allow to sign them. The same keys exist as
`--cmc-enabled`, `--cmc-ca-uid` and `--cmc-template`; see
[server configuration](../configuration/server_configuration_file.md).

`cmc_template` is required and names a `[templates.<name>]` section, the same
[certificate templates](pki-enrollment.md#certificate-templates) as EST and SCEP:

- A PKCS#10 request may only request `keyUsage` (without `keyCertSign` or `cRLSign`),
  `subjectAltName`, `extendedKeyUsage` and `basicConstraints` `CA:FALSE`, within the template
  patterns. Anything else fails the request (`failed`, `badRequest`).
- The key (RSA or EC only) and the subject must match the template, for PKCS#10 and CRMF
  requests alike; the SANs of a PKCS#10 request too (a CRMF request carries none).
- The template sets the validity, adds its EKUs when the request asks for none, and stamps the
  enrolled-certificate policy (`1.3.6.1.4.1.16376.9.2.1`): a certificate issued through CMC is
  never accepted as a KMS user, whatever its CN.

## What is supported

| Request | Handling |
|---|---|
| Simple PKI Request (a PKCS#10 `CertificationRequest`, RFC 5272 §3.1), sent bare (`application/pkcs10`) or wrapped in a `SignedData` of content type `id-data` | self-signature checked, certified; answered with a certificates-only message (`smime-type=certs-only`) |
| Full PKI Request, PKCS#10 request (`TaggedCertificationRequest`, §3.2.1.2.1) | self-signature checked, certified |
| Full PKI Request, CRMF `CertReqMsg` (§3.2.1.2.2, [RFC 4211]) | signature proof of possession checked, the key is registered for the caller and certified under the requested subject; the key is deleted again if `Certify` refuses it |
| `revokeRequest` control (§6.11) | revokes a certificate issued by the CA, if the caller may revoke it |
| `transactionId`, `senderNonce` controls (§6.6) | echoed in the response (`recipientNonce` set to the request nonce, a fresh `senderNonce`) |

A **Full PKI Response** carries, for each request, a `statusInfoV2` control (`success`, `failed`
with a `CMCFailInfo`, or `noSupport` for an externally defined request), the issued certificates
and the CA certificate chain. Everything else is refused as a whole.

Limits and refusals:

- A request part that is refused (failed proof of possession, certificate for a subject or
  extension the server does not support, certificate not issued by the CA, caller not allowed)
  is reported in the response with HTTP `200` and a failure status: `badRequest`,
  `popFailed`, `popRequired`, `badIdentity`, `badAlg`, `badCertId`, `unsupportedExt` or
  `internalCAError`. Nothing is issued for a refused part.
- A `revokeRequest` with CRL reason `certificateHold` (6) or `removeFromCRL` (8) is refused
  (`failed`, `badRequest`): revocation is permanent.
- A CRMF request may only carry a subject name made of CN, O, OU, C, ST, L and e-mail, once
  each. A CRMF template with extensions is refused (`unsupportedExt`): the `cmc_template` decides
  them instead. Key-encipherment and key-agreement proofs of possession (RFC 4211 §4.2, §4.3)
  are refused: the requester must sign, with an RSA (`sha*WithRSAEncryption`) or ECDSA
  (`ecdsa-with-SHA*`) algorithm that matches the key, or the request fails with `badAlg`.
- An unknown control, a control repeated where only one is allowed, or a `transactionId` or
  `senderNonce` that is not an `INTEGER` / `OCTET STRING` of at most 64 bytes (DER), fails the
  whole request (`failed`, `badRequest`).
- An externally defined certification request (`orm`) is answered `noSupport`, and no other
  certification request of the `PKIData` is processed (RFC 5272 §3.2.1).
- A message that cannot be read, whose signature does not verify, whose `PKIData` is malformed,
  whose bare PKCS#10 body is not one DER `SEQUENCE`, or that has an indefinite length answers
  `400`. A PKCS#10 request that is one DER `SEQUENCE` but not a valid request, bare or wrapped,
  gets a failure response (`badRequest`) instead. The request is limited to 64 KiB, to 32
  controls, 16 certification requests and 8 signers, and body part identifiers must be unique and
  not 0.
- **Deviation from RFC 5272:** Section 3.2.1.3.4 asks the server to answer a message whose
  signature does not verify with a Full PKI Response carrying `badMessageCheck`. The KMS answers
  HTTP `400` without a CMS body instead, like for any other message it cannot read.
- The signature algorithms and signer keys are checked by the KMIP algorithm policy like for
  [`/v1/cms/verify`](pki-cms.md). The CMS signer certificate chain is **not** validated: the
  signature only binds the request to the key it proves possession of.
- Not supported: encrypted or decrypted proof of possession, `getCert`/`getCRL`,
  `queryPending`/asynchronous issuance, batch (`batchRequests`) controls and `identityProof`.

## Try it with `openssl`

The simplest Simple PKI Request is a bare DER PKCS#10 request:

```bash
openssl req -new -newkey rsa:2048 -nodes -keyout dev.key -subj "/CN=device-1" -outform DER -out dev.p10
curl --cacert kms-ca.pem -H "Authorization: Bearer <TOKEN>" \
  -H "Content-Type: application/pkcs10" \
  --data-binary @dev.p10 https://kms.example.com:9998/cmc -o response.p7m
openssl pkcs7 -inform DER -in response.p7m -print_certs -out issued.pem
```

The same request can be wrapped in a `SignedData` with the `id-data` content type, signed by the
key of the request:

```bash
openssl req -x509 -key dev.key -subj "/CN=device-1" -days 1 -out dev.crt
openssl cms -sign -binary -nodetach -in dev.p10 -inform DER -signer dev.crt -inkey dev.key \
  -outform DER -out request.p7m
curl --cacert kms-ca.pem -H "Authorization: Bearer <TOKEN>" \
  -H "Content-Type: application/pkcs7-mime; smime-type=CMC-request" \
  --data-binary @request.p7m https://kms.example.com:9998/cmc -o response.p7m
openssl pkcs7 -inform DER -in response.p7m -print_certs -out issued.pem
```

A Full PKI Request is the same with `-econtent_type 1.3.6.1.5.5.7.12.2` (`id-cct-PKIData`) and a DER
`PKIData` as input; the response is a `SignedData` of content type `id-cct-PKIResponse`
(`1.3.6.1.5.5.7.12.3`) that `openssl cms -verify -noverify -purpose any` reads.

[RFC 5272]: https://www.rfc-editor.org/rfc/rfc5272
[RFC 5273]: https://www.rfc-editor.org/rfc/rfc5273
[RFC 4211]: https://www.rfc-editor.org/rfc/rfc4211
