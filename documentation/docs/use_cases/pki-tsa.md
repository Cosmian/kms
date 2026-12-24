# Timestamping Authority (RFC 3161)

The KMS can act as an RFC 3161 **Time-Stamping Authority** (TSA). A client sends the hash of a
document, a code artefact or an audit record and receives a *time-stamp token*: a CMS
`SignedData` signed with a KMS-held key that proves the hash existed at the stated time. Time-stamps
are needed for qualified electronic signatures (CAdES-T, PAdES-T, XAdES-T), Authenticode and JAR
code signing, and tamper-evident audit evidence.

The endpoint implements [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161) with the ESS signing
certificate identifier of [RFC 5816](https://www.rfc-editor.org/rfc/rfc5816).

![Eviden KMS as an RFC 3161 Timestamping Authority](diagrams/pki-tsa_overview.svg)

## Protocol

`POST /tsp` carries a DER `TimeStampReq` and returns a DER `TimeStampResp`
([RFC 3161], Section 3.4, "Time-Stamp Protocol via HTTP"):

```text
POST /tsp
Content-Type: application/timestamp-query        <- DER TimeStampReq

200 OK
Content-Type: application/timestamp-reply        -> DER TimeStampResp
```

![Time-stamp request handled by the Eviden KMS TSA](diagrams/pki-tsa_request-flow.svg)

- The endpoint is served on the main KMS listener and answers `404` until `tsp_enabled = true`.
- Callers authenticate like for any other KMS request, and need the **`sign`** right on the TSA
  private key (grant it with `ckms access-rights grant`).
- Accepted hash algorithms: SHA-256, SHA-384 and SHA-512. **SHA-1 is refused**.
- A request that is malformed, uses another hash algorithm or names another policy is answered
  with HTTP `200` and a `TimeStampResp` whose status is `rejection`, so the client can read the
  failure. Other errors use HTTP statuses: `401` (authentication, or role not permitted), `413`
  (body over 64 KiB), `415` (content type is not `application/timestamp-query`) and `422` (no
  `sign` right on the TSA key, or the TSA key or certificate is not usable).
- The token echoes the request nonce, carries the configured policy OID, an `accuracy` of
  `tsp_accuracy_seconds`, the TSA name (`tsp_include_tsa_name`), and the TSA certificate when the
  request sets `certReq`.
- The serial number is unique per token: 8 octets of nanoseconds since the Unix epoch, strictly
  increasing within an instance, followed by 8 random octets so that several KMS instances
  sharing one TSA key never issue the same serial. It is not a gap-free counter.
- The signing key must be an **RSA or elliptic-curve** key held by the KMS (not in an HSM):
  OpenSSL's time-stamp signer does not sign with ML-DSA or SLH-DSA keys, which are refused.

## Configuration

```toml
[tsp]
tsp_enabled          = true
tsp_signing_key_uid  = "tsa-cert"
tsp_policy_oid       = "1.3.6.1.4.1.99999.1"   # an OID of an arc you own
tsp_accuracy_seconds = 1
tsp_include_tsa_name = true
```

Equivalent CLI flags: `--tsp-enabled`, `--tsp-signing-key-uid`, `--tsp-policy-oid`,
`--tsp-accuracy-seconds`, `--tsp-include-tsa-name`. See the
[server configuration file](../configuration/server_configuration_file.md) for the full list.

`tsp_signing_key_uid` is the UID of the TSA certificate, or of its private key. The certificate
must carry an extended key usage whose only purpose is `timeStamping`, marked **critical**
([RFC 3161], Section 2.3, "Identification of the TSA"), and match the private key. It must not be a CA certificate
(`cA`, `keyCertSign` and `cRLSign` are refused). The KMS checks this on every request and
refuses a certificate that does not comply.

## Provision a TSA key

Create a key pair and a self-signed certificate with the required extension. Save the
extensions as `tsa_ext.cnf`:

```text
[v3_ca]
extendedKeyUsage = critical, timeStamping
basicConstraints = critical, CA:FALSE
```

```bash
ckms certificates certify --generate-key-pair --algorithm rsa3072 \
  --subject-name "C=FR, O=Example, CN=Example TSA" \
  --certificate-extensions tsa_ext.cnf --certificate-id tsa-cert
```

To issue the TSA certificate from your own CA, pass `--issuer-certificate-id` as well. Export the
certificate (or its CA chain) for the verifiers:

```bash
ckms certificates export --certificate-id tsa-cert --format pem tsa.pem
```

## Time-stamp a file with `ckms`

```bash
# Request a time-stamp (only the SHA-256 of the file is sent)
ckms tsp timestamp --data-file myapp.jar --out myapp.jar.tsr

# Verify it against the TSA certificate (or its CA)
ckms tsp verify --data-file myapp.jar --tsr myapp.jar.tsr --ca-cert tsa.pem
```

`ckms tsp verify` checks the response status, that the token covers the file, its signature and
the TSA certificate chain **as of the time-stamp's `genTime`**, so a token stays verifiable after
the TSA certificate expires. Revocation is not checked. `ckms tsp timestamp` uses SHA-256 and a
random nonce, and refuses a response that does not answer its request.

## Time-stamp with `openssl`

Any RFC 3161 client works:

```bash
openssl ts -query -data myapp.jar -sha256 -cert -out req.tsq
curl --cacert kms-ca.pem -H "Authorization: Bearer <TOKEN>" \
  -H "Content-Type: application/timestamp-query" \
  --data-binary @req.tsq https://kms.example.com:9998/tsp -o resp.tsr
openssl ts -reply -in resp.tsr -text
openssl ts -verify -in resp.tsr -queryfile req.tsq -CAfile tsa.pem
```

The Web UI offers the same request under **Certificates > Timestamp**: it hashes the file in the
browser, sends only the digest and downloads the `.tsr`. The page checks that the reply echoes the
imprint and nonce but does not verify the signature: verify the `.tsr` with `ckms tsp verify` or
`openssl ts -verify`.

## Security notes

- Use a key and certificate dedicated to time-stamping, never a CA or TLS key. RFC 3161 requires a
  key used exclusively for time-stamps: while `tsp_enabled` is true, the KMS refuses KMIP `Sign`
  and `Decrypt` (the RSA private-key operation is a signature over chosen bytes), unwrapping,
  JOSE, SSH CA and certificate-signing-request use of the TSA private key, whatever rights the
  caller holds. For the same reason the private key never leaves the KMS: `Get` and `Export` of it
  (plain, wrapped, or inside a PKCS#12 export of the certificate) are refused, and so is a PKCS#7
  export of the certificate, which is signed with the key. ECDH `DeriveKey` only accepts X25519
  keys, never the RSA or EC key of a TSA. The TSA certificate and the public key stay exportable.
- The TSA certificate must not be a CA certificate: the KMS refuses `basicConstraints` `cA`,
  `keyCertSign` and `cRLSign` on it. `Certify`/`ReCertify` and CRL signing with the TSA key as
  issuer remain allowed, because a self-signed TSA certificate is renewed that way; they never
  reveal the key, and a non-CA TSA certificate cannot vouch for other certificates. Grant no
  right on the TSA key to anyone but its operator, and never configure it as the key of another
  service (EST/SCEP, OCSP, SPIRE or SSH CA).
- Setting `tsp_signing_key_uid` to the private key UID (not the certificate UID) makes the
  reservation independent of the links between the key and its certificate, which an owner can
  edit. Find it with `ckms locate --object-type PrivateKey --certificate-id tsa-cert`.
- The TSA stops issuing tokens when its certificate is revoked, deactivated or disabled, and when
  its private key is disabled (RFC 3161 §4).
- The time in a token is the KMS host clock. Keep the host synchronized to a trusted source and
  set `tsp_accuracy_seconds` to what that source guarantees.
- Restrict the `sign` right on the TSA key to the users or service accounts that may obtain
  time-stamps: every authorized caller can have any hash time-stamped.

[RFC 3161]: https://www.rfc-editor.org/rfc/rfc3161
