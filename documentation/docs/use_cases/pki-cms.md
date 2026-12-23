# CMS signatures and envelopes (RFC 5652)

The KMS creates and checks **Cryptographic Message Syntax** ([RFC 5652]) structures with keys that
never leave it: a `SignedData` signed by a KMS private key, and an `EnvelopedData` that only the
holder of a KMS RSA private key can open. Both are the formats behind S/MIME, `.p7s`/`.p7m` files,
and document or firmware signing, and are interoperable with `openssl cms`.

![Eviden KMS CMS (RFC 5652) signatures and envelopes](diagrams/pki-cms_overview.svg)

## Endpoints

All endpoints take and return JSON on the main KMS listener, authenticate like `/v1/crypto/*`, and
carry binary fields as base64url without padding ([RFC 4648], Section 5). The body is limited to
8 MiB (about 6 MiB of content).

| Endpoint | Request fields | Answer |
|---|---|---|
| `POST /v1/cms/sign` | `signing_key_id`, `data`, `detached` (default `false`), `hash_algorithm` (`SHA-256` default, `SHA-384`, `SHA-512`) | `cms`: DER `SignedData` carrying the certificate linked to the key |
| `POST /v1/cms/verify` | `cms`, `data` (detached signatures only), `ca_certificate_id` | `valid`, `signer_subject`, `signing_time` |
| `POST /v1/cms/envelope` | `recipient_certificate_ids`, `data`, `content_encryption_algorithm` (`AES-256-CBC` default, `AES-192-CBC`, `AES-128-CBC`) | `cms`: DER `EnvelopedData` |
| `POST /v1/cms/open` | `recipient_private_key_id`, `cms` | `data`: the decrypted content |

- **Sign** and **open** are subject to the checks of KMIP `Sign` and `Decrypt`: the caller needs
  the `sign` (respectively `decrypt`) right on the key, the key must be Active (open also accepts
  Deactivated and Compromised keys, like `Decrypt`) and carry the matching usage mask, and the
  algorithm policy and usage limits apply. The signing key must be an RSA or
  elliptic-curve key held by the KMS (not in an HSM) whose certificate is linked to it.
- **Envelope** needs the `get` right on every recipient certificate, which must be Active and
  within its validity period. Only RSA recipients are supported: the content key is wrapped with
  RSAES-OAEP (SHA-256). At most 64 recipients are accepted, and a recipient certificate whose
  `keyUsage` extension is present must allow `keyEncipherment`.
- **Verify** checks every signature, then the signer certificate chain against the trusted CA
  certificate `ca_certificate_id` (a root or an intermediate CA, or the certificate itself for a
  self-signed signer). Revocation is **not** checked, and `signing_time` is claimed by the signer: it is
  not a trusted time-stamp. A signature that does not verify answers `200` with `valid: false`; a
  body that is not a usable `SignedData` answers `400`, with the reason when it is about the input
  (a detached signature sent without its content, too many signers or certificates).
- **Open** answers one uniform `422` for a failed decryption (wrong key, tampered content), and
  `400` for a message that is not a usable `EnvelopedData` or a key whose linked certificate is not
  its own, so the answer does not reveal which step of the decryption failed. The content
  encryption is AES-CBC, which is not authenticated: sign before encrypting when integrity
  matters. Only `EnvelopedData` with the algorithms above and at most 64 recipients is accepted,
  checked before the key is used.
- Every operation goes through the same KMIP algorithm policy as a KMIP `Sign`, `Encrypt` or
  `Decrypt` naming the algorithms: the signature scheme (RSASSA-PKCS#1 v1.5 or PSS, ECDSA) and
  its hash, the key-transport scheme (RSA-OAEP, PKCS#1 v1.5) with its OAEP and MGF1 hashes (also for an RSASSA-PSS signature), and
  the content cipher (AES-CBC, the only one accepted, with its key size checked against
  `aes_key_sizes`) are read from the message being verified
  or opened (the cipher is fixed) as well as chosen when signing or enveloping. The key (type,
  size, curve) is checked for the signing and decryption keys, for every recipient certificate
  of an envelope and for every signer certificate of a verified message. A signature whose
  declared algorithm does not match the signer key type is refused. A refused algorithm
  answers `422`. Without a configured policy no algorithm check is added. The default ANSSI
  policy excludes CBC and PKCS#1 v1.5, so with it envelopes and RSA signatures (which CMS
  creates with PKCS#1 v1.5) are refused and only ECDSA signing works.
- **Open** needs the recipient certificate linked to the private key: it selects the recipient
  of the message, so a key that is not a recipient is always refused. Without it OpenSSL answers
  a failed key transport with a random content key, and the CBC padding is valid about once in
  256 attempts, which would return garbage instead of an error. A key with no linked certificate
  is refused with `400`.
- Identifiers are unique identifiers: tags (`["tag"]`) are refused, as a tag lookup could pick any
  of several objects.

## `ckms cms`

```bash
# Sign (attached) and verify
ckms cms sign --key-id <private-key-id> --in document.pdf --out document.pdf.p7s
ckms cms verify --cms document.pdf.p7s --ca-certificate-id <ca-cert-id>

# Detached signature
ckms cms sign --key-id <private-key-id> --in document.pdf --out document.pdf.p7s --detached
ckms cms verify --cms document.pdf.p7s --in document.pdf --ca-certificate-id <ca-cert-id>

# Encrypt for one or several certificates, and open with the private key
ckms cms envelope --recipient-cert-id <cert-id> --in secret.bin --out secret.p7m
ckms cms open --key-id <private-key-id> --in secret.p7m --out secret.bin
```

The private key needs the `sign` and `decrypt` usages: a key pair created by `ckms certificates
certify --generate-key-pair` gets them with `ckms attributes set --id <key-id> --key-usage sign
--key-usage decrypt`.

## Interoperability with `openssl cms`

A signature made by the KMS is verified with OpenSSL, and the other way round:

```bash
ckms certificates export --certificate-id <ca-cert-id> --format pem ca.pem
ckms cms sign --key-id <private-key-id> --in data.bin --out data.p7s --detached
openssl cms -verify -inform DER -in data.p7s -content data.bin -CAfile ca.pem -purpose any -binary -out /dev/null

# an envelope made with OpenSSL is opened by the KMS (RSA-OAEP with SHA-256)
openssl cms -encrypt -binary -aes-256-cbc -in data.bin -outform DER -out theirs.p7m \
  -recip cert.pem -keyopt rsa_padding_mode:oaep -keyopt rsa_oaep_md:sha256
ckms cms open --key-id <private-key-id> --in theirs.p7m --out data.out
```

An envelope made by the KMS is decrypted with
`openssl cms -decrypt -inform DER -in secret.p7m -inkey key.pem -recip cert.pem`.

## Web UI

**Certificates > CMS** offers the four operations as tabs, with the same hash and content
encryption algorithm choices as `ckms`. Files (up to 6 MiB) are read in the browser and sent to
the KMS; the result is downloaded.

## REST example

```bash
curl --cacert kms-ca.pem -H "Authorization: Bearer <TOKEN>" -H "Content-Type: application/json" \
  -d '{"signing_key_id":"<private-key-id>","data":"'"$(base64 < data.bin | tr '+/' '-_' | tr -d '=\n')"'"}' \
  https://kms.example.com:9998/v1/cms/sign
```

[RFC 5652]: https://www.rfc-editor.org/rfc/rfc5652
[RFC 4648]: https://www.rfc-editor.org/rfc/rfc4648
