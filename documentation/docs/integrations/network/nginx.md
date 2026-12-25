# Nginx — TLS private key held by the KMS (PKCS#11)

[nginx](https://nginx.org) can terminate TLS with a private key that lives in Eviden KMS instead of in a file on the web server. nginx talks to the OpenSSL 3 [`pkcs11-provider`](https://github.com/latchset/pkcs11-provider), which loads the Eviden KMS [PKCS#11 provider module](../pkcs11_provider.md) (`libcosmian_pkcs11`). The nginx host holds the server certificate and a file that contains only a `pkcs11:` URI; each TLS signature is a KMIP `Sign` operation answered by the KMS.

![nginx terminates TLS with a private key held in Eviden KMS](diagrams/nginx_overview.svg)

---

## Constraints

Read these before deploying: they describe what the current provider stack supports.

- **Single-process nginx (`master_process off`).** `libcosmian_pkcs11` does not survive `fork()`: in a forked nginx worker the first PKCS#11 call hangs ([#1583](https://github.com/Cosmian/kms/issues/1583)). The default master/worker model is therefore not usable yet.

---

## Prerequisites

- A running Eviden KMS (see the [Quick-start guide](../../quick_start.md)) and `ckms` configured for it.
- `libcosmian_pkcs11.so` (Linux) or `libcosmian_pkcs11.dylib` (macOS).
- nginx built with OpenSSL 3 and `pkcs11-provider` built against the same OpenSSL 3 major version. Tested: nginx 1.26.2, `pkcs11-provider` 0.5, nixpkgs 24.11, macOS arm64.

---

## Step 1 — Create the key pair and the certificate in the KMS

```bash
ckms rsa keys create --size_in_bits 2048 --tag nginx-tls
# prints the private and public key unique identifiers: <private-key-id>, <public-key-id>

cat > nginx-tls.ext <<'EOF'
[ v3_ca ]
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
EOF

ckms certificates certify \
  --public-key-id-to-certify <public-key-id> \
  --subject-name "CN=localhost,O=Cosmian" \
  --days 30 \
  --certificate-extensions nginx-tls.ext \
  --tag nginx-tls
# prints the certificate unique identifier: <certificate-id>

ckms certificates export --certificate-id <certificate-id> --format pem nginx-tls.crt
```

Replace `localhost` and the `subjectAltName` entries with the name clients use. Without `--issuer-private-key-id` the KMS self-signs with the private key linked to the public key. For a CA-issued certificate, certify a CSR instead and export the issued certificate the same way.

TLS 1.2 and TLS 1.3 both work. In TLS 1.3, the RSA key signs with RSA-PSS through `CKM_SHA256_RSA_PKCS_PSS`.

### EC P-256 key

An EC P-256 key works the same way. Create it with:

```bash
ckms ec keys create --curve nist-p256 --tag nginx-tls
```

and certify its public key with `keyUsage=digitalSignature` in `nginx-tls.ext` (an EC certificate must not allow `keyEncipherment`). TLS 1.2 and TLS 1.3 both work; nginx signs its handshakes with ECDSA (`ecdsa_secp256r1_sha256` in TLS 1.3). `pkcs11-provider` hashes the handshake data and the KMS signs the digest (`CKM_ECDSA`). It can load the key because `libcosmian_pkcs11` serves `CKA_EC_POINT` on EC private keys (see [EC private key attributes](../pkcs11_provider.md#ec-private-key-attributes)).

## Step 2 — Wrap the key URI in a PEM file

`pkcs11-provider` decodes a PEM file labelled `PKCS#11 PROVIDER URI` as a private key. Its payload is the DER encoding of `SEQUENCE { VisibleString "PKCS#11 Provider URI v1.0", UTF8String <uri> }`. The URI selects the KMS private key by its identifier (`CKA_ID`):

```bash
cat > nginx-tls.asn1 <<'EOF'
asn1=SEQUENCE:uri
[uri]
desc=VISIBLESTRING:"PKCS#11 Provider URI v1.0"
uri=UTF8:pkcs11:id=<private-key-id>;type=private
EOF
openssl asn1parse -genconf nginx-tls.asn1 -noout -out nginx-tls.der
{
  echo "-----BEGIN PKCS#11 PROVIDER URI-----"
  openssl base64 -in nginx-tls.der
  echo "-----END PKCS#11 PROVIDER URI-----"
} > nginx-tls.key.pem
```

The description is quoted because `#` starts a comment in OpenSSL configuration syntax. The file contains no key material and needs no special permissions.

## Step 3 — Load `pkcs11-provider` in nginx's OpenSSL

Create an OpenSSL 3 configuration and give it to the nginx process only (do not export `OPENSSL_CONF` system-wide):

```ini
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect

[provider_sect]
default = default_sect
pkcs11 = pkcs11_sect

[default_sect]
activate = 1

[pkcs11_sect]
module = /path/to/ossl-modules/pkcs11.so
pkcs11-module-path = /path/to/libcosmian_pkcs11.so
pkcs11-module-quirks = no-operation-state
activate = 1
```

`module` is the `pkcs11-provider` OpenSSL module (`pkcs11.dylib` on macOS); `pkcs11-module-path` is the Eviden KMS PKCS#11 library. The library reads the KMS URL and credentials from the `ckms` configuration: set `CKMS_CONF` in nginx's environment if it is not `~/.cosmian/ckms.toml`.

`pkcs11-module-quirks = no-operation-state` is required: `libcosmian_pkcs11` does not implement `C_GetOperationState`, and without the quirk `pkcs11-provider` 0.5 calls it whenever OpenSSL duplicates a signing context (every TLS 1.2 key exchange). The failed call leaves an error on the OpenSSL error queue, so nginx treats the pending handshake as failed and closes the connection (`SSL_do_handshake() failed ... Error returned by C_GetOperationState` in the nginx error log).

Do not name an environment variable `PKCS11_PROVIDER_MODULE`: `pkcs11-provider` reads it and overrides `pkcs11-module-path` with its value.

## Step 4 — Configure and start nginx

```nginx
daemon off;
master_process off;   # see Constraints
events {}
http {
  server {
    listen 127.0.0.1:8443 ssl;
    ssl_certificate     /etc/nginx/tls/nginx-tls.crt;
    ssl_certificate_key /etc/nginx/tls/nginx-tls.key.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;
    location / { return 200 "hello\n"; }
  }
}
```

```bash
OPENSSL_CONF=/etc/nginx/tls/openssl-pkcs11.cnf nginx -c /etc/nginx/nginx.conf
curl --cacert nginx-tls.crt https://localhost:8443/
# negotiated version and server signature: TLSv1.3 and RSA-PSS (rsa_pss_rsae_sha256 on OpenSSL 3.5+),
# or ECDSA (ecdsa_secp256r1_sha256 on OpenSSL 3.5+) for an EC P-256 key
openssl s_client -connect localhost:8443 -CAfile nginx-tls.crt -tls1_3 </dev/null | grep -E "^New|Peer signature type"
```

Each new handshake adds a `[Sign]` operation to the KMS log.

---

## Automated test

```bash
mise run test:pkcs11:nginx --variant non-fips
```

The task runs inside the nix shell (`WITH_NGINX=1` adds nginx, curl and `pkcs11-provider`). It starts a KMS from the `test_data` fixtures, runs the steps above with the helper functions of `.mise/lib/pkcs11_tls.sh` for an RSA-2048 key and an EC P-256 key (one nginx port each), and asserts that no `PRIVATE KEY` is written to disk, that `curl` and `openssl s_client` complete verified handshakes (RSA: TLS 1.2, with `openssl s_client` restricted to RSA PKCS#1 v1.5, and TLS 1.3 with RSA-PSS; EC: TLS 1.2 and TLS 1.3 with ECDSA P-256), that `pkcs11-provider` never falls back to its own hashing for RSA, that the KMS logged new `Sign` operations, and that new TLS 1.2 and TLS 1.3 handshakes fail on both ports once the KMS is stopped. See the [test task reference](https://github.com/Cosmian/kms/blob/develop/.mise/tasks/test/README.md).
