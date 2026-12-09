# stunnel — TLS private key held by the KMS (PKCS#11)

[stunnel](https://www.stunnel.org) wraps any plain TCP service in TLS. It can terminate TLS with a private key that lives in Eviden KMS instead of in a file on the host. stunnel talks to the OpenSSL 3 [`pkcs11-provider`](https://github.com/latchset/pkcs11-provider), which loads the Eviden KMS [PKCS#11 provider module](../pkcs11_provider.md) (`libcosmian_pkcs11`). The stunnel host holds the server certificate and a file that contains only a `pkcs11:` URI; each TLS signature is a KMIP `Sign` operation answered by the KMS.

![stunnel terminates TLS with a private key held in Eviden KMS](diagrams/stunnel_overview.svg)

---

## Constraints

Read these before deploying: they describe what the current provider stack supports.

- **TLS 1.2 with RSA PKCS#1 v1.5 signatures only.** `libcosmian_pkcs11` does not advertise `CKM_SHA256_RSA_PKCS_PSS`, and `pkcs11-provider` 0.5 fails its RSA-PSS fallback, so the TLS 1.3 handshake (RSA-PSS only) does not complete with an RSA key ([#1584](https://github.com/Cosmian/kms/issues/1584)). Set `sslVersion = TLSv1.2` and restrict the signature algorithms as shown in step 3.
- **Thread-model stunnel only.** `libcosmian_pkcs11` does not survive `fork()`: in a forked process the first PKCS#11 call hangs ([#1583](https://github.com/Cosmian/kms/issues/1583)). stunnel built with the pthread model (`stunnel -version` prints `Threading:PTHREAD`, the default on Linux and in nixpkgs) serves every connection from a thread of one process and works. A fork-model build, or `foreground = no` (stunnel daemonizes with a fork), is expected to hang the same way [INFERENCE: not tested].

---

## Prerequisites

- A running Eviden KMS (see the [Quick-start guide](../../quick_start.md)) and `ckms` configured for it.
- `libcosmian_pkcs11.so` (Linux) or `libcosmian_pkcs11.dylib` (macOS).
- stunnel built with OpenSSL 3 and the pthread model, and `pkcs11-provider` built against the same OpenSSL 3 major version. Tested: stunnel 5.73 (OpenSSL 3.3.2, pthread), `pkcs11-provider` 0.5, macOS arm64 (nixpkgs).

---

## Step 1 — Create the key pair and the certificate in the KMS

```bash
ckms rsa keys create --size_in_bits 2048 --tag stunnel-tls
# prints the private and public key unique identifiers: <private-key-id>, <public-key-id>

cat > stunnel-tls.ext <<'EOF'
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
  --certificate-extensions stunnel-tls.ext \
  --tag stunnel-tls
# prints the certificate unique identifier: <certificate-id>

ckms certificates export --certificate-id <certificate-id> --format pem stunnel-tls.crt
```

Replace `localhost` and the `subjectAltName` entries with the name clients use. Without `--issuer-private-key-id` the KMS self-signs with the private key linked to the public key. For a CA-issued certificate, certify a CSR instead and export the issued certificate the same way.

## Step 2 — Wrap the key URI in a PEM file

`pkcs11-provider` decodes a PEM file labelled `PKCS#11 PROVIDER URI` as a private key. Its payload is the DER encoding of `SEQUENCE { VisibleString "PKCS#11 Provider URI v1.0", UTF8String <uri> }`. The URI selects the KMS private key by its identifier (`CKA_ID`):

```bash
cat > stunnel-tls.asn1 <<'EOF'
asn1=SEQUENCE:uri
[uri]
desc=VISIBLESTRING:"PKCS#11 Provider URI v1.0"
uri=UTF8:pkcs11:id=<private-key-id>;type=private
EOF
openssl asn1parse -genconf stunnel-tls.asn1 -noout -out stunnel-tls.der
{
  echo "-----BEGIN PKCS#11 PROVIDER URI-----"
  openssl base64 -in stunnel-tls.der
  echo "-----END PKCS#11 PROVIDER URI-----"
} > stunnel-tls.key.pem
```

The description is quoted because `#` starts a comment in OpenSSL configuration syntax. The file contains no key material and needs no special permissions.

## Step 3 — Load `pkcs11-provider` in stunnel's OpenSSL

Create an OpenSSL 3 configuration and give it to the stunnel process only (do not export `OPENSSL_CONF` system-wide):

```ini
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect
ssl_conf = ssl_sect

[provider_sect]
default = default_sect
pkcs11 = pkcs11_sect

[default_sect]
activate = 1

[pkcs11_sect]
module = /path/to/ossl-modules/pkcs11.so
pkcs11-module-path = /path/to/libcosmian_pkcs11.so
activate = 1

[ssl_sect]
system_default = system_default_sect

[system_default_sect]
SignatureAlgorithms = RSA+SHA256
```

`module` is the `pkcs11-provider` OpenSSL module (`pkcs11.dylib` on macOS); `pkcs11-module-path` is the Eviden KMS PKCS#11 library. The library reads the KMS URL and credentials from the `ckms` configuration: set `CKMS_CONF` in stunnel's environment if it is not `~/.cosmian/ckms.toml`.

The `ssl_sect` part restricts every TLS context of the process to RSA PKCS#1 v1.5 signatures: stunnel 5.73 has no signature-algorithm option, and without it OpenSSL signs with RSA-PSS even in TLS 1.2, which the provider stack cannot do.

Do not name an environment variable `PKCS11_PROVIDER_MODULE`: `pkcs11-provider` reads it and overrides `pkcs11-module-path` with its value.

## Step 4 — Configure and start stunnel

```ini
# stunnel.conf
foreground = yes      ; no daemonizing fork, see Constraints
pid =

[https]
accept      = 127.0.0.1:8443
connect     = 127.0.0.1:8080
cert        = /etc/stunnel/tls/stunnel-tls.crt
key         = /etc/stunnel/tls/stunnel-tls.key.pem
sslVersion  = TLSv1.2
```

```bash
OPENSSL_CONF=/etc/stunnel/tls/openssl-pkcs11.cnf stunnel /etc/stunnel/stunnel.conf
curl --cacert stunnel-tls.crt https://localhost:8443/
```

Under systemd, use `Type=simple` with `foreground = yes` and set `OPENSSL_CONF` and `CKMS_CONF` with `Environment=`. Each new handshake adds a `[Sign]` operation to the KMS log.

---

## Automated test

```bash
mise run test:pkcs11:stunnel --variant non-fips
```

The task runs inside the nix shell (`WITH_STUNNEL=1` adds stunnel, curl and `pkcs11-provider`). It starts a KMS from the `test_data` fixtures and a local HTTP backend, runs the steps above with the helper functions of `.mise/lib/pkcs11_tls.sh`, and asserts that no `PRIVATE KEY` is written to disk, that `curl` completes a verified handshake through stunnel, that the KMS logged a new `Sign` operation, and that a new handshake fails once the KMS is stopped. See the [test task reference](https://github.com/Cosmian/kms/blob/develop/.mise/tasks/test/README.md).
