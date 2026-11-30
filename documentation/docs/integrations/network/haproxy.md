# HAProxy — TLS private key held by the KMS (PKCS#11)

[HAProxy](https://www.haproxy.org) can terminate TLS with a private key that lives in Eviden KMS instead of in a file on the load balancer. HAProxy talks to the OpenSSL 3 [`pkcs11-provider`](https://github.com/latchset/pkcs11-provider), which loads the Eviden KMS [PKCS#11 provider module](../pkcs11_provider.md) (`libcosmian_pkcs11`). The HAProxy host holds the server certificate and a PEM block that contains only a `pkcs11:` URI; each TLS signature is a KMIP `Sign` operation answered by the KMS.

![HAProxy terminates TLS with a private key held in Eviden KMS](diagrams/haproxy_overview.svg)

---

## Constraints

Read these before deploying: they describe what the current provider stack supports.

- **TLS 1.2 with RSA PKCS#1 v1.5 signatures only.** `libcosmian_pkcs11` does not advertise `CKM_SHA256_RSA_PKCS_PSS`, and `pkcs11-provider` 0.5 fails its RSA-PSS fallback, so the TLS 1.3 handshake (RSA-PSS only) does not complete with an RSA key ([#1584](https://github.com/Cosmian/kms/issues/1584)). Use `ssl-min-ver TLSv1.2`, `ssl-max-ver TLSv1.2` and `sigalgs RSA+SHA256` on the `bind` line.
- **Single-process HAProxy.** `libcosmian_pkcs11` does not survive `fork()`: in a forked process the first PKCS#11 call hangs ([#1583](https://github.com/Cosmian/kms/issues/1583)). Start HAProxy in the foreground **without `-W`** (master-worker mode forks a worker) and **without `-D`** (daemon mode forks), and do not put `master-worker` or `daemon` in the `global` section. HAProxy then runs as one process and serves connections from its threads (`nbthread`). Master-worker mode, seamless reloads (`-sf`) and daemon mode are expected to hang the same way [INFERENCE: not tested]; restart the process instead of reloading it.

---

## Prerequisites

- A running Eviden KMS (see the [Quick-start guide](../../quick_start.md)) and `ckms` configured for it.
- `libcosmian_pkcs11.so` (Linux) or `libcosmian_pkcs11.dylib` (macOS).
- HAProxy built with OpenSSL 3 and `pkcs11-provider` built against the same OpenSSL 3 major version. Tested: HAProxy 3.0.5 and `pkcs11-provider` 0.5, macOS arm64 and Linux (nixpkgs). On Linux, link HAProxy with the distribution's OpenSSL, not with quictls: quictls installs `libssl.so.81.3`, so `libcosmian_pkcs11.so` would pull in a second, incompatible `libssl.so.3` and `dlopen` fails with ``version `OPENSSL_3.4.0' not found``.

---

## Step 1 — Create the key pair and the certificate in the KMS

```bash
ckms rsa keys create --size_in_bits 2048 --tag haproxy-tls
# prints the private and public key unique identifiers: <private-key-id>, <public-key-id>

cat > haproxy-tls.ext <<'EOF'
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
  --certificate-extensions haproxy-tls.ext \
  --tag haproxy-tls
# prints the certificate unique identifier: <certificate-id>

ckms certificates export --certificate-id <certificate-id> --format pem haproxy-tls.crt
```

Replace `localhost` and the `subjectAltName` entries with the name clients use. Without `--issuer-private-key-id` the KMS self-signs with the private key linked to the public key. For a CA-issued certificate, certify a CSR instead and export the issued certificate the same way.

## Step 2 — Wrap the key URI in a PEM block

`pkcs11-provider` decodes a PEM file labelled `PKCS#11 PROVIDER URI` as a private key. Its payload is the DER encoding of `SEQUENCE { VisibleString "PKCS#11 Provider URI v1.0", UTF8String <uri> }`. The URI selects the KMS private key by its identifier (`CKA_ID`):

```bash
cat > haproxy-tls.asn1 <<'EOF'
asn1=SEQUENCE:uri
[uri]
desc=VISIBLESTRING:"PKCS#11 Provider URI v1.0"
uri=UTF8:pkcs11:id=<private-key-id>;type=private
EOF
openssl asn1parse -genconf haproxy-tls.asn1 -noout -out haproxy-tls.der
{
  echo "-----BEGIN PKCS#11 PROVIDER URI-----"
  openssl base64 -in haproxy-tls.der
  echo "-----END PKCS#11 PROVIDER URI-----"
} > haproxy-tls.key.pem
```

The description is quoted because `#` starts a comment in OpenSSL configuration syntax. The file contains no key material and needs no special permissions.

## Step 3 — Load `pkcs11-provider` in HAProxy's OpenSSL

Create an OpenSSL 3 configuration and give it to the HAProxy process only (do not export `OPENSSL_CONF` system-wide):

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
activate = 1
```

`module` is the `pkcs11-provider` OpenSSL module (`pkcs11.dylib` on macOS); `pkcs11-module-path` is the Eviden KMS PKCS#11 library. The library reads the KMS URL and credentials from the `ckms` configuration: set `CKMS_CONF` in HAProxy's environment if it is not `~/.cosmian/ckms.toml`.

Do not name an environment variable `PKCS11_PROVIDER_MODULE`: `pkcs11-provider` reads it and overrides `pkcs11-module-path` with its value.

## Step 4 — Configure and start HAProxy

HAProxy reads the certificate and the key from one `crt` file: concatenate the certificate and the URI block (the result holds no key material).

```bash
cat haproxy-tls.crt haproxy-tls.key.pem > /etc/haproxy/tls/haproxy-tls.pem
```

```text
# haproxy.cfg
global
    nbthread 2

defaults
    mode http
    timeout connect 5s
    timeout client  30s
    timeout server  30s

frontend https
    bind 127.0.0.1:8443 ssl crt /etc/haproxy/tls/haproxy-tls.pem ssl-min-ver TLSv1.2 ssl-max-ver TLSv1.2 sigalgs RSA+SHA256
    default_backend app

backend app
    server s1 127.0.0.1:8080
```

```bash
# foreground, no -W, no -D: a single process (see Constraints)
OPENSSL_CONF=/etc/haproxy/tls/openssl-pkcs11.cnf haproxy -f /etc/haproxy/haproxy.cfg
curl --cacert haproxy-tls.crt https://localhost:8443/
```

Under systemd, use `Type=simple` with `ExecStart=/usr/sbin/haproxy -f /etc/haproxy/haproxy.cfg` (the unit shipped by distributions uses `-Ws`: change it) and set `OPENSSL_CONF` and `CKMS_CONF` with `Environment=`. Each new handshake adds a `[Sign]` operation to the KMS log.

---

## Automated test

```bash
mise run test:pkcs11:haproxy --variant non-fips
```

The task runs inside the nix shell (`WITH_HAPROXY=1` adds HAProxy (built with OpenSSL, not quictls), curl and `pkcs11-provider`). It starts a KMS from the `test_data` fixtures and a local HTTP backend, runs the steps above with the helper functions of `.mise/lib/pkcs11_tls.sh`, and asserts that no `PRIVATE KEY` is written to disk, that HAProxy has no child process, that `curl` completes a verified handshake through HAProxy, that the KMS logged a new `Sign` operation, and that a new handshake fails once the KMS is stopped. See the [test task reference](https://github.com/Cosmian/kms/blob/develop/.mise/tasks/test/README.md).
