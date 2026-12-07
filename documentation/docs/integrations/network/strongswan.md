# strongSwan — IPsec/IKEv2 peer key held by the KMS (PKCS#11)

[strongSwan](https://www.strongswan.org) can authenticate an IKEv2 peer with a private key that lives in Eviden KMS instead of in a file on the gateway. strongSwan's `pkcs11` plugin loads the Eviden KMS [PKCS#11 provider module](../pkcs11_provider.md) (`libcosmian_pkcs11`). The gateway holds the peer certificate and a `swanctl.conf` `token` secret that names the KMS key; each IKE_AUTH signature is a KMIP `Sign` operation answered by the KMS.

![strongSwan peers authenticate IKEv2 with private keys held in Eviden KMS](diagrams/strongswan_overview.svg)

---

## Constraints

Read these before deploying: they describe what the current provider stack supports.

- **RSA PKCS#1 v1.5 signatures only.** `libcosmian_pkcs11` does not advertise RSA-PSS mechanisms ([#1584](https://github.com/Cosmian/kms/issues/1584)), so strongSwan authenticates with `RSA_EMSA_PKCS1_SHA2_256`. Use RSA keys; do not require `rsa/pss-*` in `auth`.
- **One process per daemon.** `libcosmian_pkcs11` does not survive `fork()`: in a forked process the first PKCS#11 call hangs ([#1583](https://github.com/Cosmian/kms/issues/1583)). Run `charon-systemd` (it never forks; this is the daemon of the `strongswan-swanctl` stack) and not the `charon` daemon of `ipsec start` that daemonizes. The `pkcs11` plugin loads the module once, in that process.
- **The KMS must be reachable whenever an IKE SA is created or rekeyed.** Each IKE_AUTH exchange (a new IKE SA, a re-authentication) signs; the KMS is not involved in ESP traffic, so an established SA keeps carrying it while the KMS is down.

---

## Prerequisites

- A running Eviden KMS (see the [Quick-start guide](../../quick_start.md)) and `ckms` configured for it.
- `libcosmian_pkcs11.so` for the gateway's platform.
- strongSwan with the `pkcs11` plugin: on Debian and Ubuntu the packages `charon-systemd`, `strongswan-swanctl` and `libstrongswan-extra-plugins`. Tested: strongSwan 5.9.8 (Debian 12).
- The gateway reads the KMS URL and credentials from the `ckms` configuration: set `CKMS_CONF` in the environment of `charon-systemd` if it is not `~/.cosmian/ckms.toml`.

---

## Step 1 — Create the key pair and the certificate in the KMS

Do this once per peer. The IKE identity (`id` in `swanctl.conf`) must be one of the certificate's subjectAltName entries.

```bash
ckms rsa keys create --size_in_bits 2048 --tag gw-left
# prints the private and public key unique identifiers: <private-key-id>, <public-key-id>

cat > gw-left.ext <<'EOF'
[ v3_ca ]
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=DNS:left.example.com,IP:192.0.2.2
EOF

ckms certificates certify \
  --public-key-id-to-certify <public-key-id> \
  --subject-name "CN=left.example.com,O=Example" \
  --days 365 \
  --certificate-extensions gw-left.ext \
  --tag gw-left
# prints the certificate unique identifier: <certificate-id>

ckms certificates export --certificate-id <certificate-id> --format pem gw-left.crt
```

Without `--issuer-private-key-id` the KMS self-signs with the private key linked to the public key; each peer then pins the other's certificate (below). For a CA-issued certificate, certify a CSR with the CA key instead, put the CA certificate in `/etc/swanctl/x509ca/`, and use `cacerts` in `remote`.

## Step 2 — Declare the PKCS#11 module in `strongswan.conf`

```text
# /etc/strongswan.conf
charon {
    load_modular = yes
    plugins {
        include strongswan.d/charon/*.conf
        pkcs11 {
            modules {
                cosmian {
                    path = /usr/lib/libcosmian_pkcs11.so
                    os_locking = yes
                }
            }
        }
    }
}
```

`os_locking = yes` initializes the module with the operating-system locking primitives (`CKF_OS_LOCKING_OK`); the tested setup uses it [INFERENCE: not tested without it].

## Step 3 — Point the `token` secret at the KMS key in `swanctl.conf`

`handle` is the PKCS#11 `CKA_ID` of the private key in hexadecimal. `libcosmian_pkcs11` uses the KMS unique identifier of the private key, as text, as its `CKA_ID`:

```bash
printf '%s' <private-key-id> | od -An -tx1 | tr -d ' \n'
```

```text
# /etc/swanctl/swanctl.conf
connections {
    ike {
        version = 2
        local_addrs = 192.0.2.2
        remote_addrs = 192.0.2.3
        proposals = aes256-sha256-modp2048
        local {
            auth = pubkey
            certs = gw-left.crt            # /etc/swanctl/x509/gw-left.crt, public data
            id = left.example.com
        }
        remote {
            auth = pubkey
            certs = gw-right.crt           # the peer's certificate, pinned
            id = right.example.com
        }
        children {
            net {
                local_ts = 10.1.0.0/24
                remote_ts = 10.2.0.0/24
                esp_proposals = aes256gcm16-modp2048
            }
        }
    }
}

secrets {
    token_left {
        handle = <hex CKA_ID>
        module = cosmian
    }
}
```

The `certs` file is only the public certificate. `swanctl --load-all` logs `loaded key token_left from token`. The token needs no PIN.

## Step 4 — Start `charon-systemd` and initiate

```bash
# one foreground process, no fork: see Constraints
CKMS_CONF=/etc/ckms.toml /usr/sbin/charon-systemd &
swanctl --load-all
swanctl --initiate --child net
swanctl --list-sas
```

Under systemd, run `charon-systemd` from a service unit (the `charon-systemd` package ships one) and set `Environment=CKMS_CONF=/etc/ckms.toml` in a drop-in. The `swanctl --initiate` log shows `authentication of 'left.example.com' (myself) with RSA_EMSA_PKCS1_SHA2_256 successful`, and the KMS log shows one `[Sign]` per signature.

---

## Automated test

```bash
mise run test:pkcs11:strongswan --variant non-fips
```

Network namespaces are Linux-only and need privileges, so the task needs Docker. It starts a KMS on the host from the `test_data` fixtures, creates two RSA-2048 key pairs and certificates (`left.strongswan.test`, `right.strongswan.test`) with the helper functions of `.mise/lib/pkcs11_tls.sh`, and builds `libcosmian_pkcs11.so` for Linux in a container (`.mise/scripts/test/pkcs11/strongswan/Dockerfile`; the first run compiles the workspace into the `kms-strongswan-cache` Docker volume, later runs are incremental). In that privileged container two `charon-systemd` daemons run, one in each of two network namespaces joined by a bridge; a `socat` relay in the container gives the namespaces access to the host KMS. The test asserts that no `PRIVATE KEY` is written to disk, that no `charon-systemd` process has a child, that the left peer establishes an IKE SA and a CHILD_SA with the right peer (both authenticated with `RSA_EMSA_PKCS1_SHA2_256`), that the KMS logged new `Sign` operations, that pings cross the ESP tunnel, and that a new IKE SA cannot be established once the KMS is stopped. See the [test task reference](https://github.com/Cosmian/kms/blob/develop/.mise/tasks/test/README.md).
