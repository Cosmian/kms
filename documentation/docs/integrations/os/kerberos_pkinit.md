# Kerberos PKINIT — user certificate and private key held by the KMS (MIT krb5)

[PKINIT](https://web.mit.edu/kerberos/krb5-latest/doc/admin/pkinit.html) (RFC 4556) lets a Kerberos user get a ticket-granting ticket (TGT) with an X.509 certificate and its private key instead of a password. MIT Kerberos' `kinit` can read that certificate and key from a PKCS#11 token. With the Eviden KMS [PKCS#11 provider module](../pkcs11_provider.md) (`libcosmian_pkcs11`) as the token, the KMS holds the user's certificate and private key: `kinit` lists the certificate, has the KMS sign the authentication request (a KMIP `Sign` operation) and sends it to the KDC. The private key never leaves the KMS, and revoking the certificate or the key in the KMS ends the user's ability to get a ticket.

![kinit gets a TGT with a certificate and private key held in Eviden KMS](diagrams/kerberos_pkinit_overview.svg)

---

## What the KMS protects, and what it does not

|Secret|Held by the KMS?|
|---|---|
|User's PKINIT private key|**Yes**: `kinit` signs through `libcosmian_pkcs11` (KMIP `Sign`); the key is never exported.|
|KDC's PKINIT private key (`pkinit_identity` in `kdc.conf`)|No: a file (or a PKCS#11 token) loaded by the `krb5kdc` daemon. The KDC key is not part of this integration, and the tests do not use the KMS for it.|
|Realm master key (`K/M`) and its stash file (`key_stash_file`)|**No, and it cannot be.** MIT krb5 has no KMIP or PKCS#11 hook for the master key: `kdb5_util create -s` writes the stash file next to the database, and `krb5kdc` reads it at start. Protect it with file permissions, disk encryption and backups policy, or do not stash it and enter the master password when the KDC starts.|
|Principal keys in the KDC database|No: they are encrypted under the master key and stored in the KDC database.|

---

## Constraints

Read these before deploying: they describe what the current provider stack supports.

- **Only tagged certificates are exposed as token objects.** `libcosmian_pkcs11` lists the KMS certificates that carry the tag `gnupg-card` (or `disk-encryption`). To use another tag, set `COSMIAN_PKCS11_GNUPG_KEY_TAG=<tag>` in the environment of `kinit`; the variable name comes from the GnuPG smartcard integration. The module exposes every certificate with that tag, so use one tag per user (the test does) rather than a shared one: selecting among several certificates was not exercised.
- **RSA keys only.** PKINIT signs the AuthPack with RSA PKCS#1 v1.5; `libcosmian_pkcs11` does not advertise RSA-PSS ([#1584](https://github.com/Cosmian/kms/issues/1584)).
- **One process per `kinit`.** `libcosmian_pkcs11` does not survive `fork()`: in a forked process the first PKCS#11 call hangs ([#1583](https://github.com/Cosmian/kms/issues/1583)). `kinit` loads the PKINIT plugin and the module in its own process and does not fork, which is what the test exercises. Other programs that obtain tickets with PKINIT (`sssd`, `k5start`, applications linked with libkrb5) were not exercised.
- **The KMS must be reachable whenever a TGT is requested.** Each `kinit` lists the certificates and signs in the KMS; with the KMS down, nobody can start a PKINIT login. Tickets already issued stay valid until they expire. Keep a second authentication method (a password for emergency principals) if you need one.
- **No PIN.** The module advertises a protected authentication path, so `kinit` asks no PIN and the login is not a two-factor one: access control is that of the KMS account in `ckms.toml`. The module reads `CKMS_CONF` or `~/.cosmian/ckms.toml` of the user that runs `kinit`.
- **Self-signed certificates are trusted individually.** Without `--issuer-private-key-id`, `ckms certificates certify` self-signs with the private key linked to the public key. `kinit` verifies its own certificate against `pkinit_anchors`, and so does the KDC. For a CA-issued certificate, certify a CSR with the CA key and trust the CA certificate only.

---

## Prerequisites

- A running Eviden KMS (see the [Quick-start guide](../../quick_start.md)) and `ckms` configured for it.
- `libcosmian_pkcs11.so` for the platform of the Kerberos client.
- An MIT Kerberos KDC with the PKINIT plugin and a client with `kinit`: on Debian and Ubuntu the packages `krb5-kdc`, `krb5-admin-server`, `krb5-pkinit` and `krb5-user`. Tested: MIT krb5 1.20.1 (Debian 12).
- A KDC certificate (EKU `id-pkinit-KPKdc`, subject alternative name `krbtgt/<REALM>` as a KRB5PrincipalName) as described in the [MIT PKINIT guide](https://web.mit.edu/kerberos/krb5-latest/doc/admin/pkinit.html).

---

## Step 1 — Create the key pair and the certificate in the KMS

Do this once per user. Tag the key pair and the certificate `gnupg-card` (see Constraints). The subject is what the KDC matches below.

```bash
ckms rsa keys create --size_in_bits 2048 --tag gnupg-card
# prints the private and public key unique identifiers: <private-key-id>, <public-key-id>

cat > alice.ext <<'EOF2'
[ v3_ca ]
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth
subjectAltName=email:alice@example.com
EOF2

ckms certificates certify \
  --public-key-id-to-certify <public-key-id> \
  --subject-name "CN=alice,O=Example" \
  --days 365 \
  --certificate-extensions alice.ext \
  --tag gnupg-card
# prints the certificate unique identifier: <certificate-id>

ckms certificates export --certificate-id <certificate-id> --format pem alice.crt
```

## Step 2 — Configure the KDC

The KDC must trust the user's certificate and authorize it for the principal. In `kdc.conf`, in the realm section:

```text
[realms]
  EXAMPLE.COM = {
    pkinit_identity = FILE:/etc/krb5kdc/kdc.crt,/etc/krb5kdc/kdc.key
    pkinit_anchors = DIR:/etc/krb5kdc/anchors
    pkinit_eku_checking = none
  }
```

- `pkinit_anchors` lists the certificates the KDC trusts to sign client certificates. Put the CA of the KDC certificate there (the KDC verifies its own certificate) and `alice.crt`; make the directory a hashed one with `openssl rehash /etc/krb5kdc/anchors`.
- `pkinit_eku_checking = none` is needed because the certificate above has the generic `clientAuth` EKU, not `id-pkinit-KPClientAuth`.
- The KDC reads the `pkinit_anchors` of its `krb5.conf` too: do not put the client's anchors in the `krb5.conf` of the KDC host, or the KDC trusts what the clients trust.

Authorize the certificate for the principal with the `dbmatch` certauth module, which matches a rule stored on the principal against the certificate subject, and make PKINIT mandatory:

```bash
kadmin.local -q 'addprinc -randkey +requires_preauth alice@EXAMPLE.COM'
kadmin.local -q 'setstr alice@EXAMPLE.COM pkinit_cert_match "<SUBJECT>(^|,)CN=alice(,|$)"'
```

`-randkey` gives the principal a key nobody knows (the KDC needs one to pick an encryption type) and `+requires_preauth` makes the KDC refuse a ticket request that carries no pre-authentication, so a password is never an option. A certificate whose subject does not match the rule is refused with `Client name mismatch` or `Certificate mismatch`. As an alternative to `dbmatch`, a certificate with a `id-pkinit-san` subject alternative name equal to the principal is authorized by the `pkinit` certauth module.

## Step 3 — Configure the client and get a ticket

In the `krb5.conf` of the client, the anchors verify the KDC's certificate and the user's own certificate (a self-signed one must be there too):

```text
[realms]
  EXAMPLE.COM = {
    kdc = kdc.example.com
    pkinit_anchors = DIR:/etc/krb5/anchors
  }
```

```bash
export CKMS_CONF=/etc/ckms.toml
export COSMIAN_PKCS11_GNUPG_KEY_TAG=gnupg-card   # optional with the default tag
kinit -X X509_user_identity=PKCS11:module_name=/usr/lib/libcosmian_pkcs11.so alice@EXAMPLE.COM
klist
# Default principal: alice@EXAMPLE.COM
# ... krbtgt/EXAMPLE.COM@EXAMPLE.COM
```

To make it the default, set `pkinit_identities = PKCS11:module_name=/usr/lib/libcosmian_pkcs11.so` in the `[libdefaults]` section of `krb5.conf`. `KRB5_TRACE=/dev/stderr kinit ...` shows the PKINIT steps; the KMS log shows one `[Sign]` per ticket request.

---

## Automated test

```bash
mise run test:pkcs11:kerberos-pkinit --variant non-fips
```

The task needs Docker. It starts a KMS on the host from the `test_data` fixtures, creates six RSA-2048 key pairs and client certificates (`alice`, `bob`, `mallory`, `dave`, `erin`, `frank`, each tagged with its own name) with the helper functions of `.mise/lib/pkcs11_tls.sh`, and builds `libcosmian_pkcs11.so` for Linux in a container (`.mise/scripts/test/pkcs11/kerberos_pkinit/Dockerfile`; the first run compiles the workspace into the `kms-strongswan-cache` Docker volume it shares with [the strongSwan test](../network/strongswan.md), later runs are incremental). In that container an MIT KDC serves the realm `PKINIT.TEST`. The test asserts that no `PRIVATE KEY` is written to disk and then checks:

|Principal|Setup|Expected|
|---|---|---|
|`alice`, `bob`|certificate trusted by the KDC and mapped to the principal|TGT issued; the KMS log shows a `Sign`|
|`carol`|no certificate in the KMS|refused (`PKINIT client has no configured identity`)|
|`dave`|certificate trusted, not mapped to the principal|refused (`Client name mismatch`)|
|`mallory`|certificate mapped, not in the KDC's anchors|refused; the KDC logs `preauth (pkinit) verify failure`|
|`alice` with `bob`'s certificate|certificate does not match the principal|refused (`Certificate mismatch`)|
|`erin`|certificate revoked in the KMS|refused (the module no longer lists it)|
|`frank`|private key revoked in the KMS|refused (no signature)|
|`alice`, KMS stopped|no token content|refused|

`alice` gets a ticket again after the revocations, and the test fails if `kinit` does not run or any refusal turns into a success. Not covered: an expired certificate, a CA-issued certificate chain, the KDC's own key in the KMS and the master key stash (see the first section).
