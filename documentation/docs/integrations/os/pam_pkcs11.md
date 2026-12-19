# PAM smart-card login — certificate and private key held by the KMS (pam_pkcs11)

[`pam_pkcs11`](https://github.com/OpenSC/pam_pkcs11) authenticates a Linux login with an X.509 certificate and a private key on a PKCS#11 token, as it does for a smart card. With the Eviden KMS [PKCS#11 provider module](../pkcs11_provider.md) (`libcosmian_pkcs11`) as the token, the KMS holds the user's certificate and private key: `pam_pkcs11` lists the certificate, maps it to a login, and has the KMS sign a random challenge (a KMIP `Sign` operation) that it verifies with the certificate's public key. The key never leaves the KMS, and revoking the certificate or the key in the KMS ends the user's ability to log in.

![PAM login with a certificate and private key held in Eviden KMS](diagrams/pam_pkcs11_overview.svg)

---

## Constraints

Read these before deploying: they describe what the current provider stack supports.

- **Only tagged certificates are exposed as token objects.** `libcosmian_pkcs11` lists the KMS certificates that carry the tag `gnupg-card` (or `disk-encryption`). To use another tag, set `COSMIAN_PKCS11_GNUPG_KEY_TAG=<tag>` in the environment of the PAM application; the variable name comes from the GnuPG smartcard integration.
- **RSA keys only.** `pam_pkcs11` signs its challenge with `CKM_SHA1_RSA_PKCS`; `libcosmian_pkcs11` does not advertise RSA-PSS ([#1584](https://github.com/Cosmian/kms/issues/1584)).
- **One process per PAM transaction.** `libcosmian_pkcs11` does not survive `fork()`: in a forked process the first PKCS#11 call hangs ([#1583](https://github.com/Cosmian/kms/issues/1583)). In the tested setup `pam_pkcs11` loads the module in the process that runs the PAM stack (`pamtester`) and does not fork. A PAM application that forks after the module is loaded and keeps using it would hang [INFERENCE: not tested; `sshd`, `login` and `sudo` were not exercised].
- **The KMS must be reachable at login.** Each login lists the certificates and signs in the KMS; with the KMS down, nobody can log in with the certificate. Keep a second authentication method (for example a password `auth sufficient` line after `pam_pkcs11`) for emergency access.
- **No PIN.** The module advertises a protected authentication path, so `pam_pkcs11` asks no PIN and the login is not a two-factor one: access control is that of the KMS account in `ckms.toml`. The module reads `CKMS_CONF` or `~/.cosmian/ckms.toml` of the user that runs the PAM application (root for `login`, `sshd`).

---

## Prerequisites

- A running Eviden KMS (see the [Quick-start guide](../../quick_start.md)) and `ckms` configured for it.
- `libcosmian_pkcs11.so` for the host's platform.
- `pam_pkcs11`: on Debian and Ubuntu the package `libpam-pkcs11`, and `pamtester` to try it. Tested: libpam-pkcs11 0.6.12 and pamtester 0.1.2 (Debian 12).

---

## Step 1 — Create the key pair and the certificate in the KMS

Do this once per user. Tag the key pair and the certificate `gnupg-card` (see Constraints). The subject is what the mapping file below matches.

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

Without `--issuer-private-key-id` the KMS self-signs with the private key linked to the public key; the host then trusts each certificate individually (Step 2). For a CA-issued certificate, certify a CSR with the CA key instead and trust the CA certificate only.

## Step 2 — Trust directory and mapping

`pam_pkcs11` verifies the certificate chain against the certificates in `ca_dir`, which must be a hashed directory (`openssl rehash`), and maps the certificate subject to a login with a mapping file. The `subject` mapper is strict: a subject that is not in the file maps to nobody.

```bash
install -d /etc/pam_pkcs11/cacerts /etc/pam_pkcs11/crls
cp alice.crt /etc/pam_pkcs11/cacerts/alice.pem
openssl rehash /etc/pam_pkcs11/cacerts

# subject as printed by pam_pkcs11 (X509_NAME_oneline of the certificate) -> login
echo '/CN=alice/O=Example -> alice' >> /etc/pam_pkcs11/subject_mapping
```

## Step 3 — Configure `pam_pkcs11`

```text
# /etc/pam_pkcs11/pam_pkcs11.conf
pam_pkcs11 {
  nullok = false;
  card_only = true;
  wait_for_card = false;
  use_pkcs11_module = cosmian;
  pkcs11_module cosmian {
    module = /usr/lib/libcosmian_pkcs11.so;
    slot_num = 0;
    support_threads = false;
    ca_dir = /etc/pam_pkcs11/cacerts;
    crl_dir = /etc/pam_pkcs11/crls;
    crl_policy = none;
    cert_policy = ca, signature;
  }
  use_mappers = subject;
  mapper_search_path = /usr/lib/x86_64-linux-gnu/pam_pkcs11;
  mapper subject {
    module = internal;
    ignorecase = false;
    mapfile = file:///etc/pam_pkcs11/subject_mapping;
  }
}
```

`cert_policy = ca, signature` requires a valid, trusted, unexpired certificate **and** a signature of the KMS key. `crl_policy = none`: revocation is enforced by the KMS, which stops listing a revoked certificate and refuses to sign with a revoked key. Adjust `mapper_search_path` to your platform's `pam_pkcs11` directory.

## Step 4 — Add the PAM service and try it

```text
# /etc/pam.d/kms-pkcs11-test
auth required pam_pkcs11.so config_file=/etc/pam_pkcs11/pam_pkcs11.conf
```

```bash
CKMS_CONF=/etc/ckms.toml pamtester -v kms-pkcs11-test alice authenticate
# pamtester: successfully authenticated
```

The KMS log shows one `[Sign]` per successful login. For a real service, replace the test file by the `auth` line of your service (`/etc/pam.d/login`, `sshd`, `sudo`, ...) and make `CKMS_CONF` or `~/.cosmian/ckms.toml` available to the user that runs it.

---

## Automated test

```bash
mise run test:pkcs11:pam-pkcs11 --variant non-fips
```

The task needs Docker. It starts a KMS on the host from the `test_data` fixtures, creates six RSA-2048 key pairs and client certificates (`alice`, `bob`, `mallory`, `dave`, `erin`, `frank`) with the helper functions of `.mise/lib/pkcs11_tls.sh`, and builds `libcosmian_pkcs11.so` for Linux in a container (`.mise/scripts/test/pkcs11/pam_pkcs11/Dockerfile`; the first run compiles the workspace into the `kms-strongswan-cache` Docker volume it shares with [the strongSwan test](../network/strongswan.md), later runs are incremental). In that container `pamtester` runs a PAM service whose only module is `pam_pkcs11`. The test asserts that no `PRIVATE KEY` is written to disk and then checks:

|Login|Setup|Expected|
|---|---|---|
|`alice`, `bob`|certificate trusted and mapped|authenticated; the KMS log shows a `Sign`|
|`carol`|no certificate in the KMS|refused|
|`mallory`|certificate trusted, subject not in the mapping file|refused|
|`dave`|certificate mapped, not in `ca_dir`|refused|
|`alice`, clock 60 days ahead (`faketime`)|certificate (30 days) expired|refused|
|`erin`|certificate revoked in the KMS|refused|
|`frank`|private key revoked in the KMS|refused (`Signing failed`)|
|`alice`, KMS stopped|no token content|refused|

`alice` is authenticated again after the revocations, and the test fails if `pamtester` does not run or any refusal turns into a success.
