# Release and commit signing — git, apt and RPM with keys held by the KMS

Signing keys are the crown jewels of a software supply chain: whoever copies the key that signs your Git tags, `apt` repository or RPM packages can publish software in your name. With the Eviden KMS [PKCS#11 provider module](../pkcs11_provider.md) (`libcosmian_pkcs11`) the key stays in the KMS: the signing tools ask the KMS for every signature (a KMIP `Sign` operation), and anything the build machine keeps is a public key or a stub that points at the KMS. Revoking the key in the KMS stops all signing at once.

![git, apt and rpm tooling sign with keys held in Eviden KMS](diagrams/release_signing_overview.svg)

Two paths reach the KMS:

|Artifact|Signature|Path|
|---|---|---|
|Git commit and tag|OpenPGP|`git` → `gpg` → `gpg-agent` → `gnupg-pkcs11-scd` → `libcosmian_pkcs11` → KMS|
|Git commit and tag|SSH (`gpg.format=ssh`, ECDSA P-256)|`git` → `ssh-keygen -Y sign` → `ssh-agent` → `ssh-pkcs11-helper` → `libcosmian_pkcs11` → KMS|
|apt repository (`InRelease`, `Release.gpg`)|OpenPGP|`apt-ftparchive` + `gpg` → same OpenPGP path|
|RPM package|OpenPGP|`rpmsign` → `gpg` → same OpenPGP path|

The GnuPG smartcard page ([GnuPG smartcard](smartcard.md)) describes the OpenPGP path itself; this page uses it for release artifacts.

---

## Constraints

Read these before deploying: they describe what the current provider stack supports.

- **Only tagged objects are exposed.** For OpenPGP, `libcosmian_pkcs11` lists the KMS certificates that carry the tag `gnupg-card`. To use another tag, set `COSMIAN_PKCS11_GNUPG_KEY_TAG=<tag>` in the environment of `gpg-agent`; the module exposes every certificate with that tag, so give each signing identity its own tag (the test does) rather than sharing one. For SSH the module lists the public keys tagged `ssh-auth`.
- **RSA (OpenPGP) and ECDSA (SSH) only.** Signatures are RSA PKCS#1 v1.5 or ECDSA; RSA-PSS is not advertised ([#1584](https://github.com/Cosmian/kms/issues/1584)).
- **No `fork()` after the module is loaded.** `libcosmian_pkcs11` does not survive `fork()`: in a forked process the first PKCS#11 call hangs ([#1583](https://github.com/Cosmian/kms/issues/1583)). `gpg-agent` and `ssh-agent` start `gnupg-pkcs11-scd` and `ssh-pkcs11-helper` with `exec`, which is what the test exercises. Do not load the module inside a program that forks afterwards.
- **The KMS must be reachable for every signature.** With the KMS down, nothing can be signed; signatures already made keep verifying. Plan a break-glass key if you need to release during a KMS outage.
- **No PIN.** The module advertises a protected authentication path, so GnuPG asks no PIN. `ssh-add` refuses an empty PIN and asks for one: any value is accepted (use `SSH_ASKPASS`, as below) unless the module runs in its PIN-as-access-token mode, where the PIN is the bearer token for the KMS. Access control is that of the KMS account in `ckms.toml`; the module reads `CKMS_CONF` or `~/.cosmian/ckms.toml` of the user that runs the agent.
- **`ssh-agent` provider allow-list.** `ssh-agent` only loads PKCS#11 providers from the paths of its `-P` option (default `/usr/lib/*,/usr/local/lib/*` on Debian and Ubuntu): install the library there or pass `-P`.
- **The module must not print to stdout.** `gnupg-pkcs11-scd` and `ssh-pkcs11-helper` speak a protocol on stdout; a banner line printed by the module at load time breaks both. The module writes that banner to stderr since this integration (earlier versions: `gpg-agent` reports `Invalid IPC response` and `ssh-add` `communication with agent failed`).
- **apt and `sqv`.** The test verifies the repository with `apt-get update` (`gpgv`) on Debian 12. `sqv`-based verification (apt 2.7 and later) reads the same OpenPGP signatures but was not exercised.
- **Certificates are self-signed.** The test certificate only carries the public key into the token; OpenPGP does not use the X.509 certificate. Subject and expiry of the certificate are not the OpenPGP user ID or expiry.

---

## Prerequisites

- A running Eviden KMS (see the [Quick-start guide](../../quick_start.md)) and `ckms` configured for it.
- `libcosmian_pkcs11.so` for the platform of the signing machine. The test builds it with the non-FIPS feature (non-FIPS only), like the other PKCS#11 integration tests.
- On Debian and Ubuntu: `gnupg`, `gnupg-pkcs11-scd`, `git`, `openssh-client`, `apt-utils` (for `apt-ftparchive`) and `rpm`. Tested: GnuPG 2.2.40, gnupg-pkcs11-scd 0.10.0, OpenSSH 9.2, git 2.39, rpm 4.18 (Debian 12).

---

## Step 1 — Create the signing key in the KMS

### OpenPGP key (git, apt, RPM)

Create an RSA key pair and a self-signed certificate that carry the tag `gnupg-card`; the certificate lets `gnupg-pkcs11-scd` see the key as a card.

```bash
ckms rsa keys create --size_in_bits 2048 --tag gnupg-card
# prints the private and public key unique identifiers: <private-key-id>, <public-key-id>

ckms certificates certify \
  --public-key-id-to-certify <public-key-id> \
  --subject-name "CN=release,O=Example" \
  --days 365 \
  --tag gnupg-card
```

### SSH key (git)

```bash
ckms ec keys create --curve nist-p256 --tag ssh-auth
```

## Step 2 — Connect GnuPG and create the public key

Tell GnuPG to use `gnupg-pkcs11-scd` as its smartcard daemon and point that daemon at the module (here with the default home `~/.gnupg`):

```bash
cat > ~/.gnupg/gnupg-pkcs11-scd.conf <<'EOF'
providers cosmian
provider-cosmian-library /usr/lib/libcosmian_pkcs11.so
provider-cosmian-allow-protected-auth
EOF
echo "scdaemon-program /usr/bin/gnupg-pkcs11-scd" > ~/.gnupg/gpg-agent.conf
export CKMS_CONF=/etc/ckms.toml
gpgconf --kill gpg-agent
```

Let the agent learn the KMS key, read its key grip and make an OpenPGP key over it. `gpg` asks the agent, and so the KMS, for the self-signature; the private key stays in the KMS:

```bash
gpg --card-status   # the agent learns the card and writes the stub of the KMS key
grip=$(gpg-connect-agent "SCD LEARN --force" /bye | awk '/^S KEYPAIRINFO/ { print $3; exit }')
gpg --batch --generate-key <<EOF
%no-protection
Key-Type: RSA
Key-Grip: ${grip}
Key-Usage: sign
Name-Real: Release Signer
Name-Email: release@example.com
Expire-Date: 0
%commit
EOF
gpg --list-secret-keys --with-keygrip release@example.com
# sec>  rsa2048 ... [SC]    (the ">" marks a key on a card)
gpg --armor --export release@example.com > release.asc   # publish this file
```

`~/.gnupg/private-keys-v1.d/` now holds a `shadowed-private-key` stub: it names the token, not the key.

## Step 3 — Sign

### git commits and tags (OpenPGP)

```bash
git config user.signingkey release@example.com
git commit -S -m "release 1.0"
git tag -s -m "release 1.0" v1.0
```

### git commits and tags (SSH)

Start `ssh-agent` with the module's directory allowed, load the KMS keys (answer the PIN prompt with any value) and use one of the listed public keys as `user.signingkey`:

```bash
eval "$(ssh-agent -s -P '/usr/lib/*')"
printf '#!/bin/sh\necho 0000\n' > /tmp/pin.sh && chmod +x /tmp/pin.sh
SSH_ASKPASS=/tmp/pin.sh SSH_ASKPASS_REQUIRE=force ssh-add -s /usr/lib/libcosmian_pkcs11.so </dev/null
ssh-add -L    # ecdsa-sha2-nistp256 AAAA...

git config gpg.format ssh
git config user.signingkey "key::ecdsa-sha2-nistp256 AAAA..."
git commit -S -m "release 1.0"
git tag -s -m "release 1.0" v1.0
```

### apt repository

Generate `Release` with `apt-ftparchive`, then sign it as `InRelease` (clear-signed) and `Release.gpg` (detached):

```bash
apt-ftparchive release . > Release
gpg --batch --yes -u release@example.com --clearsign -o InRelease Release
gpg --batch --yes -u release@example.com --armor --detach-sign -o Release.gpg Release
```

### RPM package

```bash
rpmsign --define "__gpg /usr/bin/gpg" --define "_gpg_name release@example.com" --addsign hello-1-1.noarch.rpm
```

(`__gpg` is only needed where `rpm` defaults to a `gpg2` binary that is not installed.)

## Step 4 — Verify with public material only

Verifiers never talk to the KMS: they only need `release.asc` (OpenPGP) or the SSH public key.

```bash
# git, OpenPGP: import release.asc into the verifier's keyring
gpg --import release.asc
git verify-commit HEAD && git verify-tag v1.0

# git, SSH: list the public key in an allowed-signers file
echo "release@example.com ecdsa-sha2-nistp256 AAAA..." > allowed_signers
git config gpg.ssh.allowedSignersFile allowed_signers
git verify-commit HEAD && git verify-tag v1.0

# apt: sources.list entry with signed-by
gpg --dearmor < release.asc > /usr/share/keyrings/release.gpg
echo "deb [signed-by=/usr/share/keyrings/release.gpg] https://repo.example.com ./" > /etc/apt/sources.list.d/release.list
apt-get update

# rpm
rpmkeys --import release.asc
rpmkeys -Kv hello-1-1.noarch.rpm
```

---

## Automated test

```bash
mise run test:pkcs11:release-signing --variant non-fips
```

The task needs Docker. It starts a KMS on the host from the `test_data` fixtures, creates two RSA-2048 key pairs with certificates (`release` and `other`, each with its own KMS tag) and two ECDSA P-256 SSH keys, and builds `libcosmian_pkcs11.so` for Linux in a container (`.mise/scripts/test/pkcs11/release_signing/Dockerfile`; the first run compiles the workspace into the `kms-strongswan-cache` Docker volume it shares with [the strongSwan test](../network/strongswan.md), later runs are incremental). The container script `release_signing_run.sh` builds one OpenPGP identity over each KMS certificate (the keys on disk are stubs: the test checks each one is a `shadowed-private-key`), loads the SSH keys into `ssh-agent`, and signs. The test asserts that no `PRIVATE KEY` is written to disk, that the KMS log shows a KMIP `Sign` for every signing step, and then checks:

|Artifact|Case|Expected|
|---|---|---|
|git commit and tag, OpenPGP|signed by `release`, verified with `release.asc`|accepted|
|git commit and tag, OpenPGP|message altered after signing|refused by `git verify-commit` and `git verify-tag`|
|git commit and tag, OpenPGP|verified with the public key of `other`|refused|
|git commit and tag, SSH|signed with SSH key 1, verified with key 1|accepted|
|git commit and tag, SSH|message altered / allowed-signers lists key 2|refused|
|apt repository|`InRelease` and `Release.gpg` signed, `apt-get update` and `gpgv` verify|accepted|
|apt repository|`Date` altered in `InRelease` and `Release` / signed-by key of `other`|refused|
|RPM|`rpmsign` then `rpmkeys -Kv` with the key of `release`|`Signature, key ID ...: OK`|
|RPM|payload byte flipped / key of `other` imported|refused|
|any signature with `other`|private key revoked in the KMS|signing fails; `release` still signs|
|git, apt, RPM|KMS stopped|signing fails|

The test fails if a tool does not run or if any refusal turns into a success. Not covered: SSH key revocation, RSA SSH keys, `sqv`, signing from a forking program, and a CA-issued certificate chain.
