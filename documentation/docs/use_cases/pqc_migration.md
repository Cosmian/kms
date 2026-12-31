# Migrating to post-quantum cryptography

The Eviden KMS creates and uses post-quantum keys (ML-KEM, ML-DSA, SLH-DSA and hybrid KEMs) through the
`ckms pqc` commands and the KMIP API, issues post-quantum certificates, and can refuse every classical
asymmetric algorithm through the [`PQC` KMIP policy](../certifications_and_compliance/cryptographic_algorithms/kmip_policy.md).
This page walks through the migration steps, from a first key to an enforced post-quantum policy.

![Post-quantum migration with the KMS: PQC keys, certificates, hybrid TLS and policy enforcement](diagrams/pqc_migration_overview.svg)

Algorithm availability per build (FIPS or non-FIPS) is listed in
[Algorithms](../certifications_and_compliance/cryptographic_algorithms/algorithms.md).

## Hybrid KEM key establishment

A KEM replaces a classical key agreement: the sender encapsulates a fresh shared secret under the public
key, and the owner of the private key decapsulates it. `x25519-ml-kem-768` combines X25519 and ML-KEM-768,
so the secret stays safe if either primitive is broken.

```shell
# Create the key pair; the output gives the private and the public key identifiers
ckms pqc keys create --algorithm x25519-ml-kem-768 --tag my-kem

# Encapsulate: writes the encapsulation, to be sent to the private key owner,
# and the shared secret next to it (encapsulation.key)
ckms pqc encapsulate --key-id <public_key_id> -o encapsulation.bin

# Decapsulate: the shared secret is identical on both sides
ckms pqc decapsulate --key-id <private_key_id> encapsulation.bin -o shared_secret.bin
```

The other KEM algorithms (`ml-kem-768`, `ml-kem-1024`, and the hybrids listed by
`ckms pqc keys create --help`) use the same three commands. The `PQC` policy below refuses the category 1
sets (`ml-kem-512`, `ml-dsa-44` and the `slh-dsa-*-128*` sets): do not use them for keys that must outlive it.

### Encrypt a file with a KEM key

`ckms pqc encrypt` combines the KEM with AES-256-GCM: the KMS encapsulates a shared secret, `ckms` derives
an AES key from it with HKDF-SHA256 and encrypts the file. The output holds the encapsulation, so only the
private key owner can decrypt it.

```shell
# writes data.enc
ckms pqc encrypt data.txt --key-id <public_key_id>

# writes data.plain
ckms pqc decrypt data.enc --key-id <private_key_id>
```

`-o` sets another output path, and `--tag` replaces `--key-id`. **Crypto Studio** (**Encrypt** and
**Decrypt**) in the Web UI reads and writes the same file format, so a file encrypted in one can be decrypted in the
other. The construction and the file layout are described in
[Algorithms](../certifications_and_compliance/cryptographic_algorithms/algorithms.md#pqc-kem-dem-file-encryption-ckms-pqc-encrypt).

In `ckms` 5.31 and earlier, `ckms pqc encrypt` and `ckms pqc decrypt` only encapsulated and decapsulated;
scripts that used them that way must call `pqc encapsulate` and `pqc decapsulate`.

## ML-DSA and SLH-DSA signing

```shell
ckms pqc keys create --algorithm ml-dsa-65 --tag my-signer
ckms pqc sign document.pdf --key-id <private_key_id> -o document.sig
ckms pqc sign-verify document.pdf document.sig --key-id <public_key_id>
```

`sign-verify` prints `Valid` when the signature matches. SLH-DSA (stateless hash-based, FIPS 205) uses
the same flow with another algorithm name:

```shell
ckms pqc keys create --algorithm slh-dsa-shake-256f --tag my-hash-signer
```

## Verifying LMS/HSS signatures (firmware and code signing)

Firmware and code signers often use LMS or its multi-tree form HSS (NIST SP 800-208, RFC 8554): stateful
hash-based signatures. The KMS verifies these signatures and refuses software HSS/LMS private keys: each LMS
one-time key must be used once, which a replicated KMS cannot guarantee. It signs only with HSS keys generated
and kept in an HSM that implements `CKM_HSS`, which manages the state: see
[Signing with HSS/LMS keys kept in an HSM](../hsm_support/hsm_hss_lms_signing.md). Otherwise keep the signing key
in the signer (an HSM or an offline tool that manages the state).

![Verifying an HSS/LMS firmware signature with ckms and the KMS](diagrams/pqc_migration_hss-lms-verify.svg)

1. Prepare the public key in the RFC 8554 §6.1 HSS encoding: a 4-byte level count followed by the
   top-level LMS public key. A plain LMS public key is an HSS key with one level: prepend `00000001`.
   A plain LMS signature likewise gets the 4-byte prefix `00000000`.

   ```shell
   # plain LMS public key and signature to HSS (L = 1)
   { printf '\000\000\000\001'; cat lms.pub; } > hss.pub
   { printf '\000\000\000\000'; cat firmware.lms.sig; } > firmware.sig
   ```

2. Import the public key in `hss-lms-pub` format. The server checks the encoding and sets the
   algorithm (`HSS_LMS`) and the length (192 or 256 bits).

   ```shell
   ckms pqc keys import -f hss-lms-pub hss.pub --tag firmware-signer
   ```

3. Verify a file against its signature with the imported public key:

   ```shell
   ckms pqc sign-verify firmware.bin firmware.sig --key-id <public_key_id>
   ```

   `sign-verify` prints `Signature verification is Valid` or `Signature verification is Invalid`.
   The KMIP `SignatureVerify` operation also accepts large files in several parts (multi-part).

Limits: non-FIPS builds only (the OpenSSL FIPS provider 3.5.9 has no LMS) and not on Windows builds; keys in
raw HSS encoding only (no PEM, SubjectPublicKeyInfo or X.509 certificate); no XMSS. See
[HSS/LMS](../certifications_and_compliance/cryptographic_algorithms/algorithms.md#hsslms--stateful-hash-based-signature-verification).

## Post-quantum certificate authority

An ML-DSA certificate authority issues certificates for ML-DSA, SLH-DSA and ML-KEM keys. The commands
(self-signed ML-DSA CA, then a leaf certificate signed by it) are in
[Public Key Infrastructure](pki.md#generating-certificates-with-the-cli). Use `--algorithm ml-dsa-65` (or
`ml-dsa-87`) for the CA instead of the `ml-dsa-44` of that page if you plan to enable the `PQC` policy, which
refuses ML-DSA-44 keys.

## Enforcing post-quantum cryptography

### KMIP policy

Set `policy_id = "PQC"` in the `[kmip]` section of the server configuration (or `--kmip-policy-id PQC`,
`KMS_POLICY_ID=PQC`):

```toml
[kmip]
policy_id = "PQC"
```

The policy refuses RSA, EC, DSA and ECDH keys, AES keys shorter than 256 bits and hashes below SHA-384.
It is enforced on every use, so **stored classical keys are refused as well** while the policy is active:
re-key or re-wrap the data they protect with post-quantum or AES-256 keys first. The exact allowlists are
in [What the `PQC` policy enforces](../certifications_and_compliance/cryptographic_algorithms/kmip_policy.md#what-the-pqc-policy-enforces).

### TLS key exchange

Restrict the TLS key-exchange groups of the HTTPS and KMIP socket listeners to hybrid post-quantum
groups, so a TLS 1.3 client that does not offer one cannot connect. Listing only TLS 1.3 cipher suites makes
TLS 1.3 the minimum, which closes the TLS 1.2 DHE key exchange that the groups list does not restrict:

```toml
[tls]
tls_groups = "X25519MLKEM768:SecP256r1MLKEM768"
tls_cipher_suites = "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256"
```

The setting is described in [TLS](../configuration/tls.md#tls-key-exchange-groups); the `ckms` client has
the matching `tls_groups` option in its
[configuration](../kms_clients/configuration.md#advanced-options).
