# Signing with HSS/LMS keys kept in an HSM

HSS/LMS ([RFC 8554](https://www.rfc-editor.org/rfc/rfc8554), [NIST SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final))
is a stateful hash-based signature: every signature consumes a one-time key, and a one-time key used twice
breaks the scheme. The KMS therefore never holds HSS private keys. It creates the key pair **in an HSM** that
implements the PKCS#11 3.1 mechanisms `CKM_HSS_KEY_PAIR_GEN` and `CKM_HSS`, and every `Sign` runs in that HSM,
which keeps the one-time-key counter.

![HSS/LMS keys generated, kept and used inside the HSM](diagrams/hsm_hss_lms_signing_overview.svg)

Use it for firmware and code signing (SP 800-208 §8, CNSA 2.0), where few signatures are made with one
long-lived key. To only verify HSS/LMS signatures made elsewhere, see
[Verifying LMS/HSS signatures](../use_cases/pqc_migration.md#verifying-lmshss-signatures-firmware-and-code-signing).

## Before you start

- **An HSM that offers `CKM_HSS_KEY_PAIR_GEN` and `CKM_HSS`.** Thales Luna 7 documents both mechanisms (check your
  firmware). SoftHSMv2, Kryoptic and the Utimaco simulator do not offer them. See
  [Algorithms supported by each HSM model](algorithm_support.md).
- **A non-FIPS KMS build.** FIPS builds refuse `HSS_LMS` key pairs.
- **The HSM admin role.** Creating an HSM key pair cannot be delegated
  ([Who can manage and use HSM keys](hsm_authorization.md)).

!!! note "Test coverage"
    This feature is tested against a fake HSM that returns the RFC 8554 Appendix F Test Case 1 vectors. It has not
    been run on a live HSM with `CKM_HSS` firmware. Operators with such firmware can run the ignored Luna test
    `tests::test_hsm_luna_hss_sign_verify` (`mise run test:hsm:luna --variant non-fips`).

## Choose a parameter set

The `hss-parameters` value lists the HSS levels from top to bottom, comma-separated. Each level is
`<LMS type>/<LM-OTS type>`, with the exact IANA names of RFC 8554 and SP 800-208 (case-sensitive), for example:

```text
LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W4,LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8
```

Rules, checked by `ckms`, the Web UI and the server (`Invalid_Attribute` otherwise):

- 1 to 8 levels, no whitespace or empty level;
- in each level, the LMS and LM-OTS types use the same hash function and size (`m = n`);
- every level uses the hash function of the top level.

The key pair can make `2^(h1 + h2 + …)` signatures, where `hi` is the tree height of level `i` (`H5` to `H25`):

| Levels | Signatures |
|--------|-----------|
| `H10` | 1 024 |
| `H10`, `H5` | 32 768 |
| `H15` | 32 768 |
| `H20`, `H10` | about 10^9 |

Higher trees take longer to generate in the HSM; the Winternitz parameter (`W1` to `W8`) trades signature size for
signing time.

## Create the key pair

The private key id is the HSM id `hsm::<slot>::<key id>`; a software (non-HSM) id is refused with
`Feature_Not_Supported`.

```shell
ckms pqc keys create -a hss-lms \
  --hss-parameters LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W4,LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8 \
  hsm::0::firmware-signer
```

The private key is always sensitive, non-extractable and non-copyable (`CKA_SENSITIVE`, `CKA_EXTRACTABLE = false`,
`CKA_COPYABLE = false`), whatever the request says. In the Web UI, open **Create / Import** → **PQC**, choose
`HSS/LMS (HSM only)`, and fill in **HSM private key ID** and **HSS parameter set**.

## Sign and verify

The sequence below shows how the key pair is created and how a Sign consumes one one-time key.

![Creating an HSS/LMS key pair in the HSM and signing with it](diagrams/hsm_hss_lms_signing_sign-flow.svg)

```shell
ckms pqc sign -k hsm::0::firmware-signer -o firmware.sig firmware.bin
ckms pqc sign-verify -k <public_key_id> firmware.bin firmware.sig
```

Sign takes the whole message in one request: digests (`Digested Data`) and multi-part Sign are refused. To give
the public key to offline verifiers, export it in the RFC 8554 §6.1 encoding:

```shell
ckms pqc keys export -k <public_key_id> -f raw hss.pub
```

## Watch the remaining signatures

The HSM private key reports the one-time keys left as the KMIP `Usage Limits` attribute (unit `Object`, count =
`CKA_HSS_KEYS_REMAINING`, total = `2^Σh` capped at `2^32 - 1`). The count is read from the HSM after each signature.

```shell
ckms attributes get -i hsm::0::firmware-signer -a UsageLimits
```

When the count reaches 0, Sign is refused with `Permission_Denied`. Create a new key pair before then.

## Operator requirements

- **Never clone, back up or restore an HSS key to another HSM or partition.** Two copies of the key share one
  counter state: both would reuse the same one-time keys, which lets an attacker forge signatures. HA groups that
  replicate keys, cloning, and backup/restore all create such copies. The KMS sets `CKA_COPYABLE = false`, but it
  cannot detect HSM-side replication.
- **No extractable or copyable HSS keys.** The KMS refuses to sign with an HSS key whose `CKA_EXTRACTABLE` or
  `CKA_COPYABLE` is not false, such as a key created outside the KMS.

## Limits

- Non-FIPS builds only.
- Single-part Sign only.
- The HSM bounds the signature size: Thales Luna documents a limit of about 64 KB per signature, so parameter
  sets with many levels may be refused there ([Thales LMS and HSS](https://thalesdocs.com/gphsm/luna/7/docs/pci/Content/sdk/extensions/pqc/LMS_and_HSS.htm)).
- Locate cannot filter HSM keys by `Cryptographic Algorithm = HSS_LMS`; an unfiltered Locate lists them.
- No XMSS/XMSS^MT, and no vendor-defined LMS mechanisms (such as Utimaco's).
