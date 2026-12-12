# Trustway Crypt2Pay HSM used in the benchmarks

Characteristics of the Trustway Crypt2Pay HSM benchmarked from the KMS host, and the ECDSA and EdDSA
results of the [HSM-delegated benchmark](ckms_bench_hsm_delegated_crypt2pay/report.md) run on
2026-11-13. The HSM model and firmware version were not recorded during that run. Addresses and host
names are anonymized.

![Crypt2Pay HSM benchmark setup: KMS host with libpkcs11c2p.so, one Crypt2Pay HSM](diagrams/crypt2pay_hsms_overview.svg)

| Field | Value |
| --- | --- |
| Benchmark report | [ckms_bench_hsm_delegated_crypt2pay](ckms_bench_hsm_delegated_crypt2pay/report.md) |
| HSM address | `<crypt2pay-host>:3001` (TLS; 3001 is the `CRYPT2PAY_PORT` default of `prepare_crypt2pay.sh`) |
| Model and firmware | Not recorded in this run |
| Benchmarked slot | `CRYPT2PAY_SLOT_ID` (default 1) |

## Client host

| Field | Value |
| --- | --- |
| Host | `<kms-host>`, Debian GNU/Linux 13 (trixie), kernel 6.12.107, 8 vCPU Intel Xeon (Icelake) under KVM, 31.3 GB RAM |
| PKCS#11 library | `/lib/libpkcs11c2p.so` (`CRYPT2PAY_PKCS11_LIB`) |
| Client configuration | `/etc/c2p/c2p.xml` (`C2P_CONF`), installed by `.github/reusable_scripts/prepare_crypt2pay.sh`; see [Trustway Crypt2pay](../hsm_support/crypt2pay.md) |
| Network path | TLS from the library to the HSM; `prepare_crypt2pay.sh` first opens an OpenVPN tunnel when `OVPN_CONF` is set and the HSM does not answer |
| KMS configuration | Written by `mise run bench:hsm --delegated`: `hsm_model = "crypt2pay"`, `hsm_slot = [CRYPT2PAY_SLOT_ID]` |
| Benchmark credentials | `~/.cosmian/crypt2pay.sh` (`CRYPT2PAY_PASSWORD`, `CRYPT2PAY_SLOT_ID`, optional `OVPN_CONF`) |

## Signature results

KMIP `Sign` over `ttlv-json` (`POST /kmip/2_1`), 4 concurrent clients, 20 s measurement window
after a 5 s warm-up, non-FIPS release build:

| Operation | Throughput (req/s) | p50 (ms) | p95 (ms) | p99 (ms) |
| --- | ---: | ---: | ---: | ---: |
| ECDSA P-256 (prehashed SHA-256) | 327.80 | 12.255 | 12.626 | 12.887 |
| EdDSA Ed25519 | 307.95 | 13.018 | 13.509 | 13.955 |
| EdDSA Ed448 | 157.30 | 25.500 | 25.851 | 26.363 |

The [report](ckms_bench_hsm_delegated_crypt2pay/report.md) also lists RSA-2048 PSS and
PKCS#1 v1.5 signatures (338 to 360 req/s).

## Algorithm support observed

| Algorithm | Key generation and signing on the HSM |
| --- | --- |
| RSA 2048 | Supported |
| ECDSA P-256 | Supported |
| Ed25519 / Ed448 (non-FIPS build) | Supported |
| ECDSA P-384, P-521, secp256k1 | Not benchmarked: the delegated load test (`crate/clients/clap/src/actions/bench/load.rs`) only defines `hsm/sign-verify/ecdsa-p256`. This is a limit of the benchmark, not of the HSM. |

The load test only keeps an operation when its key pair was created on the HSM by KMIP
`CreateKeyPair` on an `hsm::<slot>::<uuid>` identifier, so RSA, EC and EdDSA key generation worked
on the benchmarked HSM during this run. This differs from the
[Crypt2Pay key-generation warning](../hsm_support/algorithm_support.md#signing-mechanisms), which
reports `CKR_MECHANISM_INVALID` on another unit; the support matrix has not been updated from this
run.

## Reproduce

```bash
# ~/.cosmian/crypt2pay.sh exports CRYPT2PAY_PASSWORD, CRYPT2PAY_SLOT_ID and, when the HSM is behind a VPN, OVPN_CONF
mise run bench:hsm --delegated --hsm-model crypt2pay --mode sign-verify --concurrency 4
```

The run replaces `documentation/docs/benchmarks/ckms_bench_hsm_delegated_crypt2pay/`.

## Limits of this run

- One concurrency level (4): no sweep, so the HSM throughput ceiling is not measured.
- No raw PKCS#11 baseline ([p11perftest Commands](p11perftest.md#crypt2pay)) to separate KMS
  overhead from HSM time.
- `ttlv-json` only: the report's Protocols section explains why `ttlv-bytes` and JOSE are not measured.
