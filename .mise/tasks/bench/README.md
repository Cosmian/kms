# KMS Benchmarks

Seven independent benchmarks exist under `mise run bench:*`, each producing its own
report under `documentation/docs/benchmarks/<dir>/` (linked from the mdBook
"Benchmarks" nav section). It's easy to lose track of which is which — this table
is the canonical reference.

| # | Benchmark | What's exercised | Command | Report `<dir>` |
| --- | --- | --- | --- | --- |
| 1 | Software baseline | `ckms` + KMS server, all-software crypto (OpenSSL) — no HSM at all | `mise run bench:load` | `ckms_bench` |
| 2 | HSM-backed KEK | `ckms` + KMS server; keys are software keys wrapped by an HSM-resident KEK — Encrypt/Sign still run in software, only the KEK unwrap touches the HSM | `mise run bench:hsm` (default) | `ckms_bench_hsm_kek_softhsm2` (or `_<hsm_backend>`) |
| 3 | HSM-delegated crypto | `ckms` + KMS server; `hsm::<slot>::<uuid>` keys — key gen + Encrypt/Sign routed to the HSM's CryptoOracle (PKCS#11), crypto runs ON the HSM | `mise run bench:hsm --delegated` | `ckms_bench_hsm_delegated_softhsm2` (or `_<hsm_backend>`) |
| 4 | Real PKCS#11 DLL | `cosmian_pkcs11` shared library `dlopen()`-ed + KMS server — drives the real Cryptoki C ABI (`C_Sign`, `C_Encrypt`, ...) | `mise run bench:pkcs11` | `ckms_bench_pkcs11` |
| 5 | PKCS#11 HSM-delegated | Same as Benchmark 4, but with `hsm::<slot>::<uuid>` HSM-resident keys — `cosmian_pkcs11` makes HTTPS calls to KMS, which routes crypto operations to the HSM's CryptoOracle via PKCS#11 | `mise run bench:pkcs11 --delegated --hsm-model <backend>` | `ckms_bench_pkcs11_hsm_delegated_<hsm_backend>` |
| 6 | JOSE caches | `ckms` + two fresh KMS servers started from `test_data/configs/server/test/bench_jose_cache.toml`, one with `disable_unwrapped_cache = false` (CEK cache on) and one with `true` (off); same JOSE sweep (`dir`/A256GCM encrypt, RSA-OAEP decrypt replayed vs fresh token) | `mise run bench:jose-cache` | `ckms_bench_jose_cache_on` and `ckms_bench_jose_cache_off` |
| 7 | JOSE CEK switch | `ckms bench --cek-switch` sends a fixed-rate stream of JWEs (RSA-OAEP decrypt, then `dir` re-encrypt) round-robin over N KMS servers sharing one Kryoptic (or real HSM) token, each with its own SQLite DB; the CEK changes mid-run. Latency timeline, HSM unwraps per CEK, and a performance gate (≥ 95 % of the target rate, 0 errors, recovery) that fails the task | `mise run bench:jose-cek-switch [--label before\|after]` | `ckms_bench_jose_cek_switch_<hsm_model>` |

Benchmarks 2 and 3 are both driven by the same task (`bench/hsm`); the
`--delegated` flag switches between them. Benchmarks 4 and 5 share the `bench/pkcs11` task;
the `--delegated` flag switches between them. Benchmarks 1, 2, and 3 drive the KMS's KMIP/REST API directly via the `ckms` client library; Benchmarks 4 and 5 drive the real, `dlopen()`-ed Cryptoki C ABI — the same code path a real PKCS#11 consumer application (e.g. Oracle TDE, OpenSSH, VeraCrypt) uses.

Benchmarks 1–5 accept `--criterion` to also run single-operation Criterion
micro-benchmarks alongside the concurrency sweep, and `--sanity` for a quick
smoke test. See `mise run bench:<task> --help` for the full flag list of each.

## Regression report between two published versions

`mise run bench:compare <base_version> <new_version> [threshold]` (e.g. `bench:compare 5.28.0 5.29.0 5`) downloads the
benchmarks published on package.cosmian.com for both versions and compares them 1 to 1: every load-test point
(encryption, signature, ...: throughput and p95) and every Criterion median. By default only the regressions are
listed, plus points whose throughput collapsed below 10 req/s (with the counts of what was compared); `--all` lists every compared point with its OK/REGRESSION/noise status.
It writes a markdown report to `target/bench_compare/<base>_vs_<new>.md`. `threshold` is a percentage (default 5) for the load tests.
Criterion medians use `--criterion-threshold` (default 10): each version is one run on a shared runner and the confidence
intervals do not cover run-to-run variance, so 5% flagged a different micro-benchmark every few nights.
A Criterion slowdown beyond that threshold counts as a regression only when the confidence intervals do not overlap,
otherwise it is marked `noise`. Benchmarks present in only one version are listed; new-only ones never fail, and a dropped
Criterion id is a warning. `--dir <report dir>` (default `ckms_bench`), `--criterion-threshold <pct>`, `--fail` (non-zero exit on regression, collapsed
load point, or an encryption/signature load point dropped from the new version). It warns when the two runs' environments (CPU, variant, load parameters) differ: only
compare runs from the same benchmark machine.

## Where a new report goes in the docs nav

The generators write only `documentation/docs/benchmarks/<dir>/`; they never edit the navigation.
`documentation/docs/SUMMARY.md` and `documentation/nav.yml` group the reports by HSM backend: add a
report for a new backend under a group named after it (for example `Thales Luna HSMs`), with its
HSM-backed KEK, HSM-delegated and PKCS#11 HSM-delegated reports in that order. Reports without an HSM
(`ckms_bench`, `ckms_bench_pkcs11`) stay under `Software (no HSM)`. Keep both files in sync.

A report directory is replaced on every run. To keep a second device of the same HSM model (for
example Luna 2 next to Luna 1, or Proteccio HR) from overwriting the first, set `BENCH_DOCS_SUFFIX`
(`BENCH_DOCS_SUFFIX=2_ed25519 mise run bench:hsm --delegated --hsm-model luna` writes
`ckms_bench_hsm_delegated_luna2_ed25519`). Add the new directory to both nav files by hand; so do
`_simulator` reports (Crypt2pay simulator) and any new `ckms_bench_hsm_kek_<model>`.
