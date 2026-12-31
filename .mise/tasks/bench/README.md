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
| 6 | JOSE caches | `ckms` + two fresh KMS servers started from `test_configs/server/test/bench_jose_cache.toml`, one with `disable_unwrapped_cache = false` (CEK cache on) and one with `true` (off); same JOSE sweep (`dir`/A256GCM encrypt, RSA-OAEP decrypt replayed vs fresh token) | `mise run bench:jose-cache` | `ckms_bench_jose_cache_on` and `ckms_bench_jose_cache_off` |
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
It writes a markdown report to `target/bench_compare/<base>_vs_<new>.md`. `threshold` is a percentage (default 5).
The 5% threshold is a project decision: never raise or split it, exclude benchmarks, or widen the noise rule to turn a run green; report and investigate the flagged benchmark instead.
A Criterion slowdown beyond the threshold counts as a regression only when the confidence intervals do not overlap,
otherwise it is marked `noise`. Benchmarks present in only one version are listed; new-only ones never fail, and a dropped
Criterion id is a warning. `--dir <report dir>` (default `ckms_bench`), `--fail` (non-zero exit on regression, collapsed
load point, or an encryption/signature load point dropped from the new version). It warns when the two runs' environments (CPU, variant, load parameters) differ: only
compare runs from the same benchmark machine. `--root <dir>` reads local reports laid out as
`<dir>/kms/<version>/benchmarks/<report dir>/` instead of package.cosmian.com (served on a local port for the run).

The nightly (`perf-benchmark.yml`) does not compare against the published release baseline: its benchmark job runs
`bench:ab <release> --deb <release> --arms deb,head --rounds 1 --interleave`, which measures the last release package and
the checkout in the same session, alternating them every (mode, protocol) chunk (the first arm alternates by day), and the
compare job runs `bench:compare --root` on those two reports.

## Same-machine A/B

`bench:compare` compares runs measured on different days, and the release baseline is the published package while
the nightly is a cargo build. `mise run bench:ab <base_ref> [--deb <version>] [--rounds 2] [--mode encrypt] [--criterion]`
separates those effects on one machine, in one session:

- **The arms.** `<base_ref>` is built from source in a worktree (`--dir`, default `~/.cache/kms-bench-ab`, kept to reuse its build). The current checkout is the second arm. With `--deb`, that published version adds two arms, both run with the base tree's `bench:load --server-version`. The first runs outside nix-shell, the way the release baseline is measured (its `ckms` links the system OpenSSL). The second runs inside nix-shell, so its `ckms` is built like the source arms' `ckms`.
- **Arm subset.** `--arms` takes a comma-separated subset of `deb,debnix,base,head` (default: all four with `--deb`, else `base,head`); at least two arms, and `deb`/`debnix` need `--deb`.
- **Order.** Every round runs each arm once with `bench:load`, and the order reverses every round; `--reverse` starts round 1 with the reversed order.
- **Interleave.** `--interleave` splits each round into one `bench:load --mode <m> --protocol <p>` per mode (the four modes for `--mode all`) and protocol, runs every arm on each chunk before the next one, reversing the arm order every chunk, then concatenates each arm's `criterion.json` and `load_*.json` and regenerates its report. Runner speed drift then lands on both arms instead of on one half of the session. Each chunk starts a fresh server and database, and adds about a minute of build check and startup per arm.
- **Output.** `bench:compare --root <dir>/www` compares each pair whose two arms ran (code: base → HEAD; client build: package → package with nix-shell client; server packaging: package with nix-shell client → base; whole pipeline: package → base; CI view: package → HEAD; noise: round 1 → last round of each arm). The reports go to `<dir>/report/` (`summary.md` plus one table per pair), and the raw data to `<dir>/www/`.

In CI: dispatch `perf-benchmark.yml` with `benchmark=ab` and `ab_base=<ref>` on the branch to measure. A released `X.Y.Z` base also gets its two package arms. The job uploads the reports as an artifact and publishes nothing.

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
