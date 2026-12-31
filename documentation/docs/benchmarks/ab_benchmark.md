# Same-machine A/B benchmark

A regression report compares two benchmark runs. When those runs were taken days apart, the difference mixes three things: the code that changed, the way the binary was built, and the machine itself (CPU frequency, neighbours, kernel, thermal state). The A/B benchmark (`mise run bench:ab`) removes the last one by measuring every version in the same session, on the same machine, alternating between them. What remains can be attributed.

![Same-machine A/B benchmark: arms, rounds and pairwise reports](diagrams/ab_benchmark_overview.svg)

## Why a release baseline is not enough

Before it measured its own baseline, the nightly compare job (`mise run bench:compare <release> <ref> 5 --fail`) read two published reports: the release baseline, measured once, and the nightly run of the branch. That is cheap, but the baseline is a single draw from a noisy machine:

- The self-hosted benchmark runner is a shared cloud VM. Its speed varies from day to day by more than the 5 % threshold. In December 2026 the same 5.31.0 package, measured again four days after its baseline, was 4.5 to 8 % slower on the 1- and 2-client TTLV encrypt rows and 6.6 % slower over the Criterion micro-benchmarks. Nothing in the code or the package had changed.
- A baseline taken on a fast day turns every later nightly into a false regression; one taken on a slow day hides real ones.
- `env.json` records the CPU model and frequency, but the recorded frequency does not track the speed the runner delivers, so it cannot correct the numbers after the fact.

Re-measuring the baseline repairs a bad one, but a single measurement cannot show that it was bad, nor that a branch's slowdown is real. Answering "is this branch slower than the release?" needs both measured together. The nightly now does that: its benchmark job runs `bench:ab <release> --deb <release> --arms deb,head --rounds 1 --interleave`, and the compare job compares those two reports (`bench:compare --root`). Measuring each arm in one block of about 2.5 hours was not enough: the runner's speed drifted between the two blocks, and rows run early in the session looked 6 % slower on develop while rows run late looked 4 % faster. `--interleave` runs the two arms alternately on each (mode, protocol) chunk of about 12 minutes, so the drift hits both arms alike. The arm that starts alternates by day.

## What an A/B run separates

Each version measured is an **arm**. With `--deb <version>`, `bench:ab` runs four arms:

| Arm | What it is |
|---|---|
| `deb-<version>` | The published package, run by the base tree's `bench:load --server-version` outside nix-shell: the way the release baseline is measured. |
| `deb-<version>-nixclient` | The same package, with the `ckms` benchmark client built inside nix-shell like the source arms. |
| `src-<base>` | The base ref (usually the release tag) built from source. |
| `src-HEAD` | The checkout under test, built from source. |

Comparing pairs of arms isolates one cause each:

| Pair | Isolates |
|---|---|
| `src-<base>` → `src-HEAD` | the code change: same build pipeline, same machine, same session |
| `deb-<version>` → `deb-<version>-nixclient` | the build of the benchmark client |
| `deb-<version>-nixclient` → `src-<base>` | the packaging of the server (Nix release build against a local build) |
| `deb-<version>` → `src-HEAD` | what the nightly compare job measures, without the day-to-day drift |
| round 1 → round 2 of one arm | run-to-run noise: the smallest difference this run can resolve |

The noise pair is what makes the other numbers readable. If two rounds of the same binary differ by 3 % on a row, a 4 % difference between two versions on that row is not evidence of anything.

## Why the arms alternate

Every round runs all arms, and the order reverses from one round to the next. A slow drift of the machine during the session (the VM getting a noisier neighbour, the CPU warming up) then hits each arm at both ends of the session instead of always penalising the arm that runs last. A row that is slower in every round, whichever arm ran first, is a candidate worth confirming (see Limits); a row that is slower in one round only is noise.

## What it found on 5.31.0

The investigation that introduced `bench:ab` started from nightly failures that flagged TTLV encrypt rows 5 to 7 % slower than 5.31.0. The encrypt A/B run, two rounds on the benchmark runner, showed:

- **Code:** 0 load regressions between 5.31.0 and develop built from source, and a Criterion shift of −0.03 % over all encrypt benchmarks.
- **Server packaging:** −1.2 % (the source build slightly faster than the package); the client build alone, +0.2 %.
- **Noise:** a median run-to-run difference of 2.7 to 3.8 % per Criterion benchmark.

The flagged rows came from the baseline day, not from the code. Because the A/B run showed the baseline was bad, the fix was to measure it again, not to change the code or the threshold.

## Limits

- **Resolution.** Criterion takes 10 samples per benchmark. A single micro-benchmark row that moves 8 to 10 % in both rounds can still be within what the run resolves; the load rows, which run longer, are steadier. When a single row matters, confirm it by counting instructions per request on a quiet machine, which no runner noise affects.
- **Rows dropped by the group time cap.** `ckms bench` stops each Criterion group after 30 s by default (`--max-group-time`) and skips the group's remaining benchmarks without a log line. On a slow runner, the last rows of a group disappear, and the comparison silently covers fewer rows. CI sets `BENCH_MAX_GROUP_TIME=3600` in the benchmark and A/B jobs; set it too when running locally.
- **Each arm runs its own benchmark client.** A change to the benchmark scenario itself (more attributes, extra requests) shows up as a difference between the base and HEAD arms. Check `crate/clients/clap/src/actions/bench/` between the two refs before attributing a difference to the server.
- **Duration.** Four arms × two rounds in one mode take about four hours on the runner, plus a cold build of the base ref on first use. With every mode (`--mode all`) the run may exceed the job's 600-minute limit: run one mode at a time.
- **It publishes nothing.** The A/B job does not update package.cosmian.com; it answers one question about one branch. The nightly uses the same task with two arms (`--arms deb,head`) to measure its own baseline.

## Running it

Locally, on Linux:

```bash
mise run bench:ab 5.31.0 --deb 5.31.0 --mode encrypt --criterion
```

On the benchmark runner, from a branch:

```bash
gh workflow run perf-benchmark.yml --repo Cosmian/kms --ref <branch> \
  -f benchmark=ab -f ab_base=5.31.0 -f bench_mode=encrypt -f variant=non-fips
```

The job summary shows one regression report per pair; the artifact `benchmark-ab-<variant>` holds the reports and the raw data of every arm and round. Options and prerequisites are in the [bench tasks README](https://github.com/Cosmian/kms/blob/develop/.mise/tasks/bench/README.md#same-machine-ab). The reports use the same 5 % threshold as the nightly compare job.
