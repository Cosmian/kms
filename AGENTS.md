# Eviden KMS — AI Agent Instructions

## 1. Repository high level view

> **Instruction files** ([official docs](https://docs.github.com/en/copilot/how-tos/copilot-on-github/customize-copilot/add-custom-instructions/add-repository-instructions)):
>
> - `AGENTS.md` / `CLAUDE.md` — **agent instructions**: read by GitHub Copilot agent, Claude, Deepseek, Qwen, and generic agents when performing autonomous tasks. Contains the full project reference.
> - `.github/copilot-instructions.md` — **repository-wide instructions**: a concise summary injected into every GitHub Copilot Chat request. Keep it short (≤2 pages).
> - `.github/instructions/*.instructions.md` — **per-file coding rules**: automatically applied by agents when editing matching files (see `applyTo` in each file's YAML frontmatter).
>
> These are separate files. When changing project-wide rules, update both `AGENTS.md` and `.github/copilot-instructions.md`.

### Per-file instruction files index

The following files in `.github/instructions/` are automatically applied by agents when editing matching file types:

| File | `applyTo` | Covers |
|------|-----------|--------|
| `rust.instructions.md` | `**/*.rs` | Core Rust rules (errors, unsafe, Clippy, tests, docs) |
| `rust-server.instructions.md` | `crate/server/**/*.rs` | KMIP operations, routes, middleware |
| `rust-crypto.instructions.md` | `crate/crypto/**/*.rs` | FIPS-approved algorithms, OpenSSL provider |
| `rust-kmip.instructions.md` | `crate/kmip/**/*.rs` | KMIP 2.1 protocol types and serialisation |
| `rust-security.instructions.md` | `crate/**/*.rs` | Constant-time secret comparison, secret memory and log hygiene, no test-only auth branches, fail-closed authorization |
| `rust-database.instructions.md` | `crate/server_database/**/*.rs` | SQLite, PostgreSQL, Redis-findex backends |
| `database-tables.instructions.md` | `**/*.sql` | Keep `documentation/docs/configuration/database/tables.md` in sync with SQL schema changes |
| `ui-routes.instructions.md` | `ui/src/App.tsx`, `ui/src/menuItems.tsx`, `ui/src/actions/**/*.tsx`, `ui/src/pages/**/*.tsx` | Sync rule 4.1 — server SPA routes ⇔ React Router ⇔ menu items |
| `routes.instructions.md` | `crate/server/src/routes/**/*.rs`, `crate/server/documentation/openapi.yaml` | Sync rule 4.2 — REST endpoint handlers ⇔ OpenAPI ⇔ route registration |
| `kmip-operations.instructions.md` | `crate/kmip/src/**/*.rs`, `crate/server/src/core/operations/**/*.rs` | Sync rule 4.3 — KMIP operation types ⇔ dispatcher ⇔ handler |
| `cli-ui-sync.instructions.md` | `crate/clients/clap/**/*.rs`, `crate/clients/ckms/**/*.rs`, `ui/src/actions/**/*.ts`, `ui/src/actions/**/*.tsx` | Sync rules 4.4 + 4.15 — CLI ⇔ Web UI parity, CLI doc regeneration |
| `wasm.instructions.md` | `crate/clients/wasm/**/*.rs` | Sync rule 4.5 — WASM exports ⇔ regenerated TS types ⇔ UI consumers |
| `server-config.instructions.md` | `crate/server/src/config/**/*.rs` | Sync rules 4.6 + 4.7 — clap flags ⇔ wizard ⇔ TOML templates ⇔ client wizard |
| `middlewares.instructions.md` | `crate/server/src/middlewares/**/*.rs`, `crate/server/src/config/wizard/auth_wizard.rs` | Sync rule 4.9 — auth config ⇔ wizard ⇔ middleware ⇔ scope wiring |
| `test-vectors.instructions.md` | `test_vectors/**`, `crate/test_kms_server/**/*.rs` | Sync rule 4.10 — test vector directory ⇔ runner ⇔ README |
| `test-configs.instructions.md` | `**/*.sh`, `.mise/**`, `crate/test_kms_server/**/*.rs`, `crate/**/tests/**/*.rs`, `crate/server/src/config/**/*.rs`, `test_configs/**`, `test_data/spire/config/**` | Sync rule 4.20 — KMS / Auth Verifier configs are complete fixtures in `test_configs`, never partial inline configs |
| `lockfile-hashes.instructions.md` | `Cargo.lock`, `ui/pnpm-lock.yaml` | Sync rule 4.11 — do not renew Nix vendor hashes after lock file changes (nightly does it) |
| `cloud-providers.instructions.md` | `crate/server/src/routes/aws_xks/**`, `crate/server/src/routes/azure_ekm/**`, `crate/server/src/routes/google_cse/**`, `crate/server/src/routes/ms_dke/**` | Sync rule 4.12 — cloud provider routes ⇔ config ⇔ wizard ⇔ CLI ⇔ UI |
| `hsm.instructions.md` | `crate/hsm/**/*.rs` | Sync rule 4.13 — PKCS#11 loader ⇔ HSM model enum ⇔ wizard ⇔ test vectors ⇔ CI matrix |
| `openssl-build.instructions.md` | `crate/crypto/build.rs` | Sync rule 4.17 — OpenSSL build script ⇔ provider init ⇔ CBOM/SBOM |
| `dependencies.instructions.md` | `**/Cargo.toml`, `Cargo.lock`, `supply-chain/**`, `deny.toml`, `.cargo/audit.toml`, `ui/package.json`, `ui/pnpm-lock.yaml`, `crate/clients/wasm/package.json`, `**/requirements*.in`, `**/requirements*.txt`, `**/go.mod`, `**/go.sum`, `**/Dockerfile*`, `.github/dependabot.yml`, `.github/workflows/**`, `.github/actions/**` | Sync rule 4.19 — third-party dependency vetting (cargo-vet, pnpm, pip, Go, Docker digests, Action SHAs, installers) per issue #1265 |
| `rust-cli.instructions.md` | `crate/clients/**/*.rs` | CLI actions, WASM bindings, PKCS#11 |
| `ffi-exports.instructions.md` | `crate/clients/pkcs11/**/*.rs`, `crate/clients/cng/**/*.rs` | Panic containment, unwind profile, pointer preconditions, and `Once`-guarded tables for cdylibs loaded into foreign hosts |
| `typescript-ui.instructions.md` | `ui/src/**/*.{ts,tsx}` | React 19, Ant Design 5, Tailwind 4, WASM |
| `i18n.instructions.md` | `ui/src/i18n/**/*.{ts,json}` | Locale bundles, parity across every shipped locale, useTranslation/Trans |
| `playwright.instructions.md` | `ui/tests/e2e/**/*.ts` | Playwright E2E test conventions; sync rule 4.16 — E2E test documentation |
| `bash.instructions.md` | `**/*.sh` | Shell scripts, MISE tasks, reusable scripts |
| `mise.instructions.md` | `.mise/**, .github/reusable_scripts/**` | MISE task headers, lib usage, variant flags |
| `github-actions.instructions.md` | `.github/workflows/**, .github/actions/**` | CI/CD YAML conventions |
| `toml.instructions.md` | `**/*.toml` | Cargo.toml, workspace, config TOML |
| `python.instructions.md` | `**/*.py` | Documentation scripts, test helpers |
| `markdown.instructions.md` | `**/*.md` | README, CHANGELOG, skill/instruction docs; sync rule 4.23 — `/ai-docs-audit` after AI instruction or skill changes |
| `docs.instructions.md` | `documentation/**/*.md`, `README.md`, `REPOSITORY.md` | mdBook site (Diátaxis framework); sync rule 4.14 — documentation ⇔ mdBook ⇔ README ⇔ `REPOSITORY.md` |
| `nix.instructions.md` | `nix/**/*.nix` | Nix build expressions, vendor hashes |
| `docker.instructions.md` | `nix/docker.nix`, `nix/k8s-images.nix`, `docker-compose.yml`, `.mise/scripts/docker-compose.yml`, `.mise/scripts/test/pkg/test_docker_image.sh`, `.mise/lib/k8s.sh`, `.mise/tasks/build/docker`, `.mise/tasks/test/pkg/docker`, `.mise/tasks/test/k8s/**`, `charts/cosmian-kms/**/*`, `.github/workflows/packaging-docker.yml` | Docker image build/test (Nix), docker-compose, Helm chart, Kubernetes helpers |
| `mermaid.instructions.md` | `**/*.md` | Mermaid diagram conventions: `<br/>` line breaks, no list markers in node/edge labels, label width limits (no right-edge clipping), supported Markdown subset, no keyword ids, mmdc render check |
| `test-task-readme.instructions.md` | `.mise/tasks/test/**`, `.mise/scripts/test/**` | `.mise/tasks/test/README.md` is the only test-task doc: update the affected task entries and their Mermaid diagrams on every task or script change; sync rule 4.21 |
| `algorithm-docs.instructions.md` | `documentation/docs/hsm_support/algorithm_support.md`, `documentation/docs/certifications_and_compliance/cryptographic_algorithms/algorithms.md`, `crate/hsm/**/*.rs`, `crate/crypto/src/**/*.rs`, `crate/server/src/core/operations/**/*.rs`, `crate/kmip/src/kmip_2_1/kmip_types.rs` | Sync rule 4.22 — the HSM algorithm support matrix and the cryptographic algorithms page change with the code that defines them, and every algorithm or mechanism names its standard (and, for PKCS#11, the version) |
| `database-compatibility.instructions.md` | `crate/server_database/**`, `crate/kmip/src/kmip_0/kmip_types.rs`, `crate/kmip/src/kmip_2_1/kmip_attributes.rs`, `crate/kmip/src/kmip_2_1/kmip_objects.rs`, `crate/kmip/src/kmip_2_1/kmip_types.rs` | Sync rule 4.18 — upgrade, downgrade (N-1), round-trip and mixed-version rules for SQL / Redis-with-Findex / persisted KMIP serde changes |
| `database-replication.instructions.md` | `crate/server_database/**`, `crate/interfaces/src/stores/**`, `**/*.sql` | Cluster (several KMS instances on one database) and multi-region (PostgreSQL Spock, MySQL Galera) decisions to take whenever a database change adds, alters or relies on stored data |
| `diagrams.instructions.md` | `documentation/docs/**/diagrams/*.svg`, `documentation/diagram-kit/**`, `.mise/scripts/bench/architecture/*.svg` | Hand-authored SVG diagrams for the mdBook docs: design tokens, layout rules, accessibility, self-contained SVG, render check |
| `ship-branch.instructions.md` | `.github/skills/ship-branch/**`, `.github/skills/ci-fix/**`, `.github/skills/issue-workflow/**` | Normative git rules for branch, commit, push, pull request and CI follow-up: no commits on protected branches, hooks are never bypassed, no force-push, CI is followed on the pull request head until green |
| `rebase-develop.instructions.md` | `.github/skills/rebase-develop/**` | Normative rules to bring a branch up to date with `origin/develop`: backup branch first, no rewrite of pushed history without the user, submodule-pointer and generated-file conflicts, build and tests after the rebase, no force-push |

Eviden KMS is a high-performance, source available **FIPS 140-3** compliant Key
Management System written in **Rust**. It implements **KMIP 2.1 and 1.4** over HTTP/TLS
and supports AES, RSA, EC, ML-KEM, ML-DSA, SLH-DSA, Covercrypt, and more.

---

## 2. Build, test, and local run

### Build & test cheatsheet

```bash
# ── Build ────────────────────────────────────────────────────────────────
cargo build                          # FIPS mode (default)
cargo build --features non-fips      # non-FIPS: extra algorithms, PQC, Covercrypt

# ── Test (cargo aliases defined in .cargo/config.toml) ───────────────────
cargo test-fips                      # test --lib --tests --workspace
cargo test-non-fips                  # test --lib --tests --workspace --features non-fips
cargo test -p cosmian_kms_server     # single crate
cargo test -p ckms --features non-fips   # ckms binary tests; without non-fips the non-FIPS-gated modules are skipped

# ── Lint ─────────────────────────────────────────────────────────────────
cargo clippy-all                     # clippy --workspace --all-targets --all-features -- -D warnings
cargo format                         # fmt --all -- --check (check-only; exits non-zero if files need reformatting, makes no changes)
cargo fmt --all                      # apply formatting (actually rewrites files — use this in the workflow)

# ── Run locally ──────────────────────────────────────────────────────────
cargo run --bin cosmian_kms -- --database-type sqlite --sqlite-path /tmp/kms-data

# ── Smoke-test (expect 422, not 404) ────────────────────────────────────
curl -s -X POST -H "Content-Type: application/json" -d '{}' http://localhost:9998/kmip/2_1
```

### Cargo aliases (`.cargo/config.toml`)

| Alias           | Expands to                                                       |
| --------------- | ---------------------------------------------------------------- |
| `format`        | `fmt --all -- --check`                                           |
| `build-all`     | `build --workspace --all-targets --all-features --bins`          |
| `test-fips`     | `test --lib --tests --workspace`                                 |
| `test-non-fips` | `test --lib --tests --workspace --features non-fips`             |
| `clippy-all`    | `clippy --workspace --all-targets --all-features -- -D warnings` |

### Database test environment

Start backends with `docker compose up -d`, then set:

| Variable           | Value                                     |
| ------------------ | ----------------------------------------- |
| `KMS_POSTGRES_URL` | `postgresql://kms:kms@127.0.0.1:5432/kms` |
| `KMS_MYSQL_URL`    | `mysql://kms:kms@localhost:3306/kms`      |
| `KMS_SQLITE_PATH`  | `data/shared`                             |

> Redis-findex tests are skipped in FIPS mode.
> `postgres-mtls` and `mysql-mtls` (profile `mtls`), and `jaeger` and `otel-collector` (profile `otel-test`), are not started by a bare `docker compose up -d`. Use `--profile <name>` or name the service, for example `docker compose up -d postgres-mtls`.

### Pre-commit hooks

Never commit without using pre-commit hooks enabled:

```bash
pip install pre-commit conventional-pre-commit
pre-commit install
pre-commit install --install-hooks -t commit-msg
```

Do not ever commit without fixing pre-commit hook errors. Do not use git commit --no-verify or the SKIP environment variable to bypass hooks.

---

## 3. Repository map

### Workspace layout

See the root [Cargo.toml](Cargo.toml) for workspace members and each crate's manifest for its package name. The [submodule declarations](.gitmodules) identify the specification and test-fixture checkouts: `kmip/` holds the specs; `crate/kmip/` holds Rust protocol code.

---

### KMIP request flow

```text
HTTP client
  │
  ▼
crate/server/src/routes/kmip/                 — Actix-web handlers, deserialise TTLV
  │
  ▼
crate/server/src/core/operations/dispatch.rs  — matches TTLV tag → operation function
  │
  ▼
crate/server/src/core/operations/<op>.rs      — one file per KMIP operation
  │
  ▼
crate/server/src/core/kms/mod.rs              — KMS struct (params, database, crypto_oracles, HSM)
  │
  ├── crate/server_database/                  — object & permission stores
  └── crate/crypto/                           — cryptographic primitives
```

Enterprise routes:

- `crate/server/src/routes/aws_xks/` — AWS XKS
- `crate/server/src/routes/azure_ekm/` — Azure EKM
- `crate/server/src/routes/google_cse/` — Google CSE
- `crate/server/src/routes/ms_dke/` — Microsoft DKE

You must always verify that changes related to the KMIP protocol are compliant with the KMIP specifications in the `kmip/` submodule (for example `kmip/v2.1/kmip-spec-v2.1-os.html`; run `git submodule update --init kmip` if absent).

---

### Key file map

| Intent                      | File(s)                                           |
| --------------------------- | ------------------------------------------------- |
| Add/change a KMIP operation | `crate/server/src/core/operations/<operation>.rs` |
| KMIP operation dispatcher   | `crate/server/src/core/operations/dispatch.rs`    |
| KMS struct definition       | `crate/server/src/core/kms/mod.rs`                |
| Server config & CLI flags   | `crate/server/src/config/`                        |
| Server startup              | `crate/server/src/start_kms_server.rs`            |
| OpenSSL provider init       | `crate/server/src/openssl_providers.rs`           |
| HTTP routes                 | `crate/server/src/routes/`                        |
| Middlewares (auth, logging) | `crate/server/src/middlewares/`                   |
| KMIP protocol types         | `crate/kmip/src/`                                 |
| Crypto primitives           | `crate/crypto/src/`                               |
| OpenSSL build script        | `crate/crypto/build.rs`                           |
| DB backend implementations  | `crate/server_database/src/`                      |
| CLI actions (clap commands) | `crate/clients/clap/src/`                         |
| CLI binary entry point      | `crate/clients/ckms/src/`                         |
| WASM bindings               | `crate/clients/wasm/src/`                         |
| Web UI source               | `ui/src/`                                         |
| E2E tests (Playwright)      | `ui/tests/e2e/`                                   |
| E2E test helpers            | `ui/tests/e2e/helpers.ts`                         |

---

### Feature flags

| Flag            | Default | Effect                                                                                       |
| --------------- | ------- | -------------------------------------------------------------------------------------------- |
| _(none / fips)_ | **on**  | FIPS-140-3 mode; only NIST-approved algorithms; loads FIPS provider                          |
| `non-fips`      | off     | Legacy OpenSSL provider, Covercrypt, Redis-findex, PQC CLI module, AES-XTS                   |
| `interop`       | **on**  | Enables extra KMIP interoperability test operations (on by default; do not disable in tests) |
| `insecure`      | off     | Skips OAuth token expiration check and allows self-signed TLS — **dev/test only**            |
| `timeout`       | off     | Makes the server binary expire at a compile-time-chosen date                                 |

Use `--features non-fips` to enable all non-approved algorithms.

---

## 4. Coding rules

**Cardinal rules** — non-negotiable, apply to every change:

- **No `.unwrap()`** in production code. Use `?` propagation everywhere; never ignore errors in tests.
- **No inline feature gating**: put `#[cfg(feature = "non-fips")]` on a function, module, `impl`, struct field, enum variant or match arm. Never wrap statements or blocks inside a function body (`#[cfg(..)] { .. }`, `#[cfg(..)] let ..`, paired `#[cfg(feature..)]`/`#[cfg(not(feature..))]` statements) and never branch on `cfg!(feature = "non-fips")` at runtime: split into two functions with opposite `#[cfg]` and call the right one. About 30 existing files violate this (e.g. `create_key_pair.rs`, `export_get.rs`, `decrypt.rs`): legacy — when you touch one, fix it in the same change.
- **Unsafe code**: every `unsafe` block requires a `// SAFETY:` comment explaining the invariant that makes it sound.
- **Clippy**: zero warnings (`cargo clippy-all`) and zero clippy suppressions in non-test source; tests may use only `#[expect(<lint>, reason = "…")]`. Fix the lint or refactor instead of suppressing. Full policy: `.github/instructions/rust.instructions.md` § Clippy and lint suppression; idioms: `.github/skills/rust-best-practices/SKILL.md`.
- **Tests**: unit tests go in a `#[cfg(test)]` submodule in the same file.
- **Public API**: all public items that are not trivial require `///` doc comments that explain _why_, _constraints_, _non obvious behaviors_, etc. Comments should not be a paraphrase of the code.
- **Pre-commit hooks**: must pass before every commit — never use `--no-verify`.
- **Shipping**: never commit on `develop`/`main`; branch, commit (hooks fixed at the cause, `SKIP` forbidden), push, open the pull request (CI runs only on `pull_request`) and follow CI until green with `/ship-branch` — rules in `.github/instructions/ship-branch.instructions.md`. The PR body links the issue per `/kms-pr-description`.
- **Commit scope**: minimal, focused changes — don't refactor surrounding code alongside a bug fix.
- **Live DB tests**: `docker compose up -d <service>` before running tests that need a backend (postgres :5432, mysql :3306, redis :6379, etc.).
- **Broad feature rollout**: for any feature that spans server + CLI/UI, deliver it in one branch/PR but as independent, separately buildable commits (server, then CLI, then Web UI) — see "Feature rollout order & commit layering" below.
- **Force-push is strictly forbidden**: agents must never force-push, under any circumstance — see "Force-push prohibition" below.
- **Randomness**: every random byte comes from KmsRng; the root clippy.toml bans all other entropy sources and the ban is never suppressed — see .github/instructions/rust.instructions.md § Randomness.
- **Reuse before writing**: before generating code, verify that the implementation does not already exist — first in this workspace (crates, helpers, MISE libs, UI components), then in dependencies already in `Cargo.lock` / `ui/pnpm-lock.yaml`, then in maintained open-source libraries (crates.io, npm, PyPI, Go). Reuse it; write new code only when none fits, and state in the PR/commit why. Adding a new dependency requires the vetting in `.github/instructions/dependencies.instructions.md` (sync rule 4.19). Never reimplement cryptographic primitives, parsers, or protocols that a vetted library provides.
- **Regression test**: every bug fix ships a test that fails before the fix (or the commit message says why that is impossible) — see `rust.instructions.md` § Testing.
- **Positive, negative and edge tests**: every new or changed behavior ships a positive test, a negative test (rejection asserted with the expected error) and edge tests (empty, boundary, malformed, NUL, wrong case, absent versus empty) — see `rust.instructions.md` § Positive, negative and edge tests.
- **KMIP test vectors**: every KMIP behavior change (`crate/kmip/src/`, `crate/server/src/core/operations/`, `crate/server/src/routes/kmip/`) and every integration bug fix ships a non-regression test vector in `test_vectors/` (`/kms-test-vector`); sync rule 4.10 enforces it — see `test-vectors.instructions.md`.
- **CLI tests**: no clap action (subcommand, flag, accepted value or default) is added or changed without Rust integration tests that run the `ckms` binary in `crate/clients/ckms/src/tests/`, committed with the action — see `.github/instructions/rust-cli.instructions.md` § Mandatory and `/ckms-subcommand-test`.
- **SQL**: follow the [SQL placement rules and exceptions](.github/instructions/rust-database.instructions.md#sql-statements-live-in-sql-files).
- **Secrets**: compare in constant time, keep in `Zeroizing`, never log — see `rust-security.instructions.md`.
- **Benchmark threshold**: the `bench:compare` regression threshold is 5% (`.github/workflows/perf-benchmark.yml`) and is a project decision: never raise, split or relax it, exclude benchmarks, or widen the noise rule to turn a benchmark run green. Report the flagged benchmark and its delta instead — see `.mise/tasks/bench/README.md`.
- **Commit subjects**: conventional-commit type + a descriptive subject (`fix(server): reject MAC with wrong length`); never `fix: PR review`, `fix: commit`, `fix: last fixes`.

For idiomatic Rust (ownership, API design, naming, iterators) → run `/rust-best-practices`; KMS-specific rules stay in `.github/instructions/rust.instructions.md`.
For TypeScript/React/Tailwind/WASM conventions → run `/react-ant-patterns`.
For FIPS feature-flag gating discipline, multi-standard algorithm compliance, and key lifecycle → run `/cryptography-review`.

### Credit Efficiency

- Run `/kms-caveman` once as mechanical triage before deeper Rust audits; reuse findings instead of repeating the same scan.
- Select deeper skills from inspected changed code and affected callers. A negative regex result cannot rule out semantic, security, cryptographic, or protocol risk.
- Keep full, release, and pre-release gates complete; use skips only for confirmed inapplicable scope and record the reason.
- Do not claim model selection, latency targets, percentages, or token savings unless the platform supports the measurement and actual usage data was observed.
- `/kms-pr-review` Phase 1 overlaps `/kms-caveman`; if `/kms-caveman` already ran this session, feed its findings into `/kms-pr-review` instead of re-scanning.
- Review and audit reports follow the schema in [`.github/skills/shared/orchestrator-contract.md` §4](.github/skills/shared/orchestrator-contract.md): per-phase `PASS | FAIL | SKIPPED | INCOMPLETE` with evidence; a missing required check is `INCOMPLETE`, never `PASS`.

### Feature rollout order & commit layering

For any feature broad enough to touch both the server and its clients (CLI and/or Web UI),
use **one branch and one PR**, but split the work into **independent commits**, one per layer:

1. **Server commit first.** Implement the server-side change in full (KMIP operation, REST
   route, core logic, database changes). Run the full section 5 workflow (tests, clippy,
   sync rules, changelog) for it.
2. **CLI commit next** (`crate/clients/clap/`, `crate/clients/ckms/`, generated CLI docs).
3. **Web UI commit last** (`ui/src/`, locale files).
4. **Each commit must stand alone**: it builds, passes pre-commit hooks and its own tests, and
   touches only its layer (plus that layer's changelog entry and docs). Never mix layers in one
   commit. Keep CLI and UI functionally in sync as required by `cli-ui-sync.instructions.md`
   across the commits of the same PR.
5. Do not open separate or stacked PRs per layer for the same feature. Commits already pushed
   are never rewritten (see "Force-push prohibition"): if a layer was bundled by mistake,
   leave it and apply the layering to subsequent commits.

### Force-push prohibition

Agents must **never** force-push, under any circumstance, including:

- `git push --force` or `git push --force-with-lease` (or any alias/shortcut for it).
- Deleting and recreating a remote branch to simulate a force-push.
- Rewriting a remote branch/ref via the GitHub web UI or the GitHub REST/GraphQL API
  (e.g. updating a ref non-fast-forward, or using `gh api` to force-update a ref).
- Any other mechanism that rewrites already-pushed remote history.

If local and remote history diverge, merge the remote branch or open a new branch —
never rewrite shared history. This applies to every branch, not just default/protected
branches. Regular (fast-forward) `git push` remains the only permitted way to publish
commits.

---

## 5. Execution workflow

After **every** code-changing prompt, execute the following steps **in order** before declaring done. Do not skip any step, and do not ask the user whether to run them — run them unconditionally.

### 1. Tests (always)

Run only the tests that directly exercise the changed code. Never run the full test suite unless the feature is fully developed and a global sanity check is needed.

```bash
# Example: running tests after editing Redis backend's behavior
docker compose up -d
cargo test -p cosmian_kms_server_database --features non-fips test_db_redis_with_findex
```

Fix every failing test. Never skip or mark tests as `#[ignore]` to make the suite green.

### 2. Test vector (for every behavioral change)

Run `/kms-test-vector` for the guided workflow. Skip only if the change is purely refactoring with no behavioral difference.

### 3. Clippy and formatting (always)

```bash
cargo clippy-all   # zero warnings required
cargo fmt --all    # apply formatting
```

Fix every warning. Never suppress with `#[allow]` / `#[expect]` in new non-test code; tests may use only `#[expect(<lint>, reason = "…")]` (see the Clippy cardinal rule in §4).

### 4. Apply synchronization rules

Run **`/kms-sync-rules`** (or `mise run dev:sync-rules`): it maps the diff through `.github/sync-map.toml` and lists the triggered sub-rules and any missing companion file. The `sync-rules` pre-commit hook prints the same report; the `sync-rules` CI job fails a PR on a missing companion unless a commit carries `Sync-Exempt: <id> <reason>`. The table below is a task-type summary.

| Task type | Sub-rules |
|---|---|
| New/modified KMIP operation | 4.3, 4.10 |
| New/modified REST endpoint | 4.2, 4.10 |
| New/modified CLI command/flag | 4.4, 4.15 |
| New/modified UI feature | 4.1, 4.4, 4.5 (if WASM needed) |
| Non-FIPS-only feature | 4.8 |
| Auth method change | 4.9 |
| Server config/wizard change | 4.6, 4.7 |
| Database backend or persisted KMIP serde type change | 4.18 |
| Cloud provider integration | 4.12 |
| HSM backend | 4.13 |
| Documentation/behavior change | 4.14 |
| Crate, binary or top-level directory added, removed or renamed; OpenSSL version, build, packaging or test prerequisite changed | 4.14 (`REPOSITORY.md`) |
| Playwright E2E test change | 4.16 |
| OpenSSL upgrade | 4.17 |
| `Cargo.lock` or `pnpm-lock.yaml` change | 4.11, 4.19 |
| New or bumped third-party dependency (crate, npm/Python/Go package, base image, action, installer) | 4.19 (+ 4.11 when a lock file changed) |
| Test/script needs a KMS, Auth Verifier or ckms config | 4.20 |
| Test task or `.mise/scripts/test/` script added, renamed, removed or changed | 4.21 |
| Algorithm, KDF or PKCS#11 mechanism added or changed, HSM capability or shared HSM test step changed | 4.22 |
| AI instructions or skills changed (`AGENTS.md`, `CONTRIBUTING.md`, copilot-instructions, `.github/instructions/`, `.github/skills/`) | 4.23 |

> Normative checklists live in the `.github/instructions/*.instructions.md` file each rule names (4.8 lives in `.github/skills/kms-sync-rules/SKILL.md`); the path → rule map is `.github/sync-map.toml`.

### 5. Update SECURITY.md on security-related changes (when applicable)

Update SECURITY.md **only when the security change fixes a vulnerability that was already
shipped in a tagged KMS release (tag `X.Y.Z` or `cosmian-kms-X.Y.Z`)**. The key question is: _were real users exposed?_

- **Released code → update SECURITY.md**: the `Affected` range references real version tags
  (e.g., `from 5.0.0 before 5.23.0`). Add a `COSMIAN-<year>-NNN` entry with severity,
  affected range, fixed-in version, summary, impact, and mitigation. Link to the relevant
  CHANGELOG entry and test vector.
- **Unreleased code → do NOT update SECURITY.md**: if the bug exists only on a branch or
  in code that has never appeared in a tagged release, no users are exposed and no entry
  should be added.

### 6. Post-task self-review (automated)

Run after each task, when diff > 200 lines, or before marking the last todo "completed". Skip only for trivial fixes and one-liners.

1. Run **`/kms-pr-review`** (self-review mode, no argument). It reviews the branch diff in two passes, **applies confirmed fixes automatically**, re-tests, and re-reviews — at most 2 fix cycles — then writes `review-YYYY-MM-DD/final.md`. Scope, security-posture, feature-flag, and diff checks are part of its two passes; do not repeat them by hand.
2. If `/kms-pr-review` stops with NO-GO or `needs-human` findings after its 2 fix cycles, stop and report those findings to the user; do not keep iterating.
3. **PR quality gate** — for significant work (new feature, algorithm, auth change, or diff > 200 lines) also run **`/kms-adversarial-test`** once before the PR is submitted. Skip for trivial fixes and one-liners.

### 7. Updating CHANGELOG.md

Run **`/kms-changelog`** — it reads the branch name, determines the correct file path, and guides the entry format.

> Branch files (`CHANGELOG/<branch-name-with-slashes-as-underscores>.md`) are working documents. At release time `/kms-changelog consolidate <version>` merges them into the hand-maintained root `CHANGELOG.md` and archives them into `CHANGELOG/<version>/`. Outside a release, **do not edit the root `CHANGELOG.md`**.
> The `Security` section of a branch file or of `CHANGELOG.md` lists only issues present in the previous release; a vulnerability introduced and fixed within the same release is never listed. Every Security bullet cites a `COSMIAN-YYYY-NNN` id that exists in `SECURITY.md`; anything without one goes to Bug Fixes, Build or Features. In the root `CHANGELOG.md` every `COSMIAN-YYYY-NNN` id is a link `[COSMIAN-YYYY-NNN](SECURITY.md#<anchor>)` whose anchor is copied from the `SECURITY.md` table of contents (branch files keep the plain id).

Write an entry for any user- or operator-observable change (feature, bug fix, security, behavioural change, breaking change). Skip internal-only changes (formatting, CI, test-only refactors). When in doubt, write one. See the `/kms-changelog` skill for the full criteria and entry format.

> **Tip for agents**: Check `CHANGELOG/<branch>.md` exists before closing the session; if not, create it.

---

## 6. Documentation guidelines

Run **`/docs-writer`** for new or updated documentation pages. Run **`/adr`** for architectural decisions.

Key rules:

- `documentation/docs/` — canonical docs; `documentation/docs/SUMMARY.md` (mdBook) and `documentation/nav.yml` (combined site, PDF) — navigation; keep both in the same order, `nav.yml` wins on order (see `docs.instructions.md`).
- `README.md` — landing page: feature table and short sections linking to the mdBook pages; never copy mdBook content (see `docs.instructions.md`; the `check-readme` hook checks links and integration coverage).
- `REPOSITORY.md` — binaries, crates, top-level directories and build/test from source; update it in the same change as the items it lists (see `docs.instructions.md`).
- `documentation/docs/index.md` mirrors `README.md` sections, images and feature table (see `docs.instructions.md`).
- Every vendor attribute name (a `VENDOR_ATTR_*` constant or an `x-cosmian-*` name) has a row in `documentation/docs/kmip_support/vendor_attributes.md` (8 columns, in the section of its feature); the `check-vendor-attributes` hook and sync rule 4.14 enforce it.
- Integrations: doc file in `documentation/docs/integrations/`, nav in `SUMMARY.md` and `nav.yml`, row in `documentation/docs/integrations/index.md`, item in the README and `documentation/docs/index.md` feature tables — all must match.
- Technical examples: copy from test `assert_eq!` first; live KMS output second; never invent examples.
- Algorithm/OID/spec references: verify against rfc-editor.org (IETF), OASIS (KMIP), csrc.nist.gov (FIPS), oidref.com (ASN.1). Do not rely on training-data recall for spec section numbers or OID values.

---

## 7. Copilot Skills

All team-wide skills are in `.github/skills/`. See `.github/skills/README.md` for the full index.
Prompts matching `.github/copilot-instructions.md` § Automatic skill routing run that skill first.

| Invoke | When |
|--------|------|
| `/issue-workflow` | **Given a GitHub issue** — deterministic issue → PR procedure: scope, plan, **user plan approval (the only interactive step)**, then automated implement through review feedback; reports CI once, never waits for it, never merges |
| `/kms-pr-review` | Mandatory self-review (`AGENTS.md` §5.6) — auto-fixes confirmed findings, ≤ 2 cycles |
| `/kms-pr-description` | Summarize the branch changes into the PR title (Conventional Commits) and description (What / Why / How / Diagram / Tests / Docs) via `gh pr edit` |
| `/kms-adversarial-test` | **Before submitting a significant PR** — adversarial quality gate; run once for significant work (`AGENTS.md` §5.6.3), skip for trivial fixes |
| `/pre-release` | **Before every release** — orchestrates all AI audits, produces go/no-go report |
| `/kms-release-notes <version>` | At release time — write the root `## [X.Y.Z]` entry of `CHANGELOG.md` from `git log` since the last tag, then consolidate the branch files |
| `/ci-fix` | Fix CI failures for a supplied run, HEAD, or the last nightly on develop (`/ci-fix nightly`, fix branch + PR); one batched commit per pass; stops after 3 repeated failures |
| `/ship-branch` | Local changes → branch → commit (pre-commit hooks never bypassed, fixed at the cause) → push → pull request → follow and fix CI with `/ci-fix` until green |
| `/rebase-develop` | Bring the branch up to date with `origin/develop` (non-interactive `git rebase -i`): backup branch, conflicts resolved by rule, build and tests after, never force-pushes |
| `/kms-sync-rules` | After every code change — auto-detects changed files and emits the applicable checklist |
| `/meta-security [path]` | **Comprehensive security audit** — orchestrates all 4 security skills |
| `/security-review [path]` | Before any PR — OWASP, CWE Top 25, 20 vulnerability families, KMIP auth |
| `/cryptography-review [path]` | When touching `crate/crypto/` or algorithm selection — FIPS + BSI + ANSSI |
| `/standards-review [path]` | Verify code against exact text of applicable standards (FIPS, RFC, KMIP, BSI) |
| `/kmip-compliance [op]` | When adding or modifying a KMIP operation |
| `/kms-test-vector` | When creating test vectors (guided workflow) |
| `/kms-test-config` | When a test/script needs a KMS or Auth Verifier config — reuse or add a complete fixture under `test_configs/`; `audit` finds partial inline configs |
| `/kms-db-compat [base-ref]` | When a change touches `crate/server_database/`, `*.sql` or persisted KMIP types — upgrade/downgrade (N-1) verdict per change, SQLite proof in both directions |
| `/ckms-subcommand-test` | **After adding any new `ckms` subcommand or flag (mandatory: no clap action without `ckms` binary tests)** — generates test file, covers happy path + errors + CO-gating, registers module, runs `cargo test -p ckms --features non-fips` |
| `/kms-changelog` | Writing the branch CHANGELOG entry; `/kms-changelog consolidate <version>` at release time merges `CHANGELOG/*.md` into the root `CHANGELOG.md` entry, then archives them into `CHANGELOG/<version>/` |
| `/openapi-endpoint` | When adding a new REST endpoint (full rule 4.2 flow) |
| `/threat-model` | Full STRIDE-A threat model or incremental update |
| `/code-quality [path]` | Full code quality audit — duplication, patterns, Clippy, CI |
| `/rust-review-all [path]` | **Hardcore Rust gate** — runs all 9 review phases, reports in `./review-YYYY-MM-DD/`, go/no-go verdict; report schema in `.github/skills/shared/orchestrator-contract.md` §4 |
| `/refactor-plan` | Before any multi-file refactor |
| `/rust-refactor` | Rust duplication and structural-complexity review (nesting, long functions, bool traps, sentinel values), behavior-preserving |
| `/rust-error-propagation [path]` | Analyze `Result` chains: missed `?`, lost context, `.to_string()` anti-patterns |
| `/rust-async-refactor [path]` | Detect sequential `.await` chains, blocking calls on async paths |
| `/rust-best-practices` | Generic idiom baseline for writing, reviewing, or refactoring Rust (adapted from BeautifulRust) plus a KMS patterns reference |
| `/docs-writer` | For documentation pages (Diátaxis framework) |
| `/docs-diagrams` | Introduction SVG diagram + sequence diagrams for every mdBook page |
| `/adr` | For architectural decisions |
| `/playwright-kms` | For E2E test creation |
| `/react-ant-patterns` | React 19 + Ant Design 5 + Tailwind 4 patterns |
| `/ci-efficiency` | GitHub Actions workflow audit |
| `/kms-docs-verify [all]` | After writing/editing documentation — verify ckms commands, flags, env vars, config keys, versions, links against the code |
| `/ai-docs-audit [all]` | After changing AI instructions or skills (sync rule 4.23) — contradictions, stale facts vs code, drift, duplicates, trigger overlap, bloat |
| `/actix-web-middleware-audit` | When modifying actix-web middleware ordering, `.wrap()`, or extensions in `start_kms_server.rs` |
| `/ci-dedupe` | Audit GitHub Actions workflows for duplicated step sequences across jobs/files |
| `/kms-caveman` | One read-only mechanical Rust triage pass (panic/exit patterns, unchecked arithmetic/indexing, new lint suppressions) before deeper reviews; also the dedicated panic audit (`/kms-caveman [path]`) |
| `/mise` | When writing or editing Bash scripts in `.mise/tasks/`, `.mise/lib/`, or `.mise/scripts/` |
| `/pkcs11-check` | Run the external PKCS#11 battle-test suite (`mise run test:pkcs11:tool`) and interpret its report |
| `/rust-clone-audit` | When writing, reviewing, or refactoring Rust — find avoidable `.clone()` calls |
| `/rust-signature-design` | Classify function parameters and their structs to catch omitted, swapped, or drifting arguments in new signatures |
| `/simplify-code` | After code changes — clarity, reuse, quality, efficiency |

---

## 8. Operational reference

### 8.1 UI-specific rules

**Stack**: React 19 + Vite 7 + Ant Design 5 + Tailwind CSS 4 + Playwright + pnpm

The UI mirrors the `ckms` CLI tool. Every CLI feature must be synced to the Web UI.

For UI coding conventions, WASM integration, FIPS guard, TypeScript strictness → run `/react-ant-patterns`.
For E2E test creation (data-testid, Ant Design Select helpers, FIPS skip) → run `/playwright-kms`.

#### Running UI tests

```bash
# Full end-to-end:
mise run test:ui --variant non-fips

# Manually from ui/:
cd ui && CI=true PLAYWRIGHT_BASE_URL="http://127.0.0.1:5173" pnpm run test:e2e
```

#### UI test layers

| Layer       | Runner     | Location                | Config                           |
| ----------- | ---------- | ----------------------- | -------------------------------- |
| E2E         | Playwright | `ui/tests/e2e/`         | `ui/playwright.config.ts`        |
| Integration | Vitest     | `ui/tests/integration/` | `ui/tests/vitest.int.config.ts`  |
| Unit        | Vitest     | `ui/tests/unit/`        | `ui/tests/vitest.unit.config.ts` |

#### UI actions structure

Follow the route in [App.tsx](ui/src/App.tsx) to its form in [ui/src/actions/](ui/src/actions/).

Update `ui/tests/e2e/README.md` when adding or removing E2E tests.

### 8.2 CI and packaging

#### Entry point

All CI runs go through **MISE** via:

```bash
mise run [task] --variant [fips|non-fips] [args]
```

#### Test tasks (`mise run test:<group>:<name>` or `mise run test:<group>`)

Read the [test task README](.mise/tasks/test/README.md) for flags and prerequisites, the task itself for supported variants, and [ci-paths.toml](.github/ci-paths.toml) for CI test units.

### 8.3 OpenSSL handling

**No external OpenSSL needed.** `crate/crypto/build.rs` downloads, SHA-256-verifies, and builds OpenSSL 3.6.5 (main library) plus the OpenSSL FIPS provider 3.5.9 (`fips.so` in FIPS builds; version pinned in `crate/crypto/openssl_versions.json`, CMVP status in `documentation/docs/certifications_and_compliance/fips.md`) from source into `target/` on first build, and emits `OPENSSL_CONF` and `OPENSSL_MODULES` at compile time via `cargo:rustc-env`.

At runtime, `init_openssl_providers()` in `crate/server/src/openssl_providers.rs` initialises the correct provider once:

- **FIPS**: loads the `fips` provider once, under a `Mutex` (concurrent first calls must not race).
- **non-FIPS**: loads the `legacy` provider on top of the active `default` provider.

Production KMS server initialization must use `init_openssl_providers()` rather than call `Provider::load` or `Provider::try_load` directly. This rule does not apply to test setup.

---

### 8.4 Debugging and common issues

- Enable the adequate level of tracing for a more verbose output, example:

```bash
RUST_LOG="cosmian_kms_server=trace,cosmian_kms_server_database=trace" \
  cargo run --bin cosmian_kms -- --database-type sqlite --sqlite-path /tmp/kms-data
```

Add the failing crate to `RUST_LOG` if the problem originates elsewhere.

- **During debugging**: whenever you add temporary code (a log, a hardcoded value, a
  relaxed auth/CORS/TLS config, a test-only endpoint), mark it immediately with a comment:
  `// TODO: debug — remove before shipping`. This makes residue findable at a glance.
- When working on some feature, run the tests that actually use that feature or (if no direct test) are the most related - Do not run the full test suite to check if a certain new addition is correct.

### 8.5 GitHub CLI usage

**Always use `GH_PAGER=cat`** to prevent `gh` from spawning an interactive pager. The repository is `Cosmian/kms`.

```bash
GH_PAGER=cat gh issue view <number> --repo Cosmian/kms
GH_PAGER=cat gh pr view <number> --repo Cosmian/kms
GH_PAGER=cat gh pr checks <number> --repo Cosmian/kms
GH_PAGER=cat gh run view <run-id> --repo Cosmian/kms --log-failed
```

For chained/stacked branches, use `gh stack view` / `gh stack checkout` / `gh stack submit`
(`github/gh-stack`) to inspect, check out, and open PRs for the stack. **Do not run
`gh stack sync`** — it rebases and force-pushes downstream branches, which the
force-push prohibition (§4) forbids. To update a downstream branch after its upstream
changes, merge instead: `git merge origin/<upstream-branch>` then a regular
`git push origin <downstream-branch>`.

### 8.6 Nix packaging

Deb and RPM packages are built via Nix. Vendor hash files live in `nix/expected-hashes/`.

> **AI agent note — Nix hash mismatch**: When CI reports a hash mismatch, first verify
> that `Cargo.lock` or `ui/pnpm-lock.yaml` actually changed intentionally in this PR.
> If not, revert the lock file. If the change is intentional, **do not renew the hashes**
> and do not edit `nix/expected-hashes/`: the nightly workflow (`generated-nix-hashes.yml`)
> recomputes them. Only a nightly run or an explicit user request may renew them.

---

## 9. AI model compatibility notes

This file is read by all AI coding agents. The rules in sections 4–8 are **non-negotiable**
regardless of which model processes them.

### GitHub Copilot (GPT-based)

- Receives `.github/copilot-instructions.md` automatically in every chat request.
- Receives per-file `*.instructions.md` files automatically when editing matching files.
- Run skills with `/skill-name` in Copilot Chat.

### Claude (Anthropic)

- Reads this file (`AGENTS.md`) and `CLAUDE.md` (symlink to this file) automatically.
- Applies per-file instructions from `.github/instructions/` when instructed.

### Deepseek (DeepSeek-Coder / DeepSeek-V3 / R1)

- Reads `AGENTS.md` as the primary instruction source.
- **Must apply** all rules in section 4 (Cardinal coding rules) unconditionally.
- **Must apply** the per-file instruction file that matches the file being edited (see the index in section 1).
- Do not generate code that uses `.unwrap()`, inline `#[cfg]` in function bodies, or skips Clippy lints.
- Execute the post-change workflow in section 5 after every code change.

### Qwen (Alibaba Cloud)

- Reads `AGENTS.md` as the primary instruction source.
- **Must apply** all rules in section 4 (Cardinal coding rules) unconditionally.
- **Must apply** the per-file instruction file that matches the file being edited (see the index in section 1).
- Do not generate code that uses `.unwrap()`, inline `#[cfg]` in function bodies, or skips Clippy lints.
- Execute the post-change workflow in section 5 after every code change.
- FIPS 140-3 compliance is mandatory: only generate cryptographic code using FIPS-approved algorithms and the patterns in `rust-crypto.instructions.md`.

### Gemini (Google)

- Reads `AGENTS.md` as the primary instruction source.
- Apply all rules in section 4 and the per-file instruction index in section 1.

### All models

If any instruction in this file conflicts with a model's default behaviour or training, **this file takes precedence**. When in doubt, ask for clarification rather than generating code that violates the cardinal rules.
