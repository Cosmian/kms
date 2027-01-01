# Eviden KMS — Copilot Chat Instructions

Eviden KMS is a high-performance, source-available **FIPS 140-3** Key Management System
written in **Rust**. It implements **KMIP 2.1 and 1.4** over HTTP/TLS (Actix-web) and
supports AES, RSA, EC, ML-KEM, ML-DSA, SLH-DSA, Covercrypt, and more.

For autonomous agent work, full instructions are in `AGENTS.md`.
For the skills index, see `.github/skills/README.md`. Skills live in `.github/skills/`.

Per-file coding rules are in `.github/instructions/` and are applied automatically by
agents when editing matching file types (`applyTo` in each file's YAML frontmatter):

| Instruction file | Applies to |
|-----------------|------------|
| `rust.instructions.md` | `**/*.rs` |
| `rust-server.instructions.md` | `crate/server/**/*.rs` |
| `rust-crypto.instructions.md` | `crate/crypto/**/*.rs` |
| `rust-kmip.instructions.md` | `crate/kmip/**/*.rs` |
| `rust-security.instructions.md` | `crate/**/*.rs` |
| `rust-database.instructions.md` | `crate/server_database/**/*.rs` |
| `database-tables.instructions.md` | `**/*.sql` |
| `ui-routes.instructions.md` | `ui/src/App.tsx`, `ui/src/menuItems.tsx`, `ui/src/actions/**/*.tsx`, `ui/src/pages/**/*.tsx` |
| `routes.instructions.md` | `crate/server/src/routes/**/*.rs`, `crate/server/documentation/openapi.yaml` |
| `kmip-operations.instructions.md` | `crate/kmip/src/**/*.rs`, `crate/server/src/core/operations/**/*.rs` |
| `cli-ui-sync.instructions.md` | `crate/clients/clap/**/*.rs`, `crate/clients/ckms/**/*.rs`, `ui/src/actions/**/*.ts`, `ui/src/actions/**/*.tsx` |
| `wasm.instructions.md` | `crate/clients/wasm/**/*.rs` |
| `server-config.instructions.md` | `crate/server/src/config/**/*.rs` |
| `middlewares.instructions.md` | `crate/server/src/middlewares/**/*.rs`, `crate/server/src/config/wizard/auth_wizard.rs` |
| `test-vectors.instructions.md` | `test_vectors/**`, `crate/test_kms_server/**/*.rs` |
| `test-configs.instructions.md` | `**/*.sh`, `.mise/**`, `crate/test_kms_server/**/*.rs`, `crate/**/tests/**/*.rs`, `crate/server/src/config/**/*.rs`, `test_configs/**`, `test_data/spire/config/**` |
| `lockfile-hashes.instructions.md` | `Cargo.lock`, `ui/pnpm-lock.yaml` |
| `cloud-providers.instructions.md` | `crate/server/src/routes/aws_xks/**`, `crate/server/src/routes/azure_ekm/**`, `crate/server/src/routes/google_cse/**`, `crate/server/src/routes/ms_dke/**` |
| `hsm.instructions.md` | `crate/hsm/**/*.rs` |
| `openssl-build.instructions.md` | `crate/crypto/build.rs` |
| `dependencies.instructions.md` | `**/Cargo.toml`, `Cargo.lock`, `supply-chain/**`, `deny.toml`, `.cargo/audit.toml`, `ui/package.json`, `ui/pnpm-lock.yaml`, `crate/clients/wasm/package.json`, `**/requirements*.in`, `**/requirements*.txt`, `**/go.mod`, `**/go.sum`, `**/Dockerfile*`, `.github/dependabot.yml`, `.github/workflows/**`, `.github/actions/**` |
| `rust-cli.instructions.md` | `crate/clients/**/*.rs` |
| `ffi-exports.instructions.md` | `crate/clients/pkcs11/**/*.rs`, `crate/clients/cng/**/*.rs` |
| `typescript-ui.instructions.md` | `ui/src/**/*.{ts,tsx}` |
| `i18n.instructions.md` | `ui/src/i18n/**/*.{ts,json}` |
| `playwright.instructions.md` | `ui/tests/e2e/**/*.ts` |
| `bash.instructions.md` | `**/*.sh` |
| `mise.instructions.md` | `.mise/**, .github/reusable_scripts/**` |
| `github-actions.instructions.md` | `.github/workflows/**, .github/actions/**` |
| `toml.instructions.md` | `**/*.toml` |
| `python.instructions.md` | `**/*.py` |
| `markdown.instructions.md` | `**/*.md` |
| `docs.instructions.md` | `documentation/**/*.md`, `README.md`, `REPOSITORY.md` |
| `nix.instructions.md` | `nix/**/*.nix` |
| `docker.instructions.md` | `nix/docker.nix`, `nix/k8s-images.nix`, `docker-compose.yml`, `.mise/scripts/docker-compose.yml`, `.mise/scripts/test/pkg/test_docker_image.sh`, `.mise/lib/k8s.sh`, `.mise/tasks/build/docker`, `.mise/tasks/test/pkg/docker`, `.mise/tasks/test/k8s/**`, `charts/cosmian-kms/**/*`, `.github/workflows/packaging-docker.yml` |
| `mermaid.instructions.md` | `**/*.md` |
| `test-task-readme.instructions.md` | `.mise/tasks/test/**`, `.mise/scripts/test/**` |
| `database-compatibility.instructions.md` | `crate/server_database/**`, `crate/kmip/src/kmip_0/kmip_types.rs`, `crate/kmip/src/kmip_2_1/kmip_attributes.rs`, `crate/kmip/src/kmip_2_1/kmip_objects.rs`, `crate/kmip/src/kmip_2_1/kmip_types.rs` |
| `database-replication.instructions.md` | `crate/server_database/**`, `crate/interfaces/src/stores/**`, `**/*.sql` |
| `diagrams.instructions.md` | `documentation/docs/**/diagrams/*.svg`, `documentation/diagram-kit/**`, `.mise/scripts/bench/architecture/*.svg` |
| `ship-branch.instructions.md` | `.github/skills/ship-branch/**`, `.github/skills/ci-fix/**`, `.github/skills/issue-workflow/**` |
| `rebase-develop.instructions.md` | `.github/skills/rebase-develop/**` |
| `algorithm-docs.instructions.md` | `documentation/docs/hsm_support/algorithm_support.md`, `documentation/docs/certifications_and_compliance/cryptographic_algorithms/algorithms.md`, `crate/hsm/**/*.rs`, `crate/crypto/src/**/*.rs`, `crate/server/src/core/operations/**/*.rs`, `crate/kmip/src/kmip_2_1/kmip_types.rs` |

---

## Key directories

See [Cargo.toml](../Cargo.toml) for workspace members and the [repository map](../AGENTS.md#3-repository-map) for implementation entry points.

---

## Build and test

```bash
cargo build                          # FIPS mode (default)
cargo build --features non-fips      # non-FIPS: PQC, Covercrypt, AES-XTS
cargo clippy-all                     # zero warnings required
cargo fmt --all                      # apply formatting
cargo test -p <crate>                # targeted test (preferred)
cargo test-fips                      # workspace lib + integration tests (FIPS)
cargo test-non-fips                  # workspace lib + integration tests (non-FIPS)
```

No external OpenSSL needed — `crate/crypto/build.rs` downloads and builds OpenSSL 3.6.5 plus the OpenSSL 3.5.9 FIPS provider.

---

## Cardinal coding rules

- No `.unwrap()` in production code — use `?` propagation.
- `#[cfg(feature = "non-fips")]` on a function, module, `impl`, struct field, enum variant or match arm; never on statements/blocks inside a function body, never `cfg!(..)` at runtime.
- Every `unsafe` block requires a `// SAFETY:` comment.
- Zero Clippy warnings and zero clippy suppressions in non-test source; tests may use only `#[expect(<lint>, reason = "…")]` — fix the lint instead (see `rust.instructions.md` § Clippy and lint suppression; idioms: `.github/skills/rust-best-practices/SKILL.md`).
- Unit tests go in a `#[cfg(test)]` submodule in the same file.
- All public items require `///` doc comments.
- Minimal, focused commits — never refactor unrelated code alongside a bug fix.
- Randomness: every random byte comes from `KmsRng`; the root `clippy.toml` bans all other entropy sources and the ban is never suppressed — see `.github/instructions/rust.instructions.md` § Randomness.
- Reuse before writing: before generating code, check the workspace, then locked dependencies, then maintained open-source libraries; reuse what exists and justify new code in the PR/commit. New dependencies need sync rule 4.19 vetting; never reimplement crypto primitives, parsers or protocols a vetted library provides (see `AGENTS.md` §4).
- Regression test: every bug fix ships a test that fails before the fix (or the commit message says why not).
- KMIP test vectors: every KMIP behavior change and every integration bug fix ships a non-regression vector in `test_vectors/` (sync rule 4.10, `/kms-test-vector`).
- Positive, negative and edge tests: every new or changed behavior ships a positive test (valid input accepted), a negative test (invalid or forbidden input rejected with the expected error) and edge tests (empty, boundary, malformed, NUL, wrong case, absent versus empty) — see `.github/instructions/rust.instructions.md` § Positive, negative and edge tests.
- CLI tests: no clap action (subcommand, flag, accepted value or default) is added or changed without Rust integration tests that run the `ckms` binary in `crate/clients/ckms/src/tests/`, committed with the action — see `.github/instructions/rust-cli.instructions.md` § Mandatory and `/ckms-subcommand-test`.
- SQL: follow the [SQL placement rules and exceptions](instructions/rust-database.instructions.md#sql-statements-live-in-sql-files).
- Secrets: compare in constant time, keep in `Zeroizing`, never log — see `.github/instructions/rust-security.instructions.md`.
- Benchmark threshold: the `bench:compare` regression threshold is 5% and is a project decision — never raise, split or relax it, exclude benchmarks, or widen the noise rule to turn a benchmark run green; report the flagged benchmark and its delta instead (`.mise/tasks/bench/README.md`).
- Commit subjects: conventional-commit type + descriptive subject; never `fix: PR review`, `fix: commit`.

Documentation: `documentation/docs/index.md` mirrors `README.md`, and every vendor attribute has a row in `vendor_attributes.md` (sync rule 4.14); see `docs.instructions.md`.

## Feature rollout order & commit layering

For any feature spanning server + CLI/UI: use one branch and one PR, but make independent
commits per layer, in this order: **server** (`crate/server/`, `crate/kmip/`), then **CLI**
(`crate/clients/`), then **Web UI** (`ui/`). Each commit must build and pass hooks on its own
and must not mix layers. Do not open separate or stacked PRs per layer. Pushed commits are
never rewritten (see force-push prohibition below): if a layer was bundled by mistake, leave
it and apply the layering to subsequent commits.

## Shipping (branch → commit → push → CI)

Never commit on `develop`/`main`; never bypass pre-commit or pre-push hooks (`--no-verify`, `SKIP`): fix them at the cause. CI runs only on `pull_request`, so open the PR and follow it until green. The PR body links the issue per `/kms-pr-description`. Use `/ship-branch`; rules in `.github/instructions/ship-branch.instructions.md`.

## Force-push prohibition

Agents must **never** force-push, under any circumstance — no `git push --force`/
`--force-with-lease`, no delete-and-recreate of a remote branch, and no rewriting a
remote ref via the GitHub web UI or REST/GraphQL API. If history diverges, merge or
branch again; never rewrite shared history. Applies to every branch.

---

## Skills (slash commands in Copilot Chat)

| Command | When to use |
|---------|-------------|
| `/issue-workflow` | Entry point for resolving a GitHub issue — scope, plan, **user plan approval**, then automated implement, test, document, §5 workflow, PR, one-shot CI status, review feedback |
| `/kms-sync-rules` | After every code change — maps the diff via .github/sync-map.toml; CI fails on missing companions (exempt: Sync-Exempt: <id> <reason> trailer) |
| `/kms-test-config` | When a test/script needs a KMS or Auth Verifier config — reuse/create complete fixtures under `test_configs/` |
| `/kms-db-compat` | When a change touches crate/server_database/, *.sql or persisted KMIP types — upgrade/downgrade (N-1) verdict per change |
| `/kms-docs-verify` | After writing/editing documentation — verify ckms commands, flags, env vars, config keys, versions, links against the code |
| `/ai-docs-audit` | After changing AI instructions or skills (sync rule 4.23) — contradictions, stale facts vs code, drift, duplicates, trigger overlap, bloat |
| `/rust-review-all` | **Full Rust quality gate** — KMS Caveman first, then applicable reviews and reports in `./review-YYYY-MM-DD/` (report schema: `.github/skills/shared/orchestrator-contract.md` §4) |
| `/kms-caveman [path]` | One read-only mechanical Rust triage pass before deeper Rust reviews; also the dedicated panic/brutal-exit scan. Not a substitute for semantic or security review |
| `/meta-security` | **Comprehensive security audit** — orchestrates all 4 security skills |
| `/security-review` | Before PRs affecting security-sensitive flows; only verified static UI/assets or documentation may use the incremental skip gate |
| `/cryptography-review` | When touching `crate/crypto/` or algorithm selection |
| `/standards-review` | Verify code against exact text of applicable standards |
| `/kmip-compliance` | When adding/modifying a KMIP operation |
| `/rust-best-practices` | Generic Rust idiom baseline (adapted from BeautifulRust) plus KMS patterns reference |
| `/rust-refactor` | Rust duplication and structural-complexity review, behavior-preserving |
| `/rust-error-propagation` | Audit `Result` propagation chains |
| `/react-ant-patterns` | UI coding conventions |
| `/ckms-subcommand-test` | **After adding a `ckms` subcommand or flag** (mandatory: no clap action without `ckms` binary tests) — write + run integration tests |
| `/kms-pr-review` | Mandatory self-review — two-pass diff review that auto-applies confirmed fixes (≤ 2 cycles) |
| `/kms-pr-description` | Summarize the branch changes into the PR title (Conventional Commits) and description (What / Why / How / Diagram / Tests / Docs) via `gh pr edit` |
| `/kms-changelog` | Writing the branch CHANGELOG entry; `consolidate <version>` merges `CHANGELOG/*.md` into the root `CHANGELOG.md` entry and archives them into `CHANGELOG/<version>/` |
| `/threat-model` | STRIDE-A threat model |
| `/ci-fix` | Fix CI failures for a supplied run/job URL, HEAD, or the last nightly on develop (`/ci-fix nightly`); reruns lost hosted runners |
| `/ship-branch` | Local changes → branch → commit (hooks on, fixed at the cause) → push → pull request → follow and fix CI until green |
| `/rebase-develop` | Update the branch from `origin/develop` (backup, rebase, resolve, build, test); never force-pushes |
| `/docs-diagrams` | Introduction SVG diagram + sequence diagrams for every mdBook page; `check_svg_diagrams.py --coverage` lists the gaps |

## Automatic skill routing

When a prompt matches a trigger below, read `.github/skills/<skill>/SKILL.md` and apply it to the matching part of the request before anything else; rows are in priority order. OMP sessions inject the skill automatically (`.omp/extensions/jev-orchestrator.ts`). Triggers are case-insensitive regexes in the JavaScript/Python common subset; write alternation as `\|`.

| Skill | Trigger |
|---|---|
| `/ci-fix` | `github\.com/Cosmian/kms/actions/runs/\d+` |
| `/ci-fix` | `\b(fix\|repair)\s+(the\s+)?ci\b` |
| `/ci-fix` | `\bnightly\b.*\b(ci\|builds?\|runs?\|failures?)\b` |
| `/ship-branch` | `\b(ship\s+(this\|the\s+branch\|my\s+changes)\|(create\|make\|new)\s+(a\s+)?(git\s+)?branch\b.*\bcommit\b.*\bpush\b)` |
| `/rebase-develop` | `\b(rebase\b(.*\b(on\|onto))?\s+(origin/)?develop\|(update\|bring)\s+(\w+\s+)?branch\b.*\b(from\|with)\s+(origin/)?develop\|behind\s+(origin/)?develop\|git\s+rebase\s+-i)` |
| `/issue-workflow` | `github\.com/Cosmian/kms/issues/\d+` |
| `/issue-workflow` | `\b(resolve\|fix\|implement)\s+(github\s+)?issue\s+#?\d+` |
| `/kms-pr-description` | `\bpr\s+(description\|title)\b` |
| `/kms-pr-review` | `\breview\s+(this\s+\|the\s+\|my\s+)?(pr\|pull request\|diff\|branch)\b` |
| `/kms-release-notes` | `\brelease notes\b` |
| `/pre-release` | `\bpre-?release\s+(gate\|check\|audit)\b` |
| `/kms-changelog` | `\bchangelog\b` |
| `/meta-security` | `\b(full\|complete\|meta)[- ]security audit\b` |
| `/threat-model` | `\bthreat[- ]model` |
| `/kms-test-vector` | `\b(create\|add\|new)\b.*\btest vectors?\b` |
| `/kms-adversarial-test` | `\badversarial test` |
| `/docs-diagrams` | `\b(intro\w*\|overview)\s+(svg\s+)?diagrams?\b` |
| `/docs-diagrams` | `\bdiagrams?\b.*\b(mdbook\|doc(s\|umentation)?\s+pages?)\b` |
| `/kms-db-compat` | `\b(downgrad\w*\|rollback\|roll back\|backward[- ]compat\w*\|mixed[- ]version\|rolling upgrade)\b.*\b(database\|db\|schema\|sql\w*\|postgres\w*\|mysql\|mariadb\|redis)\b` |
| `/kms-db-compat` | `\b(database\|db\|schema)\s+(upgrade\|migration)\b` |
| `/kms-db-compat` | `\b(multi[- ]region\|spock\|galera\|pgedge\|cluster mode\|replication set)\b` |
| `/adr` | `\barchitectural decision record\b` |
| `/ai-docs-audit` | `\b(prompt[- ]audit\|(audit\|review)\s+(the\s+)?(agents\.md\|copilot[- ]instructions\|(ai\s+)?(instructions\|skills\|prompts\|skill files))\b(?!.*\bfor\s+(security\|kmip\|crypto\w*\|fips))\|(contradictions\|drift)\b.*\b(agents\.md\|skills?\|instructions))` |

## Credit-Saving Strategies

- Run `/kms-caveman` once before deeper Rust audits and reuse its findings; do not repeat overlapping mechanical scans.
- Gate specialized reviews on inspected diff scope and affected callers. A clean mechanical scan does not justify skipping security, crypto, or protocol reasoning.
- Full, release, and pre-release gates override focused-scope skips. State why any skill was inapplicable.
- Skills cannot select a model or guarantee latency. Do not claim token/percentage savings without observed usage data.
- `/kms-pr-review` Phase 1 overlaps `/kms-caveman`; if `/kms-caveman` already ran this session, feed its findings into `/kms-pr-review` instead of re-scanning.
- Review and audit reports follow the schema in `.github/skills/shared/orchestrator-contract.md` §4: per-phase `PASS | FAIL | SKIPPED | INCOMPLETE` with evidence; a missing required check is `INCOMPLETE`, never `PASS`.
