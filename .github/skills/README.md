# Copilot Skills — Eviden KMS

Team-wide GitHub Copilot skills for the KMS repository.

## Where skills live

| Surface | Location | How to invoke |
|---------|----------|---------------|
| **VS Code Copilot Chat** | `.github/skills/<name>/SKILL.md` | Type `/skill-name` in Chat |
| **Copilot CLI** (`copilot` terminal) | `.github/skills/<name>/SKILL.md` | `/skill-name` in CLI session or auto-invoked by description match |
| **Copilot Cloud Agent** | `.github/skills/<name>/SKILL.md` | Auto-invoked by description match |

**Single source**: all skill content lives in `.github/skills/`. Skills are an [open standard](https://agentskills.io/) that works across VS Code, Copilot CLI, and cloud agents — no wrapper files needed.

---

## Agent decision and verification flow

This flow documents what an agent can show: observable scope, loaded rules, decisions, evidence and outcomes — not private reasoning.

```mermaid
flowchart TD
    Request["Task and acceptance criteria"] --> Scope["Inspect code and affected callers"]
    Scope --> Rules["Load applicable instructions and skills"]
    Rules --> Conflict{"Conflicting guidance?"}
    Conflict -->|Yes| Resolve["Resolve against canonical owners or ask"]
    Resolve --> Rules
    Conflict -->|No| Work["Plan or implement approved scope"]
    Work --> Sync["Check callers and synchronization rules"]
    Sync --> Triage["Reuse or run mechanical triage"]
    Triage --> Reviews["Run applicable semantic and domain reviews"]
    Reviews --> Proof["Compiler checks and behavioral smoke proof"]
    Proof --> Gate{"Complete evidence and no blockers?"}
    Gate -->|No| Fix["Fix and repeat affected checks"]
    Fix --> Work
    Gate -->|Yes| Deliver["Report evidence, skips and limits"]
```

### Rule ownership

| Topic | Canonical owner |
|-------|-----------------|
| Workspace lints | [`Cargo.toml`](../../Cargo.toml) `[workspace.lints]`, [`clippy.toml`](../../clippy.toml) |
| KMS Rust rules | [`rust.instructions.md`](../instructions/rust.instructions.md) plus the matching domain instruction files |
| Generic Rust idioms | [`rust-best-practices/SKILL.md`](rust-best-practices/SKILL.md) |
| Workflow and reporting | [`shared/orchestrator-contract.md`](shared/orchestrator-contract.md) |
| Skill index | this README |

Skills cannot loosen instructions or configured lints. Report an unresolved conflict between peer rules before editing.

### Selecting a review

- `/rust-review-all` — significant or full Rust changes.
- `/code-quality` — quality-only passes or mixed-language changes.
- `/kms-pr-review` — PR verification.
- `/pre-release` — release readiness.

Orchestrators delegate to or reuse specialist skills; they never repeat a whole pipeline. Phase orders and the report schema are in [`shared/orchestrator-contract.md`](shared/orchestrator-contract.md). A focused skip needs inspected evidence; full and release phases keep their requirements.

### What is actually enforced

- Deterministic: the metadata/reference validator (`mise run docs:check-ai`, the pre-commit hook `check-ai-docs` with `--fix`, and the `build-documentation` CI step) and Clippy.
- Semantic: `/ai-docs-audit`, triggered by sync rule 4.23 and by `/kms-pr-review` when a diff touches AI files; a report, not a CI gate.
- Not deterministic: semantic correctness needs an evidence-backed review. No prompt and no green check guarantees agent behavior.
- Where a harness does not auto-attach instruction files, read the rules explicitly; do not assume identical attachment behavior across harnesses.
- Required-status checks and branch protection are repository admin configuration, not workflow YAML.

---

## Skill Index

### Issue → PR Workflow

| Skill | Command | Description |
|-------|---------|-------------|
| **Issue Workflow** | `/issue-workflow <issue#>` | **Entry point for resolving a GitHub issue.** Scope, reproduce, plan, **user plan approval (the only interactive step)**, then automated branch/stack, test-first implement, test, document, run `AGENTS.md` §5, commit, open the PR, report CI status once, handle review feedback (never waits for CI, never merges). |

### Security

| Skill | Command | Description |
|-------|---------|-------------|
| **Meta-Security** | `/meta-security [path]` | **Comprehensive security audit orchestrator.** Invokes `/security-review`, `/cryptography-review`, `/threat-model`, and `/standards-review` in sequence. Produces a unified go/no-go report. |
| Security Review | `/security-review [path]` | OWASP Top 10, CWE Top 25, 20 vulnerability families (injection, memory safety, side-channel, supply chain, business logic, etc.), KMIP authorization, FIPS gating. Full data-flow analysis with patches. |
| Cryptographic Review | `/cryptography-review [path]` | Multi-standard cryptographic audit: FIPS 140-3, BSI TR-02102, ANSSI, NIST SP 800-series. Algorithm allow-list, key sizes, feature-flag gating, OpenSSL provider init, key lifecycle (SP 800-57), multi-standard compliance matrix, academic cryptanalysis cross-check. |
| Standards Review | `/standards-review [path]` | Verify code against exact text of applicable standards (FIPS, NIST SP, RFC, KMIP, PKCS, BSI, ANSSI, OWASP). Every citation is URL-verified — no hallucinated section numbers. Includes per-algorithm compliance checklist. |
| Threat Model | `/threat-model` | STRIDE-A full threat model or incremental update. Pre-seeded with KMS trust boundaries (client → KMIP → HSM/DB). |
| Actix-web Middleware Audit | `/actix-web-middleware-audit` | Audit middleware ordering (LIFO `.wrap()`), Condition guards, request-extension injection in `start_kms_server.rs`. |

### KMIP / Protocol

| Skill | Command | Description |
|-------|---------|-------------|
| KMIP Compliance | `/kmip-compliance [operation]` | Validate a KMIP operation against the spec HTML, dispatch table, type definitions, and access control requirements. |

### Release

| Skill | Command | Description |
|-------|---------|-------------|
| **Pre-Release Gate** | `/pre-release` | **Run before every release.** Orchestrates all AI audit skills (security, FIPS, KMIP, threat model, sync rules, changelog, release notes) and produces a go/no-go report. |
| KMS Release Notes | `/kms-release-notes <version>` | Write the `## [<version>]` entry at the top of the root `CHANGELOG.md` from `git log` since the last tag, then run `/kms-changelog consolidate`. |

### Workflow Automation

| Skill | Command | Description |
|-------|---------|-------------|
| **CI Fix Loop** | `/ci-fix` | Fixes a supplied run, current HEAD, or the last nightly runs on develop (`nightly` mode: fix branch + PR); reads failed jobs, batches fixes into one commit per pass, and follows only the resulting commit's CI. Stops after 3 repeated failures. |
| **Ship Branch** | `/ship-branch` | Takes local changes to green CI: creates the branch, commits with pre-commit hooks on (fixing them, never `--no-verify`), pushes, opens or reuses the pull request, then runs `/ci-fix` until every check is green. Rules: `.github/instructions/ship-branch.instructions.md`. |
| **Rebase on develop** | `/rebase-develop` | Brings the branch up to date with `origin/develop` using a non-interactive `git rebase -i`: backup branch first, conflicts (submodule pointers, generated files) resolved by rule, `cargo clippy-all` and tests afterwards, fixups squashed in place, comparison with the backup. Never force-pushes: a pushed branch is merged, or handed back to the user. Rules: `.github/instructions/rebase-develop.instructions.md`. |
| **KMS Sync Rules** | `/kms-sync-rules` | **Run after every code change.** Auto-detects changed files via `git diff` and maps them to the applicable sync rule numbers (4.1–4.23), pointing to the normative checklist in `.github/instructions/*.instructions.md` for each (auto-applied via `applyTo` when editing a matching file). Only rule 4.8 (non-FIPS gating) has no instruction file and is checked in full by this skill. |
| KMS Test Vector | `/kms-test-vector` | Walk through the full test vector workflow: directory, `manifest.toml` (steps and gating), TTLV steps, generated README. |
| KMS Test Config | `/kms-test-config [audit]` | Reuse or create complete KMS / Auth Verifier / ckms config fixtures under `test_configs/` (commit with the code, verify with the real binary); `audit` flags partial inline configs. |
| KMS Docs Verify | `/kms-docs-verify [all]` | Verify documentation claims (ckms commands, flags, KMS_* env vars, config keys, versions, links, nav, generated files) against the code; every hit is a candidate to fix or justify. |
| KMS Changelog | `/kms-changelog` | Create or update `CHANGELOG/<branch>.md`; `/kms-changelog consolidate <version>` merges all `CHANGELOG/*.md` into the root `CHANGELOG.md` entry, regroups them and archives them into `CHANGELOG/<version>/`. |
| OpenAPI Endpoint | `/openapi-endpoint` | Implement a new REST endpoint: handler → `routes/mod.rs` → `start_kms_server.rs` (LIFO middleware) → `openapi.yaml` → validation tests. |
| **ckms Subcommand Tests** | `/ckms-subcommand-test` | **Run after adding any new `ckms` subcommand or flag; no clap action ships without `ckms` binary tests.** Generates the test file, writes helper functions, covers happy path + error cases + CO-gating, registers the module in `mod.rs`, and runs `cargo test -p ckms --features non-fips`. |
| MISE | `/mise` | Create/modify MISE task and library Bash scripts following `.mise/` conventions. |

### Code Quality

| Skill | Command | Description |
|-------|---------|-------------|
| **Code Quality** | `/code-quality [path]` | Starts with KMS Caveman, then runs applicable Rust, Clippy, MISE, and CI-efficiency checks. Deduplicates ranked findings. |
| KMS Caveman | `/kms-caveman [path]` | Read-only Rust triage for panic hazards (also the dedicated panic/brutal-exit audit), lint suppressions, observed compiler diagnostics, and structural candidates. Not a security review. |
| **Rust Review All** | `/rust-review-all [path]` | KMS Caveman first, then applicable Rust review phases and Clippy; writes `./review-YYYY-MM-DD/SUMMARY.md` with a go/no-go verdict. |
| Rust Best Practices | `/rust-best-practices` | Idiomatic Rust guidance adapted from BeautifulRust (MIT) for KMS: ownership, types and API design, concurrency, unsafe/FFI, documentation, behavioral tests. Includes non-normative KMS patterns reference. |
| Refactor Plan | `/refactor-plan` | Investigate a refactor, produce a phased plan with cargo verification steps. Wait for confirmation before implementing. |
| Rust Refactor | `/rust-refactor` | Review Rust duplication and structural complexity (nesting, long functions, bool-parameter traps, dead code) while preserving behavior; ranked plan before touching code. |
| Rust Signature Design | `/rust-signature-design` | Classify function parameters, flag omitted/swapped/drifting-argument defects, and pick the narrowest struct/enum fix before `clippy::too_many_arguments` fires. |
| Rust Clone Audit | `/rust-clone-audit` | Classify `.clone()`/`.to_owned()`/`.to_vec()` call sites (handle, thread-move, Copy-type, borrow-checker-dodge, API-forced); pick borrow vs. `Arc`/`Rc` vs. `Cow` vs. keep before accepting a clone. |
| Rust Error Propagation | `/rust-error-propagation [path]` | Review fallible Rust paths for missed `?` propagation, error conversion, and lost context. |
| Rust Async Refactor | `/rust-async-refactor [path]` | Detect sequential `.await` chains parallelizable with `tokio::join!`, blocking calls on async paths, unnecessary `Arc/Box::pin`. Report: `./review-YYYY-MM-DD/rust-async-refactor.md`. |
| CI Efficiency | `/ci-efficiency` | Audit GitHub Actions workflows for waste (missing caches, over-broad triggers, no concurrency cancellation). |
| CI Dedupe | `/ci-dedupe` | Audit GitHub Actions workflows for duplicated step blocks; recommend/extract local composite actions under `.github/actions/` to simplify workflow YAML. |
| Simplify Code | `/simplify-code` | Behavior-preserving tidy pass over recently changed code. |

### Pre-Merge / PR Gate

| Skill | Command | Description |
|-------|---------|-------------|
| **KMS PR Review** | `/kms-pr-review [PR#]` | Two-pass diff review; self-review mode auto-applies confirmed fixes (≤ 2 cycles); writes `review-YYYY-MM-DD/final.md`. |
| KMS DB Compat | `/kms-db-compat [base-ref]` | Per-change upgrade / downgrade (N-1) / round-trip / mixed-version verdict for SQL, Redis-with-Findex and persisted KMIP type changes, plus the cluster and multi-region (Spock, Galera) impact; runs the SQLite upgrade and swapped-role downgrade proof. |
| KMS PR Description | `/kms-pr-description [PR#]` | Summarize the real branch diff into the PR title (Conventional Commits) and description (What / Why / How / Diagram / Tests / Docs) with `gh pr edit`; lists only tests actually run. |
| KMS Adversarial Test | `/kms-adversarial-test` | Live adversarial quality gate against a running KMS; once for significant PRs. |

### Documentation

| Skill | Command | Description |
|-------|---------|-------------|
| Docs Writer | `/docs-writer` | Diátaxis expert: Tutorial / How-To / Reference / Explanation. Adapted to `documentation/docs/` + mdBook nav (`SUMMARY.md` + `nav.yml`). |
| Docs Diagrams | `/docs-diagrams` | Introduction SVG diagram + sequence diagrams for every mdBook page; `check_svg_diagrams.py --coverage` lists the pages still missing one. |
| ADR | `/adr` | Create an Architectural Decision Record under `documentation/adr/`. |
| AI Docs Audit | `/ai-docs-audit [all]` | Semantic prompt audit of AGENTS.md, copilot-instructions, instruction files and skills (contradictions, stale facts vs code, drift, duplicates, trigger overlap, bloat); default scope is the AI files changed on the branch, or given paths. Triggered by sync rule 4.23. |

### UI / Frontend

| Skill | Command | Description |
|-------|---------|-------------|
| Playwright KMS | `/playwright-kms` | Create E2E tests: `data-testid`, Ant Design Select portal helpers, regex assertions, FIPS skip pattern. |
| React/Ant Patterns | `/react-ant-patterns` | React 19 + Ant Design 5 + Tailwind 4 + Vite 7 patterns: WASM integration, FIPS guard, TypeScript strict mode. |

### PKCS#11

| Skill | Command | Description |
|-------|---------|-------------|
| PKCS#11 Check | `/pkcs11-check` | External PKCS#11 battle tests via `mise run test:pkcs11:tool`; report interpretation. |

---

## Quick Start

```bash
# Given a GitHub issue: /issue-workflow <issue-number>

# After any code change — always run this first:
# /kms-sync-rules

# Before marking work done (auto-fixes): /kms-pr-review

# New KMIP operation workflow:
# 1. /kmip-compliance <OperationName>   ← spec validation
# 2. /kms-test-vector                   ← create test vectors
# 3. /kms-sync-rules                    ← check what else needs updating
# 4. /kms-changelog                     ← write the changelog entry

# Full Rust quality gate before any significant PR (writes all reports to ./review-YYYY-MM-DD/):
# /rust-review-all

# Quick mechanical Rust triage:
# /kms-caveman crate/server/src/

# Dedicated panic/brutal-exit audit:
# /kms-caveman crate/server/src/core/

# Error propagation audit:
# /rust-error-propagation crate/server/src/

# Security review for security-relevant changes before PR:
# /security-review crate/server/src/core/operations/
# /cryptography-review crate/crypto/src/

# Full security audit (orchestrates all 4 security skills):
# /meta-security

# Standards compliance check:
# /standards-review crate/server/src/core/operations/create.rs

# UI feature workflow:
# /react-ant-patterns    ← coding conventions
# /playwright-kms        ← write E2E tests
# /kms-sync-rules        ← UI sync checklist (rules 4.1, 4.4, 4.5)
```

See [Selecting a review](#selecting-a-review) to choose between the review entry points.

---

## Skill Reference Files

Several skills load detailed guidance from `references/` subdirectories:

### `/threat-model` references

| File | Purpose |
|------|---------|
| `references/threat-model-orchestrator.md` | 10-step workflow, 10 mandatory rules |
| `references/threat-model-output-formats.md` | Templates for all output files |
| `references/threat-model-diagrams.md` | Mermaid DFD shape/color/arrow conventions |
| `references/threat-model-analysis-principles.md` | STRIDE-A, OWASP Top 10, exploitability tiers, false-positive avoidance |

### `/standards-review` references

| File | Purpose |
|------|---------|
| `references/standards-index.md` | Curated index of standards (FIPS, NIST SP, RFC, KMIP, PKCS, BSI, ANSSI, SEC, OWASP) with canonical URLs |
| `references/citation-rules.md` | 8-rule anti-hallucination citation discipline |
| `references/compliance-checklist.md` | Per-algorithm cross-standard compliance matrix |

### Shared references

| File | Purpose |
|------|---------|
| `shared/anti-hallucination.md` | 8-rule anti-hallucination discipline loaded before analysis by `/security-review`, `/cryptography-review`, `/standards-review`, `/meta-security`, `/kms-pr-review` and `/kms-pr-description` |

---

## Adding a New Skill

1. Create `.github/skills/<skill-name>/SKILL.md`
2. Add YAML frontmatter: `name: '<skill-name>'` and `description: '...'`
3. Optionally add resources (scripts, templates, examples) in the same directory
4. Add a row to this README's index table
5. The skill appears immediately as `/<skill-name>` in VS Code Chat, Copilot CLI, and cloud agent
6. Run `mise run docs:check-ai` (also runs as a pre-commit hook).
