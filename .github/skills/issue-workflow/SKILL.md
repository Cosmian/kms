---
name: issue-workflow
description: 'Deterministic end-to-end procedure for resolving a GitHub issue: scope, reproduce (bugs), plan, user plan approval (the only interactive step), branch, test-first implementation, variant/backend/UI testing, documentation, the mandatory AGENTS.md §5 execution workflow (including auto-fixing /kms-pr-review), Conventional Commits, PR creation, a one-shot CI status report, and review-feedback handling. Never waits for CI and never merges. Use whenever given a GitHub issue number or URL to resolve.'
---

# Issue → PR workflow

Every step is mandatory and runs in order. The only user interaction is the plan-approval gate at the end of step 3; everything before it is read-only and everything after it is automated. Do not ask whether to run a step. After approval, stop only on a condition listed in step 13.

This skill is a router: post-implementation checks point to `AGENTS.md` §5 instead of restating it. Coding rules are in `AGENTS.md` §4 and the per-file instruction files in `.github/instructions/`, which apply automatically by path.

Sub-skills invoked after approval never prompt the user: when a sub-skill says to ask, confirm, or wait for approval (`/refactor-plan` step 8, `/adr` Required Inputs, `/docs-writer` steps 1–2, `/kms-changelog` inputs, `/simplify-code` empty scope), take the answer from the approved plan, the issue, and the diff. If the answer cannot be derived, stop (step 13).

## 1. Fetch and scope

- Run `GH_PAGER=cat gh issue view <N> --repo Cosmian/kms --json title,body,labels,assignees,comments,closedByPullRequestsReferences`. Do not use `--comments` alone: it omits the issue body.
- Run `GH_PAGER=cat gh pr list --repo Cosmian/kms --state open --search "<N> in:body"` and check `closedByPullRequestsReferences` for linked PRs. If an open PR already addresses the issue, stop (step 13).
- Category: `bug` if the issue carries the `bug` label, otherwise `enhancement` (`CONTRIBUTING.md` "Issue Lifecycle"). If the issue is unlabeled but describes behavior that contradicts documented behavior, treat it as a `bug` and say so in the PR body.
- Extract the acceptance criteria. For bugs, also extract the reproduction steps, the affected version, and whether that version is a tagged release (needed for `AGENTS.md` §5 step 5, SECURITY.md).
- Stop if an enhancement has no acceptance criteria, or a bug has no reproduction steps, and neither can be derived from linked code or tests.

## 2. Reproduce (bugs only)

- Do steps 3 (plan and approval) and 4 (create the branch) before writing any file, so the failing test never lands on the checked-out branch. Then write a failing test at the lowest layer that shows the bug: unit test in the `#[cfg(test)]` module of the faulty file, otherwise a crate integration test, otherwise a test vector (`/kms-test-vector`). Running only the reporter's steps is allowed when no automated test can express the bug, for example UI-only or packaging bugs.
- Record the result: confirmed (with code path) / not reproduced / insufficient detail.
- If the result is not reproduced or insufficient detail, stop (step 13). Report the attempt and the environment you used.
- Keep the failing test. Step 6 must turn it green, and it ships in the PR as the regression test.

## 3. Plan

Write the plan in the session before you edit code. It must contain:

- **Files**: every file to change, located with `AGENTS.md` §3 "Key file map" and "KMIP request flow".
- **Layers**: which of `crate/server/` / `crate/kmip/`, `crate/clients/`, and `ui/` are touched. If both server or KMIP and clients or UI are touched, list the ordered commit split (step 4).
- **Feature flags**: whether the code is FIPS, non-FIPS-only (`AGENTS.md` §3 "Feature flags"), or both.
- **Test plan**: for each acceptance criterion, a positive test, a negative test and the edge tests (`rust.instructions.md` § Positive, negative and edge tests), with their layer (unit, integration, test vector, `ckms` test, Playwright, Vitest).
- **Docs impact**: the pages from step 7 that change.
- **Security impact**: yes or no for auth, access control, crypto, key material, input parsing, and new network surface. Yes selects the reviews in step 8.
- **Sync rules**: the `AGENTS.md` §5 step 4 task-type rows that will apply.
- **Branch**: the branch name computed per step 4.
- **Skills**: every skill steps 5–8 will invoke, each with the file path or trigger that selected it (use the routing in steps 5–8).
- **Reproduction** (bugs): the failing-test location and layer chosen in step 2.

Route by plan content:

- Multi-file refactor → run `/refactor-plan` now; its plan goes into this plan, and the approval gate below is its confirmation.
- New or changed function signature (public API, KMIP handler, CLI action, cross-crate interface) → run `/rust-signature-design` now and record its verdict per signature.
- Architectural decision (new dependency, storage schema, protocol surface, cross-crate interface) → run `/adr`; derive its required inputs from the issue and plan and include the draft ADR title and decision in the plan. The ADR file is written in step 5.
- New trust boundary or external integration → run `/threat-model` in incremental mode now (read-only analysis); its output is written in step 5.
- New or changed user-visible behavior → draft the `/docs-writer` outline (document type, audience, page path, table of contents) in **Docs impact**; the gate approves it.
- Two or more viable designs whose difference changes user-visible behavior, the API, or the storage format → list them in the plan with a recommendation; the user picks at the gate. Otherwise pick the conservative option and record it.

### Plan approval (mandatory gate)

- Present the full plan to the user and block until an explicit answer. Use the harness's blocking question tool: `xd://propose` / `ask` in OMP, `AskUserQuestion` in Claude Code, `request_user_input` in Codex; fall back to numbered options in chat only when none exists. Options: **Approve**, **Request changes**, **Abort**.
- Request changes → revise the plan, re-run any affected routing skill above, present again. Abort → stop (step 13).
- Before approval: no branch, no file writes, no commits; only steps 1–3 (gh queries, code reading, read-only skills).
- After approval: run steps 4–12 without prompting. A required deviation from the approved files, layers, or user-visible behavior → stop (step 13).

## 4. Rollout and branch

- Run `git status --porcelain`. If it shows uncommitted changes to files related to this issue, stop (step 13). Unrelated pre-existing changes (for example a `test_data` submodule pointer) may stay; never stage them. Stage files by explicit path only. Then run `git fetch origin`.
- `<slug>`: lowercase kebab-case of the issue title, at most 5 words, followed by `-<N>`. Prefix: `fix/` for a bug, `feat/` for an enhancement.
- Create one branch for the issue: `git switch -c <prefix>/<slug> origin/develop`.
- Multiple layers: follow `AGENTS.md` "Feature rollout order & commit layering" in this branch. Commit the complete server layer first, then CLI, then Web UI; each commit must build, pass hooks, and contain only its layer.

## 5. Implement (test-first)

- Write the step 3 tests first and confirm they fail. Then implement until they pass.
- Run the matching domain skill: KMIP operation → `/kmip-compliance`; REST endpoint → `/openapi-endpoint`; test vector → `/kms-test-vector`; `ckms` subcommand or flag → `/ckms-subcommand-test`; a test, script, or smoke run that needs a KMS, Auth Verifier, or ckms config file → `/kms-test-config` (complete fixture in `test_data`, never an inline partial config); UI → `/react-ant-patterns`, plus `/playwright-kms` for E2E; MISE scripts → `/mise`; Rust idioms/design → `/rust-best-practices`; ADR / threat model approved in step 3 → write them now with `/adr` / `/threat-model`.
- Keep the diff to the issue (`AGENTS.md` §4 "Commit scope"). Unrelated defects go into a new issue, not this branch.

## 6. Test

This extends `AGENTS.md` §5 step 1. Run all lines that apply:

- The step 2 regression test and every step 3 test: green.
- Code gated by `non-fips`, or code shared by both variants: run the targeted test with and without `--features non-fips`. Test modules gated by `#[cfg(feature = "non-fips")]` (for example `tests::ttlv_tests`) match 0 tests without that flag; check the `N passed` count is above 0.
- Database code: `docker compose up -d <service>`, then the backend test (`AGENTS.md` §2 "Database test environment").
- CLI: `cargo test -p ckms --features non-fips <test-name>`; without the flag the `non-fips`-gated test modules are not compiled; check the `N passed` count.
- UI: the three layers in `AGENTS.md` §8.1 "UI test layers"; E2E via `mise run test:ui --variant non-fips`.
- PKCS#11: changes under `crate/clients/pkcs11/` or PKCS#11 MISE scripts → `/pkcs11-check` (`mise run test:pkcs11:tool`); record the report summary for the PR body.
- Server-facing change: start `cargo run --bin cosmian_kms -- --database-type sqlite --sqlite-path /tmp/kms-data` and exercise the changed path with `ckms` or `curl`. Record the command and the observed output for the PR body.
- Never `#[ignore]` or delete a failing test to get green.

## 7. Document

Follow `AGENTS.md` §6.

- New or changed user-visible behavior → run `/docs-writer` for the page under `documentation/docs/` using the outline approved in step 3. Add or update the entry in both `documentation/docs/SUMMARY.md` and `documentation/nav.yml` (same order). Integrations also need a row in `documentation/docs/integrations/index.md` and an item in the README feature table (`/docs-writer` step 4).
- CLI flag or server config change: the `generate-docs` pre-commit hook regenerates the CLI and config reference. Commit the regenerated files.
- Public Rust items: `///` docs per `AGENTS.md` §4.
- UI strings: update every locale bundle under `ui/src/i18n/` (`i18n.instructions.md`).
- OpenAPI, test-vector README, and SECURITY.md are covered by `AGENTS.md` §5 steps 4 and 5.
- Any change under `documentation/**` or a `README.md` → run `/kms-docs-verify` on the changed paths and fix every finding.

## 8. Execution workflow and targeted reviews

Nothing is committed or pushed until every item below is done. A skill counts as run only when you read its `.github/skills/<name>/SKILL.md` and executed it; a reasoned-through substitute does not count. Keep a checklist in the session with one line per item: command or skill invoked, result.

1. `AGENTS.md` §5 step 1 (tests), step 2 (`/kms-test-vector`, unless the change is pure refactoring; when it is not applicable, for example a TLS-layer change with no KMIP behavior, record the reason in the PR body), and step 3 (`cargo clippy-all`, `cargo fmt --all`).
2. `AGENTS.md` §5 step 4: run `/kms-sync-rules` and apply the rows it emits.
3. Code-quality reviews, each once and scoped to the changed paths, in this order:
   - Rust files changed → `/kms-caveman <paths>` first; reuse its findings in every later review (including `/kms-pr-review`, per its line 30).
   - Rust diff > 200 lines, or a new feature/algorithm/auth change → `/rust-review-all <paths>` (it covers error propagation, refactor, async, best practices, security, crypto, standards; skip those individual skills here and in item 5 when it ran, and pass its caveman findings rather than re-scanning).
   - Otherwise, for changed Rust: `/rust-error-propagation` when fallible paths or error types changed; `/rust-clone-audit` always; `/rust-async-refactor` when changed code or callers are async or may block; `/rust-refactor` when the diff adds duplicated or deeply nested logic.
   - Any code changed (Rust, TypeScript, shell) → `/simplify-code` on the diff.
   - `.github/workflows/**` or `.github/actions/**` changed → `/ci-efficiency` and `/ci-dedupe` scoped to those files.
   Apply confirmed fixes, then re-run item 1.
4. `AGENTS.md` §5 step 5: decide whether SECURITY.md needs an entry (only when a vulnerability shipped in a tagged release) and record the decision.
5. Targeted reviews, when the step 3 security impact is yes, each once and scoped to the changed paths: `/security-review` for auth, access control, TLS, parsing, or network surface; `/cryptography-review` for `crate/crypto/`, algorithms, or key material; `/actix-web-middleware-audit` for middleware or `.wrap()` changes; `/standards-review` when the code implements an RFC, NIST, KMIP, or PKCS text. Fix confirmed findings, then re-run item 1. Out-of-scope exploitable findings go to the maintainers through a private GitHub security advisory or directly, never a public issue or the PR body; the PR body may only say that out-of-scope findings were reported.
6. `AGENTS.md` §5 step 6: `/kms-pr-review` in self-review mode (auto-fixes, at most 2 cycles). It must leave `review-YYYY-MM-DD/final.md` with a GO verdict. For significant work (new feature, algorithm, auth change, or diff > 200 lines), also run `/kms-adversarial-test` once (`AGENTS.md` §5 step 6.3).
7. `AGENTS.md` §5 step 7: write `CHANGELOG/<branch with / replaced by _>.md` (`/kms-changelog`).

## 9. Commit

- Hooks: `pre-commit install --install-hooks -t pre-commit -t commit-msg -t pre-push` (once per clone). Never use `--no-verify`.
- For a multi-layer feature, commit in the layer order defined in `AGENTS.md` "Feature rollout order & commit layering".
- Each commit must remain independently buildable and limited to its layer.
- Message: Conventional Commits (the `conventional-pre-commit` hook enforces this). Use `fix:` for bugs, `feat:` for enhancements, and `test:`, `docs:`, `refactor:`, `ci:`, `build:`, or `chore:` for commits limited to that kind of change. Add the footer `Refs #<N>`.
- If a hook rewrites files, re-stage and commit again. Once a commit is pushed, never amend or rebase it.

## 10. Push and open the PR

- Pre-push gate: the step 8 checklist is complete, `review-YYYY-MM-DD/final.md` exists with a GO verdict, and the PR body lists each review that ran. If any item is missing, run it now; never push first and review afterwards.
- `git push -u origin <branch>`. Never force-push (`AGENTS.md` "Force-push prohibition").
- Confirm that `CHANGELOG/<branch with / replaced by _>.md` exists and is committed.
- `gh pr create --repo Cosmian/kms --base develop --head <branch> --title "<conventional subject>" --body-file <file>`. The title uses the step 9 Conventional Commits format.
- Then run `/kms-pr-description` on the new PR so the body matches the pushed diff; it keeps the `Fixes`/`Closes #<N>` line.
- The body (`CONTRIBUTING.md` "Pull Requests") contains: the issue link per `/kms-pr-description`; **What / How / Why**; **Tests**, listing the step 6 commands and smoke output; and **Docs**, listing the pages changed.
- It also contains the `/kms-pr-review` verdict from `review-YYYY-MM-DD/final.md` (the file is gitignored, so do not commit it).
- External contributors: sign the CLA when the CLA Assistant bot asks.

## 11. CI status

- Run `GH_PAGER=cat gh pr checks <PR> --repo Cosmian/kms` once, right after the push. Do not wait for pending checks and do not poll.
- If a check has already failed, run `/ci-fix` on the PR head commit as a single pass: its steps 0–6 (commit and push) only, skipping `gh run watch` on pending runs and its step 7 loop. Then stop following CI.
- Report the counts (pass, fail, pending) in the final message.

## 12. Review feedback

- Fetch `GH_PAGER=cat gh pr view <PR> --repo Cosmian/kms --comments` and `GH_PAGER=cat gh api repos/Cosmian/kms/pulls/<PR>/comments --paginate`.
- For each unresolved comment: apply the change, or reply with the reason it was not applied. Comments that raise security concerns trigger the step 8 targeted review for the affected path.
- After changes: re-run `AGENTS.md` §5 steps 1, 3, and 4, plus step 6 if the new diff exceeds 200 lines. Commit per step 9 and push per step 10 (no force). Re-run `/kms-pr-description`. Reply inside each review thread, never as a new top-level PR comment: `GH_PAGER=cat gh api -X POST repos/Cosmian/kms/pulls/<PR>/comments/<comment-id>/replies -f body='<reply with commit SHA>'`. Do not resolve threads on the reviewer's behalf.
- The workflow ends once every comment has a change or a reply. CI is reported at step 11, never awaited. Never merge the PR and never close the issue. Report the PR URL, the CI counts, and any open threads.

## 13. Stop conditions

Report to the user instead of continuing when:

- step 1 scope is unresolved, or an open PR already addresses the issue;
- the issue carries the `Blocked`, `duplicate`, or `question` label;
- step 2 ends with not reproduced or insufficient detail;
- the user requests abort at the step 3 approval gate, or a sub-skill question cannot be answered from the approved plan, issue, or diff;
- implementation must deviate from the approved plan's files, layers, or user-visible behavior;
- step 4 finds uncommitted changes to files related to the issue;
- `/kms-pr-review` ends NO-GO or has `needs-human` findings after 2 fix cycles;
- `/ci-fix` stops after repeated failures with the same root cause;
- a review comment asks for something that contradicts `AGENTS.md` §4 cardinal rules, the force-push prohibition, or FIPS gating.
