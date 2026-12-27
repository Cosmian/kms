---
name: ci-fix
description: 'Fix failures from a supplied GitHub run, the current commit, or the last nightly runs on develop (nightly mode), batch repairs, and verify the resulting runs. Use when CI or the nightly build is failing and needs repair.'
---

# CI Fix Loop

Repair CI for one commit at a time. Read failed jobs only, batch fixes, verify once, push once, then follow runs for the new commit. Do not scan historical branch runs by default.

> **Safety**: this skill commits and pushes code. It never force-pushes, changes branches other than the current one (nightly mode: its own `fix/nightly-ci-<date>` branch), merges, or deletes branches. Follow repository coding rules on each batch.

## Nightly mode (`/ci-fix nightly`)

Use when asked to fix the last nightly CI failures on `develop`. Steps 2–5 and 8 apply unchanged; the rules below replace Steps 0, 1, 6 and 7.

Nightly run set (UTC, all on `develop`): `Nightly Packaging` (`nightly.yml`, 00:00) commits Nix hashes and generated docs with `[skip ci]`, then dispatches `Packaging` (`packaging.yml`, event `workflow_dispatch`). `Ansible collection`, `Benchmark`, `CI` (`main.yml`, 03:00), `Link check` and `RustSec autofix` follow on `schedule`.

**Step 0 (nightly)** — Require a clean working tree; otherwise stop and report. Never commit on `develop`:

```bash
SINCE=$(GH_PAGER=cat gh run list --repo Cosmian/kms --workflow nightly.yml --branch develop --event schedule --limit 1 --json createdAt --jq '.[0].createdAt')
BRANCH="fix/nightly-ci-${SINCE%%T*}"
git fetch origin
git switch "$BRANCH" 2>/dev/null || git switch --no-track -c "$BRANCH" origin/develop
```

**Step 1 (nightly)** — Select the latest nightly set only, never older nights:

```bash
GH_PAGER=cat gh run list --repo Cosmian/kms --branch develop --limit 50 \
  --json databaseId,workflowName,event,status,conclusion,headSha,createdAt \
  --jq "[.[] | select(.createdAt >= \"$SINCE\" and (.event == \"schedule\" or (.event == \"workflow_dispatch\" and .workflowName == \"Packaging\")))]"
```

- Watch runs still in progress with `gh run watch` as in Step 1. Dependabot (`dynamic`) and pull-request runs are out of scope.
- A `Nightly Packaging` failure in `package-and-commit-sbom / Trigger & await packaging CI` only mirrors the dispatched `Packaging` run: read that run's failed jobs, not the wrapper. Its other jobs (Nix hashes, generated docs) fail on their own causes.
- Before editing, confirm each defect is still present on `origin/develop`; skip any a later merge already fixed.
- The scheduled `CI` npm audit fails on any advisory (pull requests fail only on new ones). Reproduce with `mise exec osv-scanner@2.7.0 -- mise run audit:npm`, without `--base`.

**Step 6 (nightly)** — Commit the batch on `$BRANCH`, push, and open one pull request to `develop` if none exists. Never merge it. A batch touching `ui/` dependencies triggers the pre-push `npm-audit` hook, which needs `osv-scanner` on `PATH`:

```bash
mise exec osv-scanner@2.7.0 -- git push -u origin "$BRANCH"
GH_PAGER=cat gh pr view "$BRANCH" --repo Cosmian/kms --json url ||
  GH_PAGER=cat gh pr create --repo Cosmian/kms --base develop --head "$BRANCH" \
    --title "fix(ci): repair nightly failures of ${SINCE%%T*}" \
    --body "<one line per failed nightly run: run URL, root cause, fix>"
```

**Step 7 (nightly)** — Follow the pull request head SHA as in Step 7. Workflows that do not run on `pull_request` are proven by one dispatch on `$BRANCH`, then `gh run watch` on the new run:

- `Packaging` failures: dispatch `nightly.yml`, not `packaging.yml`: it recomputes Nix vendor hashes first (a lock file change in the batch needs that) and pushes `[skip ci]` bot commits to `$BRANCH`. Run `git pull --ff-only` before any further commit.
- Other scheduled workflows: `gh workflow run <file> --repo Cosmian/kms --ref "$BRANCH"` when the file declares `workflow_dispatch`.
- The nightly bot commits on `$BRANCH` are `[skip ci]`, so the pull request head ends with no checks: after `git pull --ff-only`, push one real commit (or dispatch `main.yml`) so the required checks attach to a head that has the regenerated hashes.
- Pull request CI audits npm with `--base` (new advisories only): prove an npm audit fix with `gh workflow run main.yml --repo Cosmian/kms --ref "$BRANCH"`, whose audit runs without `--base`.
- Find the run with `gh run list --repo Cosmian/kms --workflow <file> --branch "$BRANCH" --event workflow_dispatch --limit 1 --json databaseId`.

The final report (Step 8) lists the nightly runs, the pull request URL and the verification runs.

## Step 0 — Establish context

```bash
BRANCH=$(git branch --show-current)
HEAD_SHA=$(git rev-parse HEAD)
```

Confirm the branch is not `main` or `develop`. Stop and ask for confirmation before direct work on either protected branch. Exception: a rerun-only repair (category **Runner lost / infrastructure**, no commit) is allowed on any branch. Nightly mode (above) starts from develop but commits only on its own fix branch.

## Step 1 — Select the run scope

- If the user supplied a run ID or URL, resolve it to `RUN_ID`, inspect only that run, and verify it matches the current branch before editing.
- Otherwise inspect runs for the current branch and exact `HEAD_SHA` only:

  ```bash
  GH_PAGER=cat gh run list \
    --repo Cosmian/kms \
    --branch "$BRANCH" \
    --commit "$HEAD_SHA" \
    --limit 20 \
    --json databaseId,name,status,conclusion,headSha
  ```

- Never fall back to failures from older commits on the branch. If no runs exist for `HEAD_SHA`, report that and stop; the user can provide a run ID/URL.
- For selected runs that are queued or in progress, use `gh run watch <RUN_ID> --repo Cosmian/kms --compact`. Do not poll the branch with a repeated `gh run list` loop.

## Step 2 — Identify failures

Inspect only the selected run set. If no run failed or timed out, report that the selected commit is green and stop.

Group failures with the same root cause. Keep separate causes distinct, but do not re-read duplicate job failures across runs.

## Step 3 — Read failed jobs only

List failed jobs and steps for each failed run:

```bash
GH_PAGER=cat gh run view "$RUN_ID" \
  --repo Cosmian/kms \
  --json jobs \
  --jq '.jobs[] | select(.conclusion == "failure" or .conclusion == "timed_out") | {databaseId, name, steps: [.steps[] | select(.conclusion == "failure" or .conclusion == "timed_out") | {name, number}]}'
```

Fetch logs only for those failed job IDs:

```bash
GH_PAGER=cat gh run view "$RUN_ID" --repo Cosmian/kms --job "$JOB_ID" --log-failed
```

Read the failing step and enough surrounding output to identify the root cause. If insufficient, expand logs for that same failed job only. Do not fetch successful-job or full-run logs by default; avoid truncation that could hide the first error.

If `--log-failed` prints nothing (log expired or runner died), read `gh api repos/Cosmian/kms/check-runs/$JOB_ID/annotations --jq '.[] | {annotation_level, message}'` and the step timeline `gh api repos/Cosmian/kms/actions/jobs/$JOB_ID --jq '.steps[] | {number, name, conclusion, started_at, completed_at}'`.

## Step 4 — Categorize

When `omp-jev-tools` is installed (OMP only — not available in VS Code
Copilot Chat, Copilot CLI, or Copilot Cloud Agent), classify failures the
table below cannot match with `jev_judge` in one batched call: one `noul`
question per unmatched failure, `instructions: "Is this failure flaky or
infrastructure-related rather than a real code defect?"`. Treat `noul > 0.7`
as flaky, `noul < 0.3` as a real defect, and anything between as
undetermined — undetermined failures, and every failure the table already
matches, still go through the table below. Without the tool, use the table
for every failure.

| Category | Indicators | Fix strategy |
| ---------- | ----------- | -------------- |
| **Formatting** | `error: would reformat` / `cargo fmt` / `rustfmt` | `cargo fmt --all` |
| **Clippy warning** | `error[clippy::...]` / `-D warnings` | Fix lint, then required Clippy verification |
| **Compile error** | `error[E...]` / `could not compile` | Read error, fix source |
| **Test failure** | `test ... FAILED` / assertion / panic | Read failing test output, fix logic |
| **Dependency audit** | `cargo deny` / `cargo audit` / `cargo machete` | Upgrade vulnerable deps; remove unused deps; use only justified exceptions |
| **Nix hash mismatch** | `hash mismatch` / `got: sha256-` | Do not renew it. If a lock file changed intentionally, the nightly build recomputes the hashes (`lockfile-hashes.instructions.md`); otherwise revert the lock file change |
| **Docker/packaging** | packaging-job failure | Inspect the failing Docker/package path only |
| **Runner lost / infrastructure** | Annotation `The hosted runner lost communication with the server` or `The runner has received a shutdown signal`; failed step has `conclusion: null` and no log | Confirm the same job passed on an earlier run whose diff to this commit does not touch the job's inputs, then `gh run rerun $RUN_ID --repo Cosmian/kms --failed` once and watch it. No commit. If it recurs on the rerun, investigate that step's memory/disk use instead of rerunning. |
| **Benchmark regression** | `Compare against last release` / `bench:compare` lists `REGRESSION` | Keep the 5% threshold: never raise, split or relax it, exclude benchmarks, or widen the noise rule. Report the benchmark id, its delta and whether the same id recurs on other nights; fix only a real code regression. |
| **Flaky test** | intermittent failure | Re-run the affected test; investigate if repeatable |

Fix fast deterministic failures (formatting/Clippy) first when they block diagnosis of later failures.

## Step 5 — Batch fixes and verify

Inspect only files implicated by the failed steps. Apply all confirmed fixes for the selected commit as one repair batch; do not commit/push once per category.

Use the narrowest relevant verification for each fix:

- Rust source change: run `cargo clippy-all`, `cargo fmt --all`, and the targeted test(s) for changed behavior once after the batch. These required project checks are not skipped; avoid rerunning them after each individual hunk.
- Nix hash mismatch after a lock file change: no commit; hashes are renewed by the nightly build only.
- Workflow, shell, Docker, or packaging change: run the failing job's relevant local check where available.
- Dependency audit: inspect existing `deny.toml` exceptions; upgrade affected crates or use only a justified, time-limited exception.
- `cargo machete`: remove confirmed unused dependencies after checking conditional and target-specific usage.

```bash
# Example: targeted behavioral verification
cargo test -p <affected_crate> <test_name>
```

For Nix hash mismatches, never update `nix/expected-hashes/` or run `mise run release:update-hashes`: the nightly build does it (unless the user explicitly asks).

## Step 6 — Commit and push

After the batch passes required local checks, stage only the fix hunks and make one conventional commit for this repair batch:

```bash
git add -p
git commit -m "fix(<scope>): <description>"
git push origin "$BRANCH"
```

- Use `fix(fmt):` for formatting-only changes, `fix(clippy):` for lint-only changes, `fix(ci):` for workflow/hash/packaging fixes, or `fix(<crate>):` for source/test fixes.
- Never use `--no-verify` or any force-push option.

## Step 7 — Follow the new commit

After pushing, set `HEAD_SHA=$(git rev-parse HEAD)` and return to Step 1. Query only runs for this new SHA.
If GitHub has not registered a run, wait once briefly and query that SHA again; if still absent, report it as pending instead of polling indefinitely.

**Loop termination:**

- **Stop** when all selected runs for the current SHA succeed.
- **Continue** on a failure for that SHA; inspect failed jobs only.
- **Abort and report** after the same failure category recurs three times without a distinct fix.

## Step 8 — Final report

Report only the selected commit's CI runs:

```markdown
## CI Fix Summary — <branch> — <head SHA>

| Run | Workflow | Status |
|-----|----------|--------|
| <id> | <workflow> | ✅ |

### Fixes applied

| Commit | Category | Description |
|--------|----------|-------------|
| <sha> | <category> | <description> |

### Iterations: <N>
```
