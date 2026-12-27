---
name: ship-branch
description: 'Take the current working-tree changes from local to green CI: create a branch, commit without bypassing pre-commit hooks (fixing them), push, open or reuse the pull request, then follow and fix CI with /ci-fix until every check is green. Use when asked to branch, commit, push and follow CI, or to ship the current changes.'
---

# Ship Branch

Local changes → branch → commit → push → pull request → CI green. The normative rules (naming, hooks, push, force-push ban, stop conditions) are in `.github/instructions/ship-branch.instructions.md`; read it first. This skill never merges, never force-pushes, never bypasses a hook.

## When to Use

- "Create a branch, commit, push and follow CI until it is green", "ship this", "push my changes and fix CI".
- Code is finished and verified locally. For an issue, `/issue-workflow` owns the scope and review gates and reaches this flow at its commit/push steps.
- Skip: nothing to commit, or the user wants only one of the steps (do just that step by the same rules).

## Step 1 — Inspect

```bash
git status --porcelain
git branch --show-current
git fetch origin
git log --oneline origin/develop..HEAD
```

- No changes and no unpushed commits → stop and report.
- Decide what belongs to this change. Unrelated files (submodule pointers, other agents' edits) stay unstaged.
- AGENTS.md §5 applies before committing: the tests, clippy, fmt, sync rules and branch changelog for this change must be done. Missing ones → run them now (`/kms-sync-rules`, `/kms-changelog`); do not push first.

## Step 2 — Branch

Per the instruction file: stay on a non-protected branch; on `develop`/`main` run `git switch -c <type>/<slug>` (carries local changes when `develop` equals `origin/develop`, otherwise stop). Derive `<type>` from the diff and `<slug>` from the change; confirm the name in the final report only.

## Step 3 — Commit (hooks on, fix them)

```bash
ls -l .git/hooks/pre-commit .git/hooks/commit-msg .git/hooks/pre-push   # a missing one is run by hand (Steps 3-4)
git add -- <explicit paths>
# pre-commit hook missing: pre-commit run --files $(git diff --cached --name-only)
git commit -m "<type>(<scope>): <descriptive subject>" -m "<body: why, not what>"
```

Loop until the commit succeeds:

1. Hook modified files → inspect the diff, `git add -- <those paths>`, commit again.
2. Hook reported an error → fix the root cause in the code (formatting: `cargo fmt --all`; Clippy: fix the lint; commit message: rewrite to Conventional Commits). Never `--no-verify`, `SKIP`, or a suppression to silence it.
3. Same hook, same error after one fix attempt → stop and report the hook output.

Layered feature (server + CLI + UI): one commit per layer, `AGENTS.md` "Feature rollout order & commit layering".

## Step 4 — Push

```bash
git push -u origin "$(git branch --show-current)"
```

Pre-push hooks may run clippy, audits and UI checks for minutes; use a long timeout. This checkout may have no `.git/hooks/pre-push` (the global `core.hooksPath` hook only delegates to a local one): then run `pre-commit run --hook-stage pre-push --from-ref origin/develop --to-ref HEAD` first. A failure is fixed at its cause, committed as a new commit (Step 3), and pushed again. Rejected push → `git pull --no-rebase origin <branch>`, never force. `ui/` dependency changes need `osv-scanner` (see the instruction file).

## Step 5 — Pull request

CI runs on `pull_request`, not on branch pushes.

```bash
BRANCH=$(git branch --show-current)
GH_PAGER=cat gh pr view "$BRANCH" --repo Cosmian/kms --json url,number 2>/dev/null ||
  GH_PAGER=cat gh pr create --repo Cosmian/kms --base develop --head "$BRANCH" \
    --title "<the commit subject>" --body-file <file>
```

Body: What / How / Why, the tests actually run, and `Fixes #<N>` (bug) or `Closes #<N>` for the confirmed issue the branch resolves (`Refs #<N>` for partial work); `/kms-pr-description` rewrites it from the diff and checks the link. Never merge.

## Step 6 — Follow CI until green

Run `/ci-fix` on the pull request head SHA (its Steps 1–8: watch pending runs with `gh run watch`, read failed jobs only, one batched fix commit per pass, local verification before each push, loop on the new SHA). Every commit it makes obeys Step 3 and Step 4 rules above.

- Runs take 30-90 s to appear after a push or `gh pr create`. Wait for them with a bounded loop (`gh run list --repo Cosmian/kms --commit <sha> --json databaseId` every 30 s, at most 5 min), then `gh run watch`. Still none after 5 min → report it as pending and stop.
- After every fix push, repeat the wait on the new SHA. Do not stop until all checks are green or a stop condition below fires.
- Stop on three recurrences of the same failure category, or on a failure that needs a human (secrets, runner quota, infrastructure that a single rerun did not clear).

## Step 7 — Report

```markdown
## Ship Summary — <branch> — <head SHA>

PR: <url>

| Check | Status |
|-------|--------|
| <workflow / job> | ✅ / ❌ / ⏳ |

### Commits
| SHA | Subject |
|-----|---------|

### Hooks fixed: <list, or none>
### CI iterations: <N>
```
