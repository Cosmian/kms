---
name: 'Ship a branch'
description: 'Normative git rules for branch, commit, push, pull request and CI follow-up: no commits on protected branches, hooks are never bypassed, no force-push, CI is followed on the pull request head until green'
applyTo: '.github/skills/ship-branch/**, .github/skills/ci-fix/**, .github/skills/issue-workflow/**'
---

# Ship a branch: branch, commit, push, follow CI

Normative rules behind `/ship-branch` (`.github/skills/ship-branch/SKILL.md`). The skill is the procedure; this file is the contract that `/ci-fix` and `/issue-workflow` must stay consistent with.

## Branch

- Never commit on `develop` or `main`. Work on a branch named `<type>/<slug>`: `<type>` is the Conventional Commits type of the change (`feat`, `fix`, `docs`, `refactor`, `test`, `ci`, `build`, `chore`); `<slug>` is lowercase kebab-case, at most 5 words, plus `-<N>` when an issue exists.
- Already on a branch that is neither `develop` nor `main`: stay on it. Never rename or delete branches.
- On `develop` with uncommitted changes: `git switch -c <type>/<slug>` carries them over, but only when local `develop` equals `origin/develop`. If `develop` holds unpushed commits, stop and report them; they would leak into the new branch.
- Without local changes: `git fetch origin && git switch -c <type>/<slug> origin/develop`.

## Commit

- Pre-commit hooks always run. `--no-verify`, `SKIP=...`, `git -c core.hooksPath=...` and `pre-commit uninstall` are forbidden.
- `core.hooksPath` may point to a global dispatcher that only delegates to `.git/hooks/<hook>` when executable. Check that `pre-commit`, `commit-msg` and `pre-push` exist there; for a missing stage run it by hand (`pre-commit run --files <staged files>`, `pre-commit run --hook-stage pre-push ...`). Never uninstall or repoint hooks.
- Stage by explicit path. Never `git add -A` / `git add .`. Leave unrelated changes (a `test_data` submodule pointer, other agents' files) unstaged.
- Message: Conventional Commits with a descriptive subject (`fix(ckms): parse validity dates as seconds`). Never `fix: PR review`, `fix: commit`, `fix: last fixes`.
- A hook failure is fixed at its cause, never silenced. A hook that rewrote files fails the commit: review the diff, re-stage those paths, commit again. A second hook failure with the same message after a fix attempt: stop and report the hook output.
- A new commit fixes a failed commit attempt. Amend only a commit that was never pushed. Layered features follow `AGENTS.md` "Feature rollout order & commit layering".

## Push

- `git push -u origin <branch>`; fast-forward only. Force-push in any form is forbidden (`AGENTS.md` "Force-push prohibition"). A rejected push means divergence: `git pull --no-rebase origin <branch>`, resolve, push again.
- Pre-push hooks (clippy, cargo-deny, audits, UI lint and E2E) are never bypassed. When `.git/hooks/pre-push` is missing, run `pre-commit run --hook-stage pre-push --from-ref origin/develop --to-ref HEAD` first. A batch touching `ui/` dependencies needs `osv-scanner`: `mise exec osv-scanner@2.7.0 -- git push -u origin <branch>`.
- Hook runs and `cargo` builds take minutes: give them a long timeout, do not retry on timeout alone.

## Pull request and CI

- `main.yml` runs on `pull_request`, `workflow_dispatch` and a schedule, never on a branch push. A pushed branch without a pull request has no CI: open one against `develop` (`gh pr create --repo Cosmian/kms --base develop --head <branch>`), or reuse the existing one. Never merge it.
- The pull request body carries `Fixes #<N>` (bug) or `Closes #<N>` for the confirmed issue the branch resolves, `Refs #<N>` for partial work; `/kms-pr-description` owns the procedure and the `closingIssuesReferences` check.
- Follow CI on the pull request head SHA only, with `GH_PAGER=cat gh` and `--repo Cosmian/kms`. Repair with `/ci-fix` (one batched commit per pass, local checks before every push, no Nix hash renewal).
- Done means every check of the head SHA is green. Stop and report after the same failure category recurs three times without a distinct fix, or when a failure needs a human decision (secrets, runner quota, an unreproducible infrastructure failure).
- Report the PR URL, the final head SHA, the check counts and each fix commit.
