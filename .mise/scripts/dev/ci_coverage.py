#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CI coverage guards (stdlib only).

  ci_coverage.py tasks [--strict]          mise tasks that no CI job reaches
  ci_coverage.py ignored-tests [--strict] [--ci]
                                           #[ignore] Rust tests that no `cargo test --ignored` in any MISE script runs
                                           (--ci: only in the scripts a CI workflow reaches)
  ci_coverage.py suites [--strict]         test suites no CI job runs: Rust integration targets (`tests/*.rs`), UI Vitest
                                           configs, Python unittest/pytest files, shell test scripts no other file names,
                                           test:* tasks and #[ignore] tests (both unless declared local-only)

"Reached by CI" is a static approximation, see the helpers below. It over-approximates (a task named in a
non-comment, non-print line of a reachable file counts as called) so the inventories only list what is
certainly not wired. Dynamic task names or test filters built at runtime are not resolved.
"""

from __future__ import annotations

import fnmatch
import json
import re
import shlex
import subprocess
import sys
import tomllib
from collections import defaultdict
from pathlib import Path

REPO = Path(
    subprocess.check_output(['git', 'rev-parse', '--show-toplevel'], text=True).strip()
)
TASKS_DIR = REPO / '.mise' / 'tasks'
CI_GLOBS = [
    '.github/workflows/*.yml',
    '.github/workflows/*.yaml',
    '.github/actions/**/*.yml',
    '.github/reusable_scripts/**/*.sh',
]
# A line that only prints or documents a command must not count as calling it.
NON_CALL_LINE = re.compile(r'^\s*(#|echo\b|printf\b|print_[a-z]+\b)')
SCRIPT_REF = re.compile(
    r'\.mise[/\\](?:scripts|lib)[/\\][\w./\\-]+\.(?:sh|py|ps1)'
)  # `\`: pwsh paths
TASK_FILE_REF = re.compile(r'\.mise/tasks/([\w./-]+)')
MISE_RUN = re.compile(r'\bmise\s+(?:run|r)\s+((?:-\S+\s+)*)([A-Za-z0-9_:-]+)')
LEAVES_CALL = re.compile(r"run_test_leaves\s+\"\$\(dirname \"\$0\"\)\"\s+(.+)")


def read_lines(path: Path) -> list[str]:
    return path.read_text(encoding='utf-8', errors='replace').splitlines()


def call_lines(path: Path) -> list[str]:
    """Lines of `path` that can actually execute something (no comment, echo or print line)."""
    return [ln for ln in read_lines(path) if not NON_CALL_LINE.match(ln)]


def task_id_of(path: Path) -> str:
    """`.mise/tasks/test/db/_default` -> `test:db`, `.mise/tasks/test/db/psql` -> `test:db:psql`."""
    parts = list(path.relative_to(TASKS_DIR).parts)
    if parts[-1] == '_default':
        parts.pop()
    return ':'.join(parts)


def load_tasks() -> dict[str, dict]:
    out = subprocess.check_output(
        ['mise', 'tasks', 'ls', '--json', '--hidden'], cwd=REPO, text=True
    )
    return {t['name']: t for t in json.loads(out)}


# ── CI roots ─────────────────────────────────────────────────────────────────────────────────────


def ci_files() -> list[Path]:
    return sorted({p for g in CI_GLOBS for p in REPO.glob(g) if p.is_file()})


def yaml_suite_ids(lines: list[str]) -> set[str]:
    """Ids of every `suite:`/`suites:` value of a test-all.yml matrix (inline or folded block), as `test:<id>`."""
    ids: set[str] = set()
    i = 0
    while i < len(lines):
        m = re.match(r'^(\s*)(?:-\s+)?(?:.*[{,]\s*)?suites?:\s*(.*)$', lines[i])
        if not m:
            i += 1
            continue
        indent, rest = len(m.group(1)), m.group(2)
        chunk = [rest]
        if rest.strip() in ('>', '>-', '|', '|-'):
            chunk = []
            i += 1
            while i < len(lines) and (
                not lines[i].strip() or len(lines[i]) - len(lines[i].lstrip()) > indent
            ):
                chunk.append(lines[i])
                i += 1
        else:
            i += 1
        for tok in re.findall(r'[a-z0-9][a-z0-9:-]*', ' '.join(chunk)):
            ids.add(f"test:{tok}")
    return ids


def ci_roots(tasks: dict[str, dict]) -> set[str]:
    roots: set[str] = set()
    for f in ci_files():
        # comments and `description:` prose are not calls: a task path named in a sentence must not count as covered
        lines = [
            ln
            for ln in read_lines(f)
            if not ln.lstrip().startswith(('#', 'description:'))
        ]
        roots |= yaml_suite_ids(lines)
        for ln in lines:
            for m in MISE_RUN.finditer(ln):
                roots.add(m.group(2))
            m = re.match(
                r'^\s*-?\s*task:\s*([A-Za-z0-9_:-]+)', ln
            )  # packaging matrices: `task: test:k8s:plugin`
            if m:
                roots.add(m.group(1))
            for m in TASK_FILE_REF.finditer(ln):
                roots.add(task_id_of(TASKS_DIR / m.group(1)))
    # legs are units of ci-paths.toml, run by test-group.yml as `mise run test:<unit>`
    roots |= {
        f"test:{u}"
        for u in tomllib.loads((REPO / '.github' / 'ci-paths.toml').read_text())[
            'units'
        ]
    }
    return {r for r in roots if r in tasks}


# ── Reachability ─────────────────────────────────────────────────────────────────────────────────


def referenced_scripts(path: Path, seen: set[Path]) -> set[Path]:
    """`path` plus every `.mise/scripts/*` and `.mise/lib/*` file it names, transitively."""
    if path in seen or not path.is_file():
        return seen
    seen.add(path)
    for ln in call_lines(path):
        for m in SCRIPT_REF.finditer(ln):
            referenced_scripts(REPO / m.group(0).replace('\\', '/'), seen)
    return seen


def task_files(task: dict) -> set[Path]:
    return referenced_scripts(Path(task['file']), set())


def task_edges(
    tid: str, task: dict, tasks: dict[str, dict], files: set[Path]
) -> set[str]:
    edges: set[str] = set()
    for key in ('depends', 'depends_post', 'wait_for'):
        for dep in task.get(key) or []:
            name = (dep if isinstance(dep, str) else dep[0]).split()[0]
            edges.add(name)
    for f in files:
        for ln in call_lines(f):
            for m in MISE_RUN.finditer(ln):
                edges.add(m.group(2))
            for m in TASK_FILE_REF.finditer(ln):
                edges.add(task_id_of(TASKS_DIR / m.group(1)))
            m = LEAVES_CALL.search(ln)
            if m and f == Path(task['file']):
                group = f.parent.relative_to(TASKS_DIR).parts
                for leaf in shlex.split(m.group(1)):
                    leaf_parts = [p for p in leaf.split('/') if p != '_default']
                    edges.add(':'.join([*group, *leaf_parts]))
    return {e for e in edges if e in tasks and e != tid}


def reachable(tasks: dict[str, dict]) -> tuple[set[str], set[Path]]:
    """Task ids CI runs directly or through other tasks, and every file those tasks execute."""
    todo = sorted(ci_roots(tasks))
    seen: set[str] = set()
    files: set[Path] = set()
    # the workflow or action file, and the scripts its steps run directly
    for f in ci_files():
        referenced_scripts(f, files)
    while todo:
        tid = todo.pop()
        if tid in seen:
            continue
        seen.add(tid)
        tfiles = task_files(tasks[tid])
        files |= tfiles
        todo.extend(task_edges(tid, tasks[tid], tasks, tfiles) - seen)
    return seen, files


# ── 1. tasks not called in CI ────────────────────────────────────────────────────────────────────

# A task meant to run outside CI (hardware, cloud account, interactive, heavy local stack) says why in a header line.
LOCAL_ONLY_TASK = re.compile(r'^#CI local-only:[ \t]*(\S.*)$', re.M)


def task_local_only(task: dict) -> str | None:
    """Reason given by the task's `#CI local-only: <reason>` line, or None."""
    path = Path(task['file'])
    if not path.is_file():
        return None
    m = LOCAL_ONLY_TASK.search(path.read_text(encoding='utf-8', errors='replace'))
    return m.group(1).strip() if m else None


def cmd_tasks(strict: bool) -> int:
    tasks = load_tasks()
    called, _ = reachable(tasks)
    declared = {
        tid: reason
        for tid in set(tasks) - called
        if (reason := task_local_only(tasks[tid]))
    }
    missing = sorted(set(tasks) - called - set(declared))
    print(
        f"{len(missing)} of {len(tasks)} mise tasks are not called by any CI workflow (directly or via another task):\n"
    )
    width = max((len(t) for t in [*missing, *declared]), default=0)
    for tid in missing:
        print(f"  {tid:<{width}}  {tasks[tid].get('description') or ''}")
    if declared:
        print(f"\n{len(declared)} more declare `#CI local-only`:\n")
        for tid in sorted(declared):
            print(f"  {tid:<{width}}  {declared[tid]}")
    return 1 if strict and missing else 0


# ── 2. #[ignore] Rust tests not called in CI ─────────────────────────────────────────────────────


def blank_non_code(src: str) -> str:
    """`src` with comments, string and char literals replaced by spaces (same offsets, newlines kept)."""
    out = list(src)
    i, n = 0, len(src)

    def blank(a: int, b: int) -> None:
        for k in range(a, b):
            if out[k] != '\n':
                out[k] = ' '

    while i < n:
        c = src[i]
        if src.startswith('//', i):
            j = src.find('\n', i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
        elif src.startswith('/*', i):
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith('/*', j):
                    depth, j = depth + 1, j + 2
                elif src.startswith('*/', j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            blank(i, j)
            i = j
        elif (
            c == 'r'
            and re.match(r'r#*"', src[i : i + 40])
            and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == '_'))
        ):
            hashes = len(re.match(r'r(#*)', src[i:]).group(1))
            end = src.find('"' + '#' * hashes, i + 2 + hashes)
            j = n if end < 0 else end + 1 + hashes
            blank(i, j)
            i = j
        elif c == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == '\\' else 1
            blank(i, j + 1)
            i = j + 1
        elif c == "'":
            m = re.match(
                r"'(?:\\.[^']*|[^\\'])'", src[i : i + 12]
            )  # char literal, not a lifetime
            if m:
                blank(i, i + m.end())
                i += m.end()
            else:
                i += 1
        else:
            i += 1
    return ''.join(out)


IGNORE_ATTR = re.compile(r'\s*ignore\b')
TOKEN = re.compile(r'#\s*\[|\bmod\s+(\w+)\s*\{|\bfn\s+(\w+)|\{|\}')


def ignored_in(path: Path) -> list[tuple[list[str], str, int, str]]:
    """(inline mod path, fn name, line, reason) of each unconditionally `#[ignore]`d fn in `path`."""
    src = path.read_text(encoding='utf-8', errors='replace')
    code = blank_non_code(src)
    found, stack, pending = [], [], None
    for m in TOKEN.finditer(code):
        tok = m.group(0)
        if tok.startswith('#'):
            depth, j = 1, m.end()
            while j < len(code) and depth:
                depth += (code[j] == '[') - (code[j] == ']')
                j += 1
            attr = code[m.end() : j - 1]
            if IGNORE_ATTR.match(
                attr
            ):  # cfg_attr(cond, ignore) is conditional: CI runs it without --ignored
                reason = re.search(
                    r'ignore\s*=\s*"((?:[^"\\]|\\.)*)"', src[m.end() : j - 1], re.S
                )
                text = re.sub(r'\\\n\s*', '', reason.group(1)) if reason else ''
                pending = (src.count('\n', 0, m.start()) + 1, ' '.join(text.split()))
        elif m.group(1):
            stack.append(m.group(1))
        elif m.group(2):
            if pending:
                found.append(
                    ([s for s in stack if s], m.group(2), pending[0], pending[1])
                )
                pending = None
        elif tok == '{':
            stack.append('')
        else:
            if stack:
                stack.pop()
    return found


def crate_of(path: Path, crates: dict[Path, str]) -> tuple[Path, str] | None:
    for parent in path.parents:
        if parent in crates:
            return parent, crates[parent]
    return None


def module_path(path: Path, crate_dir: Path) -> tuple[list[str], str]:
    """File-derived module path and target kind (`lib` for src/, otherwise the integration binary name)."""
    rel = path.relative_to(crate_dir).parts
    if rel[0] == 'src':
        mods = list(rel[1:])
        mods[-1] = Path(mods[-1]).stem
        if mods[-1] in ('lib', 'main', 'mod'):
            mods.pop()
        return mods, 'lib'
    if rel[0] == 'tests':
        name = Path(rel[1]).stem
        mods = [Path(p).stem for p in rel[2:] if Path(p).stem != 'mod']
        return mods, name
    return [], 'other'


class CargoRun:
    """One `cargo test ... --ignored` command found in a CI-reachable file."""

    VALUED = {
        '-p',
        '--package',
        '--features',
        '-F',
        '--test',
        '--bin',
        '--manifest-path',
        '--profile',
        '--target-dir',
        '--skip',
        '--test-threads',
    }

    def __init__(
        self,
        tokens: list[str],
        wrappers: frozenset[str] = frozenset(),
        packages: frozenset[str] = frozenset(),
    ) -> None:
        """`wrappers`: shell functions that run `cargo test`; `packages`: workspace package names, which a wrapper
        call passes as plain words (`run_x cosmian_kms_server <test>`), so they are packages, not test filters.
        """
        for k, t in enumerate(
            tokens
        ):  # `| tee log` and redirections are not test filters
            if t in ('|', '&', '>', '>>') or re.fullmatch(r'\d*>&?\d*', t):
                tokens = tokens[:k]
                break
        self.exact = '--exact' in tokens
        self.packages: set[str] = set()
        self.test_bin: str | None = None
        self.lib_only = '--lib' in tokens
        self.filters: list[re.Pattern[str]] = []
        self.opaque_filter = False
        start, seen_cargo = 0, False
        self.is_test_run = False  # False for prose that only mentions `--ignored`
        for k, t in enumerate(tokens):
            seen_cargo = (
                seen_cargo or t == 'cargo'
            )  # `cargo +toolchain test`: tokens sit between the two words
            if t in wrappers or (t == 'test' and seen_cargo):
                start, self.is_test_run = k + 1, True
                break
        k = start
        while k < len(tokens):
            t = tokens[k]
            value = tokens[k + 1] if k + 1 < len(tokens) else ''
            if t in ('-p', '--package'):
                self.packages.add(value)
                k += 2
            elif t in packages:
                self.packages.add(t)
                k += 1
            elif t == '--test':
                self.test_bin = value
                k += 2
            elif t in self.VALUED:
                k += 2
            elif t.startswith('-') or t in ('&&', '||', '|', ';', '&', '2>&1', '>'):
                k += 1
            elif re.fullmatch(r'[\w:${}]+', t) and re.search(
                r'[A-Za-z]', re.sub(r'\$\{[^}]*\}|\$\w+', '', t)
            ):
                rx = re.sub(r'\\\$\\\{[^}]*\\\}|\\\$\w+', r'[\\w:]*', re.escape(t))
                self.filters.append(re.compile(rx))
                k += 1
            else:
                self.opaque_filter = (
                    True  # "$@" or a bare variable: filters we cannot see
                )
                k += 1

    def covers(self, pkg: str, kind: str, qualified: str) -> bool:
        if self.opaque_filter and not self.filters:
            return False
        if self.packages and pkg not in self.packages:
            return False
        if self.test_bin and kind != self.test_bin:
            return False
        if self.lib_only and kind != 'lib':
            return False
        if not self.filters:
            return True
        match = (
            (lambda rx: rx.fullmatch(qualified))
            if self.exact
            else (lambda rx: rx.search(qualified))
        )
        return any(match(rx) for rx in self.filters)


def line_parts(lines: list[str]) -> list[str]:
    """Shell commands of `lines`, with backslash continuations joined and `&&`, `||` and `;` split."""
    parts, buf = [], ''
    for ln in lines:
        if ln.rstrip().endswith('\\'):
            buf += ln.rstrip().rstrip('\\').rstrip() + ' '
            continue
        parts.extend(re.split(r'&&|\|\||;', buf + ln))
        buf = ''
    return parts


def command_parts(files: set[Path]) -> list[str]:
    """Every shell command of `files` (see `line_parts`)."""
    return [p for f in sorted(files) if f.is_file() for p in line_parts(call_lines(f))]


def tokens_of(part: str) -> list[str]:
    try:
        return shlex.split(part, comments=False, posix=True)
    except ValueError:
        return part.split()


IGNORED_FLAG = re.compile(r'--(?:include-)?ignored\b')


SHELL_FUNCTION = re.compile(
    r'(?ms)^[ \t]*(\w+)[ \t]*\(\)[ \t]*\{[ \t]*\n(.*?)^[ \t]*\}'
)
CARGO_TEST = re.compile(r'\bcargo\s+(?:\+\S+\s+)?test\b')


def cargo_test_wrappers(files: set[Path]) -> dict[str, bool]:
    """Shell functions of `files` whose body runs `cargo test`, mapped to whether the body passes the ignored flag."""
    wrappers: dict[str, bool] = {}
    for f in sorted(files):
        if not f.is_file():
            continue
        for name, body in SHELL_FUNCTION.findall(f.read_text(errors='replace')):
            lines = [ln for ln in body.splitlines() if not NON_CALL_LINE.match(ln)]
            parts = line_parts(lines)
            if any(CARGO_TEST.search(p) for p in parts):
                wrappers[name] = wrappers.get(name, False) or any(
                    IGNORED_FLAG.search(p) for p in parts
                )
    return wrappers


class QuotedTestNames:
    """A PowerShell script that passes `--ignored` to cargo: it runs the tests it quotes by name or by `::` suffix
    of the qualified name, in cargo argument arrays or `foreach` name lists. No PowerShell parsing.
    """

    NAME = re.compile(r'"([A-Za-z_]\w*(?:::\w+)*)"')

    def __init__(self, text: str) -> None:
        self.names = set(self.NAME.findall(text))

    def covers(self, pkg: str, kind: str, qualified: str) -> bool:
        return any(qualified == n or qualified.endswith('::' + n) for n in self.names)


def cargo_runs(files: set[Path]) -> list[CargoRun | QuotedTestNames]:
    """`cargo test ... --ignored` (or `--include-ignored`) runs of `files`, direct or through a shell function that
    runs `cargo test` (e.g. `run_cargo_test <filter> --ignored`), plus the PowerShell scripts that pass the flag;
    prose that only names the flag is no run."""
    ps1_runs: list[CargoRun | QuotedTestNames] = [
        QuotedTestNames(text)
        for f in sorted(files)
        if f.suffix == '.ps1'
        and f.is_file()
        and 'cargo' in (text := f.read_text(errors='replace')).lower()
        and IGNORED_FLAG.search(text)
    ]
    files = {f for f in files if f.suffix != '.ps1'}
    wrappers = cargo_test_wrappers(files)
    names, packages = frozenset(wrappers), frozenset(crate_packages().values())
    runs = []
    for part in command_parts(files):
        toks = tokens_of(part)
        run = CargoRun(toks, names, packages)
        called = next((t for t in toks if t in names), None)
        if run.is_test_run and (
            IGNORED_FLAG.search(part) or (called and wrappers[called])
        ):
            runs.append(run)
    return runs + ps1_runs


def mise_files() -> set[Path]:
    """Every tracked task, script and lib under .mise/ that can hold a cargo command."""
    names = subprocess.check_output(
        ['git', 'ls-files', '.mise'], cwd=REPO, text=True
    ).split('\n')
    return {
        REPO / n for n in names if n and Path(n).suffix in ('', '.sh', '.py', '.ps1')
    }


def crate_packages() -> dict[Path, str]:
    """Directory of every tracked Cargo manifest with a [package] section -> its package name."""
    crates = {}
    for mf in subprocess.check_output(
        ['git', 'ls-files', '*Cargo.toml'], cwd=REPO, text=True
    ).split():
        m = re.search(
            r'^\[package\][^\[]*?^name\s*=\s*"([^"]+)"',
            (REPO / mf).read_text(),
            re.M | re.S,
        )
        if m:
            crates[(REPO / mf).parent] = m.group(1)
    return crates


# `local-only: <why>`: needs hardware, a cloud account or a person. `child of <test>`: spawned by that parent test.
DECLARED_IGNORE = ('local-only:', 'child of ')


def declares_ignore(reason: str) -> bool:
    """Whether an `#[ignore]` reason is a DECLARED_IGNORE prefix followed by a non-blank explanation."""
    return any(
        reason.startswith(p) and reason[len(p) :].strip() for p in DECLARED_IGNORE
    )


IGNORE_HINT = re.compile(r'#\s*\[\s*ignore')


def ignored_tests() -> list[tuple[str, str, str, str, str]]:
    """(file:line, package, target kind, qualified name, reason) of every unconditionally `#[ignore]`d test."""
    crates = crate_packages()
    out = []
    for rs in subprocess.check_output(
        ['git', 'ls-files', '*.rs'], cwd=REPO, text=True
    ).split():
        path = REPO / rs
        if not path.is_file():
            continue
        crate = crate_of(path, crates)
        if not crate or not IGNORE_HINT.search(
            path.read_text(encoding='utf-8', errors='replace')
        ):
            continue
        crate_dir, pkg = crate
        file_mods, kind = module_path(path, crate_dir)
        for inline_mods, fn, line, reason in ignored_in(path):
            qualified = '::'.join([*file_mods, *inline_mods, fn])
            out.append((f"{rs}:{line}", pkg, kind, qualified, reason))
    return out


def uncovered_ignored_tests(
    runs: list[CargoRun | QuotedTestNames],
) -> tuple[dict[str, list[str]], int, int]:
    """Ignored tests no `run` executes, by reason; the total; how many are declared (DECLARED_IGNORE)."""
    uncovered, total, declared = defaultdict(list), 0, 0
    for loc, pkg, kind, qualified, reason in ignored_tests():
        total += 1
        if declares_ignore(reason):
            declared += 1
        elif not any(r.covers(pkg, kind, qualified) for r in runs):
            uncovered[reason or '(no reason)'].append(f"{loc}  {pkg}  {qualified}")
    return uncovered, total, declared


def cmd_ignored(strict: bool, ci_only: bool) -> int:
    files = reachable(load_tasks())[1] if ci_only else mise_files()
    scope = 'reachable from CI' if ci_only else 'in the MISE scripts'
    uncovered, total, declared = uncovered_ignored_tests(cargo_runs(files))
    missing = sum(len(v) for v in uncovered.values())
    print(
        f"{missing} of {total} #[ignore] Rust tests are not run by any `cargo test --ignored` {scope}"
        f" ({declared} declared `local-only:` or `child of`):\n"
    )
    for reason, items in sorted(uncovered.items(), key=lambda kv: -len(kv[1])):
        print(f"## {reason}  ({len(items)})")
        for it in sorted(items):
            print(f"  {it}")
        print()
    return 1 if strict and missing else 0


# ── 3. test suites no CI job runs ───────────────────────────────────────────────────────────────

TEST_ATTR = re.compile(r'#\[(?:[\w:]+::)?test\b')


def cargo_aliases() -> dict[str, list[str]]:
    cfg = tomllib.loads((REPO / '.cargo' / 'config.toml').read_text())
    return {
        name: value.split() if isinstance(value, str) else list(value)
        for name, value in cfg.get('alias', {}).items()
    }


def cargo_test_runs(files: set[Path]) -> list[list[str]]:
    """Token lists of every `cargo test` (aliases expanded) that executes tests, i.e. without `--no-run`."""
    aliases = cargo_aliases()
    runs = []
    for part in command_parts(files):
        if 'cargo' not in part:
            continue
        toks = tokens_of(part)
        while 'cargo' in toks:
            toks = toks[toks.index('cargo') + 1 :]
            # `cargo +nightly test` and friends
            toks = [t for t in toks if not t.startswith('+')] if toks else toks
            if toks and toks[0] in aliases:
                toks = aliases[toks[0]] + toks[1:]
            if toks and toks[0] == 'test' and '--no-run' not in toks:
                runs.append(toks)
    return runs


def runs_integration_target(run: list[str], pkg: str, target: str) -> bool:
    """True when `cargo test` `run` executes the integration target `tests/<target>.rs` of package `pkg`."""
    scoped = (
        '--workspace' in run
        or '--all' in run
        or any(a in ('-p', '--package') and b == pkg for a, b in zip(run, run[1:]))
    )
    # cargo accepts glob patterns: `--test '*'` selects every integration target
    patterns = [b for a, b in zip(run, run[1:]) if a == '--test']
    return scoped and (
        bool({'--tests', '--all-targets'} & set(run))
        or any(fnmatch.fnmatchcase(target, p) for p in patterns)
    )


def integration_targets() -> list[tuple[str, str, str, bool]]:
    """(root file, package, target, has a test attribute) of every auto-discovered integration target.

    A target is `<crate>/tests/<t>.rs` or `<crate>/tests/<t>/main.rs`; its modules live in `<crate>/tests/<t>/`.
    Other files under `tests/` (shared `tests/common/mod.rs`, fixtures) and `src/**/tests/` are not targets.
    """
    crates = crate_packages()
    roots, has_test = {}, defaultdict(bool)
    for rs in subprocess.check_output(
        ['git', 'ls-files', '*.rs'], cwd=REPO, text=True
    ).split():
        path = REPO / rs
        found = crate_of(path, crates)
        if not found:
            continue
        rel = path.relative_to(found[0]).parts
        if len(rel) < 2 or rel[0] != 'tests':
            continue
        key = (found[1], Path(rel[1]).stem)
        if len(rel) == 2 or rel[2:] == ('main.rs',):
            roots[key] = rs
        if TEST_ATTR.search(path.read_text(encoding='utf-8', errors='replace')):
            has_test[key] = True
    return [(rs, pkg, t, has_test[(pkg, t)]) for (pkg, t), rs in sorted(roots.items())]


def orphan_rust_targets(runs: list[list[str]]) -> list[str]:
    return [
        f"{rs}  {pkg}  (cargo test --tests / --test {target})"
        for rs, pkg, target, has_test in integration_targets()
        if has_test and not any(runs_integration_target(r, pkg, target) for r in runs)
    ]


def orphan_vitest_configs(files: set[Path]) -> list[str]:
    scripts = json.loads((REPO / 'ui' / 'package.json').read_text()).get('scripts', {})
    calls = [ln for f in sorted(files) if f.is_file() for ln in call_lines(f)]
    out = []
    for cfg in sorted((REPO / 'ui' / 'tests').glob('vitest.*.config.ts')):
        names = [n for n, cmd in scripts.items() if cfg.name in cmd]
        runner = [
            re.compile(r'\b(?:pnpm|npm)\s+(?:run\s+)?' + re.escape(n) + r'(?![\w:-])')
            for n in names
        ]
        if not any(rx.search(ln) for rx in runner for ln in calls):
            out.append(
                f"ui/tests/{cfg.name}  (package.json scripts: {', '.join(names) or 'none'})"
            )
    return out


def python_test_coverage(files: set[Path]) -> dict[str, bool]:
    """Every tracked Python test file -> whether a reachable unittest/pytest caller names it or its directory."""
    texts = {
        f: f.read_text(encoding='utf-8', errors='replace') for f in files if f.is_file()
    }
    runners = {
        f: '\n'.join(call_lines(f))
        for f, t in texts.items()
        if re.search(r'unittest|pytest', t)
    }
    coverage = {}
    for rel in subprocess.check_output(
        ['git', 'ls-files', '*test_*.py', '*_test.py'], cwd=REPO, text=True
    ).split():
        path = Path(rel)
        if not re.fullmatch(r'(test_.*|.*_test)\.py', path.name):
            continue
        parts = path.parent.parts
        dirs = [
            '/'.join(parts[i:])
            for i in range(len(parts))
            if len(parts[i:]) >= 2 or i == 0
        ]
        coverage[rel] = any(
            path.stem in t or any(d in t for d in dirs) for t in runners.values()
        )
    return coverage


def orphan_python_tests(coverage: dict[str, bool]) -> list[str]:
    return [rel for rel, covered in coverage.items() if not covered]


def dead_shell_test_scripts() -> list[str]:
    """Shell scripts under .mise/scripts/test that no other tracked file names: their caller was removed or renamed.

    Any mention counts (a task, a script, Rust code, a README for a script run by hand); the script naming itself
    and `CHANGELOG/` history do not.
    """
    scripts = subprocess.check_output(
        ['git', 'ls-files', '.mise/scripts/test/*.sh'], cwd=REPO, text=True
    ).split()
    names = sorted({Path(p).name for p in scripts})
    if not names:
        return []
    grep = subprocess.run(
        ['git', 'grep', '-l', '-I', '-F', *(a for n in names for a in ('-e', n))]
        + ['--', '.', ':!CHANGELOG/'],
        cwd=REPO,
        text=True,
        capture_output=True,
    )
    if grep.returncode > 1:
        raise RuntimeError(grep.stderr)
    texts = {
        path: (REPO / path).read_text(encoding='utf-8', errors='replace')
        for path in grep.stdout.split()
    }
    return [
        p
        for p in scripts
        if not any(Path(p).name in text for path, text in texts.items() if path != p)
    ]


def orphan_test_tasks(tasks: dict[str, dict], called: set[str]) -> list[str]:
    """`test` and `test:*` tasks that CI never runs and that do not declare `#CI local-only`."""
    return [
        f"{tid}  ({tasks[tid].get('description') or ''})"
        for tid in sorted(tasks)
        if (tid == 'test' or tid.startswith('test:'))
        and tid not in called
        and not task_local_only(tasks[tid])
    ]


def cmd_suites(strict: bool) -> int:
    tasks = load_tasks()
    called, files = reachable(tasks)
    ignored, _, _ = uncovered_ignored_tests(cargo_runs(files))
    sections = {
        'Rust integration targets (tests/*.rs) that no CI `cargo test` runs': orphan_rust_targets(
            cargo_test_runs(files)
        ),
        'UI Vitest configs whose script no CI job runs': orphan_vitest_configs(files),
        'Python test files that no CI unittest/pytest run reaches': orphan_python_tests(
            python_test_coverage(files)
        ),
        'Shell test scripts (.mise/scripts/test) that no other file names': dead_shell_test_scripts(),
        'test:* tasks that no CI job runs (else `#CI local-only: <reason>`)': orphan_test_tasks(
            tasks, called
        ),
        '#[ignore] tests that no CI `cargo test --ignored` runs (else `local-only: <reason>`)': sorted(
            f"{item}  [{reason}]" for reason, items in ignored.items() for item in items
        ),
    }
    missing = 0
    for title, items in sections.items():
        print(f"## {title}  ({len(items)})")
        for it in items:
            print(f"  {it}")
        missing += len(items)
        print()
    return 1 if strict and missing else 0


def main(argv: list[str]) -> int:
    allowed = {'--strict'} | ({'--ci'} if argv[1:2] == ['ignored-tests'] else set())
    if (
        len(argv) < 2
        or argv[1] not in ('tasks', 'ignored-tests', 'suites')
        or set(argv[2:]) - allowed
    ):
        print(__doc__, file=sys.stderr)
        return 2
    strict = '--strict' in argv[2:]
    if argv[1] == 'tasks':
        return cmd_tasks(strict)
    if argv[1] == 'suites':
        return cmd_suites(strict)
    return cmd_ignored(strict, '--ci' in argv[2:])


if __name__ == '__main__':
    sys.exit(main(sys.argv))
