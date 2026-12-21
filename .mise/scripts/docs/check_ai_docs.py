#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Check (and auto-fix) consistency of the AI instruction files.

Files in scope: AGENTS.md, CONTRIBUTING.md, .github/copilot-instructions.md,
.github/instructions/*.instructions.md and .github/skills/**.

Checks:
  C1  instruction tables in AGENTS.md / copilot-instructions.md match the
      `applyTo` frontmatter of every instruction file          (FIXABLE)
  C2  instruction + skill frontmatter is complete and consistent
  C3  every skill has exactly one row in .github/skills/README.md and every
      indexed command names an existing skill
  C4  every `/slash-command` reference (prose, orchestrator-contract phase
      entries, bash/sh/shell fences) names an existing skill
  C5  relative Markdown links (and #anchors) resolve
  C6  `.github/...` paths quoted in backticks exist
  C7  the automatic skill routing table in copilot-instructions.md is
      well-formed, every trigger regex compiles and every target skill exists
  C8  size caps on always-loaded files, skills and instructions; description
      length (<=1024), skill "Use when" trigger, no near-duplicate skill descriptions

Usage:
  python3 .mise/scripts/docs/check_ai_docs.py            # check only
  python3 .mise/scripts/docs/check_ai_docs.py --fix      # apply fixable corrections
  python3 .mise/scripts/docs/check_ai_docs.py --self-test

Output: `ERROR <relpath>:<line>: <message>` or `FIXED <relpath>: <message>`.
Exit 0 only when nothing is printed (a FIXED line fails so the files get re-staged).
"""

import argparse
import difflib
import itertools
import re
import sys
import tempfile
from pathlib import Path
from typing import Iterator

SCRIPT_DIR = Path(__file__).resolve().parent


def _find_repo_root() -> Path:
    """Walk up from script dir looking for a directory with Cargo.toml + crate/."""
    p = SCRIPT_DIR
    for _ in range(12):
        if (p / 'Cargo.toml').exists() and (p / 'crate').is_dir():
            return p
        p = p.parent
    raise RuntimeError(f"Could not find repo root from {SCRIPT_DIR}")


ROW_RE = re.compile(r'^\|\s*`([a-z0-9_-]+)\.instructions\.md`\s*\|')
SLASH_RE = re.compile(r'^/([a-z][a-z0-9-]*)(\s.*)?$')
# A `/name` span is only a skill reference in a command context; elsewhere it may be a path or route (`/etc`, `/version`).
COMMAND_CONTEXT_RE = re.compile(
    r'\b(?:run|invoke|invoked)\b|skill|^\s*\|\s*`/', re.IGNORECASE
)
GH_PATH_RE = re.compile(r'^\.github/[A-Za-z0-9_./-]+$')
LINK_RE = re.compile(r'\]\(([^)\s]+)(?:\s+"[^"]*")?\)')
SPAN_RE = re.compile(r'`([^`]+)`')
HEADING_RE = re.compile(r'^#{1,6}\s')
# `/skill-name` is the documented placeholder in AGENTS.md section 9 and skills/README.md;
# `/health`, `/version`, `/server-info` are KMS REST paths tabulated in kms-adversarial-test/reference/endpoints.md.
SLASH_ALLOWLIST = {'skill-name', 'health', 'version', 'server-info'}
ROUTE_ROW_RE = re.compile(r'^\|\s*`/([a-z0-9-]+)`\s*\|\s*`(.+)`\s*\|\s*$')
ROUTING_HEADING = '## Automatic skill routing'
# Index rows: second cell starts with the skill command (`/name`, `/name [args]`).
INDEX_CMD_RE = re.compile(r'^`/([a-z][a-z0-9-]*)[` \[]')
# Numbered phase entries of the shared orchestrator contract: `N. **Name** — `/command``.
PHASE_ENTRY_RE = re.compile(r'^\s*\d+\.\s+\*\*[^*]+\*\*\s+—\s+')
# A leading `/command` (optionally behind a `#` comment marker) on a shell fence line.
FENCE_CMD_RE = re.compile(r'^\s*(?:#\s*)?/([a-z][a-z0-9-]*)(?:\s.*)?$')
# Line caps sit just above today's sizes: growing past one is a deliberate edit here.
MAX_LINES = {'AGENTS.md': 620, '.github/copilot-instructions.md': 200}
MAX_SKILL_LINES = 400
MAX_INSTRUCTION_LINES = 350
MAX_DESCRIPTION = 1024  # agent skill spec limit
TRIGGER_RE = re.compile(r'\buse (when|before|after|whenever)\b', re.IGNORECASE)
FIRST_SENTENCE_RE = re.compile(r'(?<=[.:;])\s')
DUP_RATIO = 0.9  # today's closest pair (kms-pr-review / rust-review-all) is 0.79


# ── helpers ────────────────────────────────────────────────────────────────


def parse_frontmatter(path: Path) -> dict[str, str]:
    """Return the `key: value` pairs of a leading `---` frontmatter block.

    Not a YAML parser: block scalars (`>`/`|`) are stored as '' and rejected by C2.
    """
    out: dict[str, str] = {}
    for _, key, value in frontmatter_items(path):
        if value[:1] in ('>', '|'):
            value = ''
        elif len(value) >= 2 and value[0] == value[-1] and value[0] in '\'"':
            value = value[1:-1]
        out[key] = value
    return out


def frontmatter_items(path: Path) -> Iterator[tuple[int, str, str]]:
    """Yield (lineno, key, raw value) of a leading `---` frontmatter block."""
    lines = path.read_text(encoding='utf-8').splitlines()
    if not lines or lines[0].strip() != '---':
        return
    for no, line in enumerate(lines[1:], 2):
        if line.strip() == '---':
            return
        key, sep, value = line.partition(':')
        if sep and not line[:1].isspace():
            yield no, key.strip(), value.strip()


def frontmatter_yaml_errors(path: Path) -> list[tuple[int, str]]:
    """Values this line parser would read differently from a real YAML loader."""
    out: list[tuple[int, str]] = []
    for no, key, value in frontmatter_items(path):
        if value[:1] in ('>', '|'):
            out.append(
                (no, f'`{key}` uses a block scalar; use a single-line quoted value')
            )
        elif value[:1] not in ('\'', '"') and ': ' in value:
            out.append((no, f'`{key}` has an unquoted `: `; quote the value'))
    return out


def split_globs(s: str) -> list[str]:
    """Split a comma-separated glob list on commas outside `{...}`."""
    parts: list[str] = []
    depth = 0
    cur = ''
    for ch in s:
        if ch == '{':
            depth += 1
        elif ch == '}':
            depth -= 1
        if ch == ',' and depth == 0:
            parts.append(cur)
            cur = ''
        else:
            cur += ch
    parts.append(cur)
    return [p.strip() for p in parts if p.strip()]


def canonical_cell(globs: list[str]) -> str:
    """Render globs as the canonical table cell."""
    return ', '.join(f'`{g}`' for g in globs)


def slugify(heading: str) -> str:
    """GitHub heading anchor."""
    s = re.sub(r'[^\w\- ]', '', heading.strip().lower())
    return s.replace(' ', '-')


def iter_lines(text: str) -> Iterator[tuple[int, str]]:
    """Yield (1-based lineno, line) outside fenced code blocks."""
    in_fence = False
    for no, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith('```'):
            in_fence = not in_fence
            continue
        if not in_fence:
            yield no, line


def iter_shell_fence_lines(text: str) -> Iterator[tuple[int, str]]:
    """Yield (1-based lineno, line) inside ```bash / ```sh / ```shell fences only."""
    in_fence = shell = False
    for no, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip()
        if stripped.startswith('```'):
            info = stripped[3:].split()
            shell = not in_fence and bool(info) and info[0] in ('bash', 'sh', 'shell')
            in_fence = not in_fence
        elif shell:
            yield no, line


def strip_inline_code(line: str) -> str:
    """Remove backtick spans."""
    return SPAN_RE.sub('', line)


def heading_slugs(path: Path) -> set[str]:
    """All anchors of a Markdown file, with GitHub's -N suffix for duplicates."""
    seen: dict[str, int] = {}
    slugs: set[str] = set()
    for _, line in iter_lines(path.read_text(encoding='utf-8')):
        if HEADING_RE.match(line):
            base = slugify(line.lstrip('#'))
            n = seen.get(base, 0)
            seen[base] = n + 1
            slugs.add(base if n == 0 else f'{base}-{n}')
    return slugs


def split_cells(line: str) -> list[str]:
    """Split a Markdown table row into stripped cells."""
    return [c.strip() for c in line.strip().strip('|').split('|')]


# ── repo model ─────────────────────────────────────────────────────────────


class Repo:
    """Paths and parsed metadata of the AI files."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.skills_dir = root / '.github' / 'skills'
        self.instr_dir = root / '.github' / 'instructions'
        self.instructions = sorted(self.instr_dir.glob('*.instructions.md'))
        self.skills = sorted(
            d.name
            for d in self.skills_dir.iterdir()
            if d.is_dir() and d.name != 'shared'
        )
        self.table_files = [
            root / 'AGENTS.md',
            root / '.github' / 'copilot-instructions.md',
        ]
        self.slash_files = list(
            dict.fromkeys(
                [
                    root / 'AGENTS.md',
                    root / '.github' / 'copilot-instructions.md',
                    root / 'CONTRIBUTING.md',
                    *sorted(self.instr_dir.glob('*.instructions.md')),
                    *sorted(self.skills_dir.rglob('*.md')),
                ]
            )
        )
        self.link_files = [
            root / 'AGENTS.md',
            root / 'CONTRIBUTING.md',
            root / '.github' / 'copilot-instructions.md',
            *sorted(self.instr_dir.glob('*.md')),
            *sorted(self.skills_dir.rglob('*.md')),
        ]

    def rel(self, p: Path) -> str:
        return p.relative_to(self.root).as_posix()


# ── checks ─────────────────────────────────────────────────────────────────


def check_tables(repo: Repo, fix: bool) -> list[str]:
    """C1: instruction tables vs frontmatter `applyTo`."""
    out: list[str] = []
    meta = {
        p.name.removesuffix('.instructions.md'): parse_frontmatter(p)
        for p in repo.instructions
    }
    expected = {
        n: split_globs(m['applyTo']) for n, m in meta.items() if m.get('applyTo')
    }
    for path in repo.table_files:
        rel = repo.rel(path)
        lines = path.read_text(encoding='utf-8').split('\n')
        first = next((i for i, ln in enumerate(lines) if ROW_RE.match(ln)), None)
        if first is None:
            out.append(f'ERROR {rel}:1: no instruction table found')
            continue
        lo = first
        while lo > 0 and lines[lo - 1].lstrip().startswith('|'):
            lo -= 1
        hi = first
        while hi + 1 < len(lines) and lines[hi + 1].lstrip().startswith('|'):
            hi += 1
        ncols = len(split_cells(lines[lo]))
        new_block: list[str] = []
        listed: set[str] = set()
        changed = False

        def report(lineno: int, msg: str) -> None:
            if fix:
                out.append(f'FIXED {rel}: {msg}')
            else:
                out.append(f'ERROR {rel}:{lineno}: {msg} (fixable: rerun with --fix)')

        for i in range(lo, hi + 1):
            line = lines[i]
            m = ROW_RE.match(line)
            if not m:
                new_block.append(line)
                continue
            name = m.group(1)
            if name not in meta:
                report(
                    i + 1,
                    f'row `{name}.instructions.md` has no instruction file; deleted',
                )
                changed = True
                continue
            listed.add(name)
            cells = split_cells(line)
            if name not in expected:
                new_block.append(line)  # C2 reports the missing applyTo
                continue
            actual = [
                g for span in SPAN_RE.findall(cells[1]) for g in split_globs(span)
            ]
            if actual != expected[name]:
                report(
                    i + 1,
                    f'row `{name}.instructions.md` applyTo differs from frontmatter',
                )
                cells[1] = canonical_cell(expected[name])
                line = '| ' + ' | '.join(cells) + ' |'
                changed = True
            new_block.append(line)
        for name in sorted(set(expected) - listed):
            cells = [f'`{name}.instructions.md`', canonical_cell(expected[name])]
            if ncols >= 3:
                desc = meta[name].get('description')
                if not desc:
                    out.append(
                        f'ERROR {rel}:{hi + 1}: `{name}.instructions.md` needs a frontmatter description for its table row'
                    )
                    continue
                cells.append(desc)
            report(hi + 1, f'row for `{name}.instructions.md` missing; appended')
            new_block.append('| ' + ' | '.join(cells) + ' |')
            changed = True
        if changed and fix:
            lines[lo : hi + 1] = new_block
            path.write_text('\n'.join(lines), encoding='utf-8')
    return out


def check_frontmatter(repo: Repo) -> list[str]:
    """C2: frontmatter completeness and skill layout."""
    out: list[str] = []
    for p in repo.instructions:
        fm = parse_frontmatter(p)
        for key in ('name', 'description', 'applyTo'):
            if not fm.get(key):
                out.append(f'ERROR {repo.rel(p)}:1: missing frontmatter `{key}`')
    for s in repo.skills:
        skill = repo.skills_dir / s / 'SKILL.md'
        rel = repo.rel(skill)
        if not skill.exists():
            out.append(
                f'ERROR {repo.rel(skill.parent)}:1: skill directory has no SKILL.md'
            )
            continue
        fm = parse_frontmatter(skill)
        if fm.get('name') != s:
            out.append(
                f'ERROR {rel}:1: frontmatter name {fm.get("name")!r} != directory {s!r}'
            )
        if not fm.get('description'):
            out.append(f'ERROR {rel}:1: missing frontmatter `description`')
    for p in [
        *repo.instructions,
        *(repo.skills_dir / s / 'SKILL.md' for s in repo.skills),
    ]:
        if p.exists():
            out += [
                f'ERROR {repo.rel(p)}:{no}: {msg}'
                for no, msg in frontmatter_yaml_errors(p)
            ]
    for p in sorted(repo.skills_dir.glob('*.md')):
        if p.name != 'README.md':
            out.append(
                f'ERROR {repo.rel(p)}:1: loose file in .github/skills/ (move to <skill>/SKILL.md)'
            )
    return out


def check_skill_index(repo: Repo) -> list[str]:
    """C3: every skill has exactly one README row whose second cell is its command."""
    readme = repo.skills_dir / 'README.md'
    rel = repo.rel(readme)
    out: list[str] = []
    seen: set[str] = set()
    for no, line in enumerate(readme.read_text(encoding='utf-8').splitlines(), 1):
        cells = split_cells(line) if line.lstrip().startswith('|') else []
        m = INDEX_CMD_RE.match(cells[1]) if len(cells) > 1 else None
        if not m:
            continue
        cmd = m.group(1)
        if cmd in seen:
            out.append(f'ERROR {rel}:{no}: duplicate index row for /{cmd}')
        elif cmd not in repo.skills:
            out.append(f'ERROR {rel}:{no}: index lists unknown skill /{cmd}')
        seen.add(cmd)
    out += [
        f'ERROR {rel}:1: skill `{s}` is not listed in the index'
        for s in repo.skills
        if s not in seen
    ]
    return out


def check_slash_refs(repo: Repo) -> list[str]:
    """C4: `/command` references in prose, phase entries and shell fences must name a skill."""
    out: list[str] = []
    known = set(repo.skills) | SLASH_ALLOWLIST
    contract = repo.skills_dir / 'shared' / 'orchestrator-contract.md'
    for p in repo.slash_files:
        text = p.read_text(encoding='utf-8')
        for no, line in iter_lines(text):
            if not (
                COMMAND_CONTEXT_RE.search(line)
                or (p == contract and PHASE_ENTRY_RE.match(line))
            ):
                continue
            for span in SPAN_RE.findall(line):
                m = SLASH_RE.match(span)
                if m and m.group(1) not in known:
                    out.append(f'ERROR {repo.rel(p)}:{no}: unknown skill /{m.group(1)}')
        for no, line in iter_shell_fence_lines(text):
            m = FENCE_CMD_RE.match(line)
            if m and m.group(1) not in known:
                out.append(f'ERROR {repo.rel(p)}:{no}: unknown skill /{m.group(1)}')
    return out


def check_links(repo: Repo) -> list[str]:
    """C5: relative links and anchors."""
    out: list[str] = []
    slug_cache: dict[Path, set[str]] = {}
    for p in repo.link_files:
        for no, line in iter_lines(p.read_text(encoding='utf-8')):
            for target in LINK_RE.findall(strip_inline_code(line)):
                if target.startswith(('http:', 'https:', 'mailto:')):
                    continue
                path_part, _, anchor = target.partition('#')
                base = repo.root if path_part.startswith('/') else p.parent
                dest = (base / path_part.lstrip('/')).resolve() if path_part else p
                if not dest.exists():
                    out.append(f'ERROR {repo.rel(p)}:{no}: broken link {target}')
                elif anchor and dest.suffix == '.md':
                    if dest not in slug_cache:
                        slug_cache[dest] = heading_slugs(dest)
                    if anchor not in slug_cache[dest]:
                        out.append(f'ERROR {repo.rel(p)}:{no}: broken anchor {target}')
    return out


def check_gh_paths(repo: Repo) -> list[str]:
    """C6: backticked `.github/...` paths exist."""
    out: list[str] = []
    for p in repo.link_files:
        for no, line in iter_lines(p.read_text(encoding='utf-8')):
            for span in SPAN_RE.findall(line):
                if GH_PATH_RE.match(span) and not (repo.root / span).exists():
                    out.append(f'ERROR {repo.rel(p)}:{no}: path does not exist: {span}')
    return out


def check_routing(repo: Repo) -> list[str]:
    """C7: routing rows are `| `/skill` | `regex` |` and each regex compiles."""
    p = repo.root / '.github' / 'copilot-instructions.md'
    rel = repo.rel(p)
    lines = p.read_text(encoding='utf-8').splitlines()
    try:
        start = lines.index(ROUTING_HEADING) + 1
    except ValueError:
        return [f'ERROR {rel}:1: missing automatic skill routing table']
    out: list[str] = []
    rows = 0
    for no, line in enumerate(lines[start:], start=start + 1):
        if line.startswith('## '):
            break
        if (
            not line.startswith('|')
            or line.startswith('|---')
            or line.startswith('| Skill')
        ):
            continue
        m = ROUTE_ROW_RE.match(line)
        if not m:
            out.append(f'ERROR {rel}:{no}: malformed routing row')
            continue
        if m.group(1) not in repo.skills:
            out.append(f'ERROR {rel}:{no}: routing targets unknown skill /{m.group(1)}')
        rows += 1
        try:
            re.compile(m.group(2).replace('\\|', '|'), re.IGNORECASE)
        except re.error as e:
            out.append(f'ERROR {rel}:{no}: invalid trigger regex: {e}')
    if rows == 0 and not out:
        out.append(f'ERROR {rel}:{start}: missing automatic skill routing table')
    return out


def check_budgets(repo: Repo) -> list[str]:
    """C8: size caps, description length/trigger, near-duplicate skill descriptions."""
    out: list[str] = []
    skill_files = [
        p
        for p in (repo.skills_dir / s / 'SKILL.md' for s in repo.skills)
        if p.is_file()
    ]
    capped = [
        *((repo.root / rel, cap) for rel, cap in MAX_LINES.items()),
        *((p, MAX_SKILL_LINES) for p in skill_files),
        *((p, MAX_INSTRUCTION_LINES) for p in repo.instructions),
    ]
    for path, cap in capped:
        if not path.is_file():
            continue  # C2/C5 report missing files
        n = len(path.read_text(encoding='utf-8').splitlines())
        if n > cap:
            out.append(
                f'ERROR {repo.rel(path)}:1: {n} lines > cap {cap}; split or trim it (caps in check_ai_docs.py)'
            )

    def description(path: Path) -> tuple[int, str] | None:
        for no, key, value in frontmatter_items(path):
            if key != 'description':
                continue
            if len(value) >= 2 and value[0] == value[-1] and value[0] in '\'"':
                value = value[1:-1]
            # Empty and block-scalar values are C2 errors.
            return None if not value or value[:1] in ('>', '|') else (no, value)
        return None

    for path in repo.instructions:
        d = description(path)
        if d and len(d[1]) > MAX_DESCRIPTION:
            out.append(
                f'ERROR {repo.rel(path)}:{d[0]}: description is {len(d[1])} chars > {MAX_DESCRIPTION}'
            )
    firsts: list[tuple[Path, int, str]] = []
    for path in skill_files:
        d = description(path)
        if not d:
            continue
        no, value = d
        rel = repo.rel(path)
        if len(value) > MAX_DESCRIPTION:
            out.append(
                f'ERROR {rel}:{no}: description is {len(value)} chars > {MAX_DESCRIPTION}'
            )
        if not TRIGGER_RE.search(value):
            out.append(
                f'ERROR {rel}:{no}: skill description lacks a "Use when/before/after/whenever" trigger'
            )
        firsts.append((path, no, FIRST_SENTENCE_RE.split(value, maxsplit=1)[0].lower()))
    for (pa, _, a), (pb, nb, b) in itertools.combinations(firsts, 2):
        ratio = difflib.SequenceMatcher(None, a, b).ratio()
        if ratio >= DUP_RATIO:
            out.append(
                f'ERROR {repo.rel(pb)}:{nb}: description first sentence near-duplicates '
                f'{pa.parent.name} ({ratio:.2f}); state what distinguishes them'
            )
    return out


# ── main ───────────────────────────────────────────────────────────────────


def self_test() -> None:
    """Built-in asserts for the pure helpers."""
    assert split_globs('a/**, b/*.{ts,tsx}') == ['a/**', 'b/*.{ts,tsx}']
    assert slugify('Build & test cheatsheet') == 'build--test-cheatsheet'
    assert slugify('8.1 UI-specific rules') == '81-ui-specific-rules'
    assert slugify('🚀 Quick start') == '-quick-start'
    assert canonical_cell(['x', 'y']) == '`x`, `y`'
    assert ROW_RE.match('| `my_rule.instructions.md` | `**/*.rs` |')
    assert COMMAND_CONTEXT_RE.search('Run `/x`') and COMMAND_CONTEXT_RE.search(
        '| `/x` | y |'
    )
    assert not COMMAND_CONTEXT_RE.search('`/version` works when KMS runs as UID 1000')
    assert strip_inline_code('a `[b](c.md)` d') == 'a  d'
    assert ROW_RE.match('| `rust.instructions.md` | `**/*.rs` | x |')
    assert SLASH_RE.match('/kms-pr-review [PR#]') and not SLASH_RE.match('/tmp/x')
    assert (
        ROUTE_ROW_RE.match('| `/ci-fix` | `a\\|b` |').group(2).replace('\\|', '|')
        == 'a|b'
    )
    assert not ROUTE_ROW_RE.match('| `ci-fix` | x |')

    # Fixture-based cases: real checkers against a minimal temporary repo.
    def diags(lines: list[str]) -> set[tuple[str, str, int]]:
        found = set()
        for line in lines:
            m = re.match(r'(ERROR) (\S+):(\d+): ', line)
            assert m, f'unparsable diagnostic: {line}'
            found.add((m.group(1), m.group(2), int(m.group(3))))
        return found

    readme = '.github/skills/README.md'
    contract = '.github/skills/shared/orchestrator-contract.md'
    agents = 'AGENTS.md'
    copilot = '.github/copilot-instructions.md'
    index = '| Skill | Command |\n|---|---|\n| R | `/rust-refactor` |\n'
    route = '## Automatic skill routing\n\n| Skill | Trigger |\n|---|---|\n| `/{}` | `\\bx\\b` |\n'
    controls = (
        '`/version` works on UID 1000\n```bash\n/etc/kms\n```\n```rust\n/api/v1\n```\n'
        '1. **Path** — `/opt`\n'
    )
    skill = "---\nname: {0}\ndescription: 'Do {0} work. Use when {0} is needed.'\n---\n# {0}\n"

    def run(over: dict[str, str] | None = None) -> set[tuple[str, str, int]]:
        files = {
            'Cargo.toml': '',
            '.github/skills/rust-refactor/SKILL.md': skill.format('rust-refactor'),
            readme: '# S\n\n' + index,
            contract: '# C\n',
            copilot: route.format('rust-refactor'),
            agents: controls,
            'CONTRIBUTING.md': '# C\n',
            '.github/instructions/x.md': '# I\n',
            **(over or {}),
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'crate').mkdir()
            for rel, text in files.items():
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text, encoding='utf-8')
            repo = Repo(root)
            return diags(
                check_frontmatter(repo)
                + check_skill_index(repo)
                + check_slash_refs(repo)
                + check_links(repo)
                + check_gh_paths(repo)
                + check_routing(repo)
                + check_budgets(repo)
            )

    assert run() == set()
    # C3: missing row, stale row, duplicate row
    assert run({'.github/skills/beta/SKILL.md': skill.format('beta')}) == {
        ('ERROR', readme, 1)
    }
    assert run({readme: '# S\n\n' + index + '| G | `/gone` |\n'}) == {
        ('ERROR', readme, 6)
    }
    assert run({readme: '# S\n\n' + index + '| R | `/rust-refactor` |\n'}) == {
        ('ERROR', readme, 6)
    }
    # C4: prose in a shared file, numbered phase entry, shell fence
    assert run({contract: '# C\nRun `/retired-audit`\n'}) == {('ERROR', contract, 2)}
    assert run({contract: '# C\n1. **Refactor** — `/retired-audit`\n'}) == {
        ('ERROR', contract, 2)
    }
    assert run({contract: '# C\n1. **Refactor** — `/rust-refactor`\n'}) == set()
    assert run({agents: '# A\n```bash\n# /retired-audit\n```\n'}) == {
        ('ERROR', agents, 3)
    }
    # C7: valid regex, unknown target skill
    assert run({copilot: route.format('retired-audit')}) == {('ERROR', copilot, 5)}
    # C8: missing trigger, description length, near-duplicate, line cap
    rr = '.github/skills/rust-refactor/SKILL.md'
    rr_skill = "---\nname: rust-refactor\ndescription: '{}'\n---\n"
    assert run({rr: rr_skill.format('Refactor.')}) == {('ERROR', rr, 3)}
    # 'Use when x. ' is 12 chars: 1024 total passes, 1025 fails.
    assert run({rr: rr_skill.format('Use when x. ' + 'y' * 1012)}) == set()
    assert run({rr: rr_skill.format('Use when x. ' + 'y' * 1013)}) == {('ERROR', rr, 3)}
    beta_dup = "---\nname: beta\ndescription: 'Do rust-refactor work. Use when rust-refactor is needed.'\n---\n"
    assert run(
        {
            '.github/skills/beta/SKILL.md': beta_dup,
            readme: '# S\n\n' + index + '| B | `/beta` |\n',
        }
    ) == {('ERROR', rr, 3)}
    at_cap = controls + 'x\n' * (MAX_LINES[agents] - controls.count('\n'))
    assert run({agents: at_cap}) == set()
    assert run({agents: at_cap + 'x\n'}) == {('ERROR', agents, 1)}
    print('self-test OK')


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[1])
    ap.add_argument(
        '--fix', action='store_true', help='apply fixable corrections in place'
    )
    ap.add_argument(
        '--self-test', action='store_true', help='run built-in asserts and exit'
    )
    args = ap.parse_args()
    if args.self_test:
        self_test()
        return
    repo = Repo(_find_repo_root())
    issues = (
        check_tables(repo, args.fix)
        + check_frontmatter(repo)
        + check_skill_index(repo)
        + check_slash_refs(repo)
        + check_links(repo)
        + check_gh_paths(repo)
        + check_routing(repo)
        + check_budgets(repo)
    )
    for line in issues:
        print(line, file=sys.stderr if line.startswith('ERROR') else sys.stdout)
    if issues:
        sys.exit(1)


if __name__ == '__main__':
    main()
