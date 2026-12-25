#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Map changed files to sync rules and missing companion files with .github/sync-map.toml (stdlib only).

  sync_rules.py [--base REF]   branch since the merge base of REF (default origin/develop, else HEAD) + working tree
  sync_rules.py --staged       only the staged changes (pre-commit hook, warn only)
  sync_rules.py --enforce      exit 1 when a required companion change is missing and no `Sync-Exempt: <id> <reason>`
                               commit trailer (merge base..HEAD) exempts it
  sync_rules.py --self-test    asserts on the real map (`mise run dev:sync-rules --self-test`)

Exit codes: 0 normal, 1 missing companion with --enforce, 2 config or git error.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
CONFIG = ROOT / '.github' / 'sync-map.toml'
RULE_KEYS = {
    'id',
    'title',
    'instructions',
    'skill',
    'paths',
    'exclude',
    'status',
    'changed',
    'requires',
}


@dataclass(frozen=True)
class Change:
    path: str
    status: str  # 'A' | 'D' | 'M'
    lines: tuple[str, ...]  # added and removed diff lines, without the +/- marker


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    instructions: str | None
    skill: str | None
    paths: re.Pattern[str]
    exclude: re.Pattern[str] | None
    status: str | None
    changed: re.Pattern[str] | None
    requires: re.Pattern[str] | None


@dataclass
class Triggered:
    rule: (
        Rule  # first rule of that id that matched: supplies title, checklist and skill
    )
    paths: list[str] = field(default_factory=list)


Missing = list[tuple[Rule, str]]


def load_rules(data: dict) -> list[Rule]:
    rules = []
    for i, raw in enumerate(data.get('rule', [])):
        where = f'rule #{i} ({raw.get("id", "?")})'
        unknown = set(raw) - RULE_KEYS
        if unknown:
            raise ValueError(f'{where}: unknown key(s) {sorted(unknown)}')
        for key in ('id', 'title', 'paths'):
            if key not in raw:
                raise ValueError(f'{where}: missing key {key!r}')
        status = raw.get('status')
        if status is not None and (not status or set(status) - set('ADM')):
            raise ValueError(f'{where}: status must use only A, D, M')
        instructions, skill = raw.get('instructions'), raw.get('skill')
        if (
            instructions
            and not (ROOT / '.github' / 'instructions' / instructions).is_file()
        ):
            raise ValueError(f'{where}: no instruction file {instructions!r}')
        if skill and not (ROOT / '.github' / 'skills' / skill / 'SKILL.md').is_file():
            raise ValueError(f'{where}: no skill {skill!r}')

        def regex(key: str, flags: int) -> re.Pattern[str] | None:
            if key not in raw:
                return None
            try:
                return re.compile(raw[key], flags)
            except re.error as e:
                raise ValueError(f'{where}: bad regex in {key!r}: {e}') from e

        rules.append(
            Rule(
                id=raw['id'],
                title=raw['title'],
                instructions=instructions,
                skill=skill,
                paths=regex('paths', re.VERBOSE),
                exclude=regex('exclude', re.VERBOSE),
                status=status,
                changed=regex('changed', 0),
                requires=regex('requires', re.VERBOSE),
            )
        )
    return rules


def git(*args: str, cwd: str | None = None, check: bool = True) -> str:
    p = subprocess.run(
        ['git', '-c', 'core.quotePath=false', *args],
        cwd=cwd,
        capture_output=True,
        text=True,
    )
    if check and p.returncode != 0:
        print(f'git {" ".join(args)}: {p.stderr.strip()}', file=sys.stderr)
        sys.exit(2)
    return p.stdout


def parse_name_status(out: str) -> list[tuple[str, str]]:
    tok = out.split('\0')
    res, i = [], 0
    while i < len(tok) and tok[i]:
        code = tok[i][0]
        if code in 'RC':  # rename = delete of the old path + add of the new one
            if code == 'R':
                res.append((tok[i + 1], 'D'))
            res.append((tok[i + 2], 'A'))
            i += 3
        else:
            res.append((tok[i + 1], code if code in 'AD' else 'M'))
            i += 2
    return res


def parse_diff_lines(text: str) -> dict[str, list[str]]:
    lines: dict[str, list[str]] = {}
    header, old, cur = False, None, None
    for raw in text.split('\n'):
        if raw.startswith('diff --git '):
            header, old, cur = True, None, None
        elif raw.startswith('@@'):
            header = False
        elif header:
            # Only here are ---/+++ headers: a deleted content line `-- x` shows as `--- x`.
            if raw.startswith('--- '):
                p = raw[4:].split('\t')[0]
                old = p[2:] if p.startswith('a/') else None
            elif raw.startswith('+++ '):
                p = raw[4:].split('\t')[0]
                cur = p[2:] if p.startswith('b/') else old
        elif cur and raw[:1] in ('+', '-'):
            lines.setdefault(cur, []).append(raw[1:])
    return lines


def collect_changes(staged: bool, base: str | None) -> tuple[list[Change], str | None]:
    """Changes to check and the merge base used for the trailers (None when staged)."""
    top = git('rev-parse', '--show-toplevel').strip()
    mb = None
    if staged:
        args = ['--cached']
    else:
        ref = base or (
            'origin/develop'
            if git(
                'rev-parse', '--verify', '-q', 'origin/develop', cwd=top, check=False
            )
            else 'HEAD'
        )
        mb = git('merge-base', ref, 'HEAD', cwd=top).strip()
        args = [mb]
    names = git('diff', '--name-status', '-M', '-z', *args, cwd=top)
    lines = parse_diff_lines(
        git('diff', '-U0', '--no-color', '--no-ext-diff', '-M', *args, cwd=top)
    )
    changes = [
        Change(p, s, tuple(lines.get(p, ()))) for p, s in parse_name_status(names)
    ]
    if not staged:
        for p in git('ls-files', '--others', '--exclude-standard', '-z', cwd=top).split(
            '\0'
        ):
            if p:
                try:
                    text = (Path(top) / p).read_text(errors='ignore')
                except OSError:
                    text = ''
                changes.append(Change(p, 'A', tuple(text.splitlines())))
    return changes, mb


def parse_exemptions(text: str, known_ids: set[str]) -> dict[str, str]:
    """`Sync-Exempt: <id> <reason>` trailer values, one per line."""
    exempt = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        rid, _, reason = line.strip().partition(' ')
        if rid not in known_ids:
            print(f"Sync-Exempt: unknown rule id '{rid}' ignored", file=sys.stderr)
        elif not reason.strip():
            print(f'Sync-Exempt: {rid} needs a reason; ignored', file=sys.stderr)
        else:
            exempt[rid] = reason.strip()
    return exempt


def matches(rule: Rule, c: Change) -> bool:
    return bool(
        rule.paths.search(c.path)
        and not (rule.exclude and rule.exclude.search(c.path))
        and (rule.status is None or c.status in rule.status)
        and (rule.changed is None or any(rule.changed.search(ln) for ln in c.lines))
    )


def evaluate(
    rules: list[Rule], changes: list[Change], exempt: dict[str, str]
) -> tuple[dict[str, Triggered], Missing, Missing]:
    triggered: dict[str, Triggered] = {}
    missing: Missing = []
    exempted: Missing = []
    for rule in rules:
        hit = [c.path for c in changes if matches(rule, c)]
        if not hit:
            continue
        t = triggered.setdefault(rule.id, Triggered(rule))
        t.paths.extend(p for p in hit if p not in t.paths)
        if rule.requires and not any(rule.requires.search(c.path) for c in changes):
            (exempted if rule.id in exempt else missing).append((rule, hit[0]))
    return triggered, missing, exempted


def sort_key(rid: str) -> tuple[int, ...]:
    if re.fullmatch(r'\d+(\.\d+)*', rid):
        return (0, *map(int, rid.split('.')))
    return (1,)


def compact(p: re.Pattern[str]) -> str:
    return re.sub(r'\s+', '', p.pattern) if p.flags & re.VERBOSE else p.pattern


def report(
    triggered: dict[str, Triggered], missing: Missing, exempted: Missing, exempt: dict
) -> None:
    if not triggered:
        print('No sync rule triggered.')
        return
    n = len({p for t in triggered.values() for p in t.paths})
    print(f'Sync rules triggered by {n} changed file(s):')
    for rid in sorted(triggered, key=sort_key):
        t = triggered[rid]
        print(f'  {rid:<11}{t.rule.title}')
        if t.rule.instructions:
            print(f'             checklist: .github/instructions/{t.rule.instructions}')
        if t.rule.skill:
            print(f'             run: /{t.rule.skill}')
        more = f' (+{len(t.paths) - 1} more)' if len(t.paths) > 1 else ''
        print(f'             files: {t.paths[0]}{more}')
    if missing:
        print('MISSING companion changes:')
        for rule, path in sorted(missing, key=lambda m: sort_key(m[0].id)):
            print(f'  {rule.id:<11}{rule.title}')
            print(
                f'             {path} changed, but no changed file matches: {compact(rule.requires)}'
            )
            print(
                f'             fix the companion, or exempt in a commit message: Sync-Exempt: {rule.id} <reason>'
            )
    if exempted:
        print('EXEMPT:')
        for rid in sorted({r.id for r, _ in exempted}, key=sort_key):
            print(f'  {rid:<11}{exempt[rid]}')


def self_test() -> None:
    rules = load_rules(tomllib.loads(CONFIG.read_text(encoding='utf-8')))

    def C(path: str, status: str = 'M', *lines: str) -> Change:
        return Change(path, status, lines)

    CL = C('CHANGELOG/x.md')
    route = C('crate/server/src/routes/health.rs', 'M', '#[post("/foo")]')
    openapi = C('crate/server/documentation/openapi.yaml')

    def run(*changes: Change, exempt: dict | None = None):
        return evaluate(rules, list(changes), exempt or {})

    def ids(res) -> set[str]:
        return {r.id for r, _ in res[1]}

    assert ids(run(route, CL)) == {'4.2'}
    assert ids(run(route, CL, openapi)) == set()
    res = run(C('crate/server/src/routes/health.rs', 'M', '    let x = 1;'), CL)
    assert ids(res) == set() and {'4.2', '4.10'} <= res[0].keys()
    res = run(route, CL, exempt={'4.2': 'no API change'})
    assert ids(res) == set() and {r.id for r, _ in res[2]} == {'4.2'}
    assert ids(
        run(C('ui/tests/e2e/a.spec.ts', 'D'), C('ui/tests/e2e/b.spec.ts', 'A'))
    ) == {'4.16'}
    res = run(C('.mise/tasks/test/README.md'))
    assert ids(res) == set() and '4.21' not in res[0]
    assert ids(run(C('.mise/tasks/test/db/redis'))) == {'4.21'}
    res = run(C('.github/skills/adr/SKILL.md'))
    assert ids(res) == set() and '4.23' in res[0]
    assert '4.23' not in run(C('.github/workflows/main.yml'))[0]
    sql = C('crate/server_database/src/stores/sql/query.sql', 'M', 'create table foo (')
    assert ids(run(sql, CL)) == {'4.18'}
    assert ids(run(C('crate/server/src/tests/foo.rs'))) == set()
    clap = C(
        'crate/clients/clap/src/actions/symmetric/foo.rs',
        'A',
        '#[derive(Parser, Debug)]',
    )
    ckms_test = C('crate/clients/ckms/src/tests/foo.rs')
    assert ids(run(clap, ckms_test, CL)) == {'4.4'}
    assert ids(run(clap, ckms_test, CL, C('ui/src/actions/Symmetric/Foo.tsx'))) == set()
    rng = C('crate/clients/clap/src/actions/rng.rs', 'M', '    #[arg(long)]')
    assert ids(run(rng, CL)) == {'4.4'}
    op = C('crate/server/src/core/operations/foo.rs', 'A')
    assert ids(run(op, CL)) == {'4.10'}
    assert ids(run(op, CL, C('test_vectors/x/manifest.toml'))) == set()
    kmip = C(
        'crate/kmip/src/kmip_1_4/kmip_data_structures.rs',
        'M',
        '    Ok(Attribute::RandomNumberGenerator(_))',
    )
    assert ids(run(kmip, CL)) == {'4.10'}
    assert ids(run(kmip, CL, C('test_vectors/x/manifest.toml'))) == set()
    assert (
        ids(
            run(
                C(
                    'crate/kmip/src/kmip_1_4/kmip_data_structures.rs',
                    'M',
                    '    // comment only',
                ),
                CL,
            )
        )
        == set()
    )
    assert (
        '4.8'
        in run(C('crate/crypto/src/x.rs', 'M', '#[cfg(feature = "non-fips")]'), CL)[0]
    )
    hsm_caps = C(
        'crate/hsm/proteccio/src/lib.rs', 'M', '    supports_key_templates: true,'
    )
    algo_support = C('documentation/docs/hsm_support/algorithm_support.md')
    assert ids(run(hsm_caps, CL)) == {'4.22'}
    assert ids(run(hsm_caps, CL, algo_support)) == set()
    assert (
        ids(run(C('crate/hsm/proteccio/src/lib.rs', 'M', '    let x = 1;'), CL))
        == set()
    )
    kdf = C(
        'crate/hsm/base_hsm/src/session/sp800_108.rs',
        'M',
        '    CKM_SP800_108_COUNTER_KDF,',
    )
    algorithms_page = C(
        'documentation/docs/certifications_and_compliance/cryptographic_algorithms/algorithms.md'
    )
    assert ids(run(kdf, CL)) == {'4.22'}
    assert ids(run(kdf, CL, algorithms_page)) == set()
    ckm_call = C(
        'crate/server/src/core/operations/encrypt.rs',
        'M',
        '    ckm_rsa_pkcs_oaep_encrypt(key)',
    )
    assert '4.22' not in ids(run(ckm_call, CL))
    repository_md = C('REPOSITORY.md')
    new_crate = C('crate/hsm/foo/Cargo.toml', 'A')
    assert ids(run(new_crate, CL)) == {'4.14'}
    assert ids(run(new_crate, CL, repository_md)) == set()
    assert ids(run(C('crate/server/Cargo.toml', 'M'), CL)) == set()
    assert ids(run(C('Cargo.toml', 'M', '  "crate/hsm/foo",'), CL)) == {'4.14'}
    assert ids(run(C('Cargo.toml', 'M', 'tokio = "1"'), CL)) == set()
    assert ids(run(C('crate/crypto/openssl_versions.json'), CL)) == {'4.14'}
    assert ids(run(C('.gitmodules', 'M', '\tpath = foo'), CL)) == {'4.14'}
    assert ids(run(C('.gitmodules', 'M', '\tbranch = develop'), CL)) == set()
    known = {r.id for r in rules}
    assert parse_exemptions('4.2 no API change\n\nchangelog\nbogus x\n', known) == {
        '4.2': 'no API change'
    }
    good = {'id': 'x', 'title': 't', 'paths': 'a'}
    for bad in ({'oops': 1}, {'instructions': 'nope.instructions.md'}):
        try:
            load_rules({'rule': [{**good, **bad}]})
        except ValueError:
            continue
        raise AssertionError(f'load_rules accepted {bad}')
    print('self-test OK')


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--base', help='compare with the merge base of REF and HEAD')
    ap.add_argument('--staged', action='store_true', help='only the staged changes')
    ap.add_argument(
        '--enforce', action='store_true', help='exit 1 on a missing companion'
    )
    ap.add_argument('--self-test', action='store_true', help='run the built-in asserts')
    args = ap.parse_args()
    if args.staged and args.base:
        ap.error('--staged and --base are mutually exclusive')
    if args.self_test:
        try:
            self_test()
        except ValueError as e:
            print(f'sync-map.toml: {e}', file=sys.stderr)
            return 2
        return 0
    try:
        rules = load_rules(tomllib.loads(CONFIG.read_text(encoding='utf-8')))
    except (ValueError, OSError, tomllib.TOMLDecodeError) as e:
        print(f'sync-map.toml: {e}', file=sys.stderr)
        return 2
    changes, mb = collect_changes(args.staged, args.base)
    exempt = {}
    if mb is not None:
        exempt = parse_exemptions(
            git('log', '--format=%(trailers:key=Sync-Exempt,valueonly)', f'{mb}..HEAD'),
            {r.id for r in rules},
        )
    triggered, missing, exempted = evaluate(rules, changes, exempt)
    report(triggered, missing, exempted, exempt)
    return 1 if args.enforce and missing else 0


if __name__ == '__main__':
    sys.exit(main())
