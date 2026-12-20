#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Bump the crates `cargo audit` reports as vulnerable and record the matching `cargo vet` exemptions.

Each vulnerable crate is moved to the newest release its Cargo.toml requirements allow
(`cargo update --package name@version`). The `cargo vet` exemptions the bump needs are added
as described in .github/instructions/dependencies.instructions.md section 2: they are
unaudited, never certified. Advisories without a compatible patched release stay open and are
listed in remaining.md. Warnings (unmaintained, unsound, yanked) are not handled.

Writes --out/pr-body.md only when an advisory was fixed, and --out/remaining.md only when an
advisory is still open. Run from the repository root.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

Hits = dict[str, set[tuple[str, str]]]

BUILD_TIME_NOTE = 'priority: build-time code (sys/proc-macro/build.rs) — needs manual audit, tracked as backlog per issue #1265'
REMAINING_HEADING = '## RustSec advisories needing a manual bump'
REMAINING_HINT = (
    'No semver-compatible patched release: bump the parent crate in Cargo.toml, or add a reasoned '
    'ignore to deny.toml + .cargo/audit.toml + sbom/openvex.json.'
)
REVIEW_LINE = (
    'cargo vet exemptions above are unaudited: review them before merging (#1265).'
)


def vulnerabilities(report: dict) -> Hits:
    """Advisory id -> {(crate, version)} hit, for the `vulnerabilities` of a `cargo audit --json` report."""
    hits: Hits = {}
    for item in (report.get('vulnerabilities') or {}).get('list') or []:
        pkg = item['package']
        hits.setdefault(item['advisory']['id'], set()).add(
            (pkg['name'], pkg['version'])
        )
    return hits


def is_build_time(name: str, kinds: set[str]) -> bool:
    return name.endswith('-sys') or bool(kinds & {'proc-macro', 'custom-build'})


def exemption_notes(build_time: bool, ids: list[str], direct: bool = True) -> str:
    """`direct` is False for a crate the bump pulled in without it being vulnerable itself."""
    if build_time:
        return BUILD_TIME_NOTE
    what = (
        'bumped by maint-rustsec-autofix for'
        if direct
        else 'pulled in by maint-rustsec-autofix bumps for'
    )
    return f"{what} {', '.join(ids)} — unaudited, pending review"


def remaining_body(remaining: Hits) -> str:
    if not remaining:
        return ''
    lines = [REMAINING_HEADING, '']
    for adv in sorted(remaining):
        crates = ', '.join(f'{n}@{v}' for n, v in sorted(remaining[adv]))
        lines.append(f'- {adv}: {crates}')
    return '\n'.join([*lines, '', REMAINING_HINT, ''])


def pr_body(
    fixed: Hits,
    remaining: Hits,
    bumps: dict[str, tuple[list[str], list[str]]],
    exemptions: list[tuple[str, str, bool]],
) -> str:
    """`bumps` maps a crate name to its (old versions, new versions)."""
    rows = ['| Advisory | Crate | From | To |', '| --- | --- | --- | --- |']
    for adv in sorted(fixed):
        for name in sorted({n for n, _ in fixed[adv]}):
            old, new = bumps.get(name, ([], []))
            rows.append(f"| {adv} | {name} | {', '.join(old)} | {', '.join(new)} |")
    parts = ['## RustSec advisories fixed', '', *rows, '']
    if remaining:
        parts += [remaining_body(remaining)]
    if exemptions:
        parts += ['## cargo vet exemptions added', '']
        parts += [
            f"- {n} {v}{' (build-time)' if bt else ''}" for n, v, bt in exemptions
        ]
        parts += ['']
    parts += [REVIEW_LINE, '']
    return '\n'.join(parts)


def run(*cmd: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, check=check)


def audit() -> Hits:
    proc = run(
        'cargo', 'audit', '--json', check=False
    )  # exit 1 = vulnerabilities found
    try:
        return vulnerabilities(json.loads(proc.stdout))
    except json.JSONDecodeError as exc:
        raise SystemExit(
            f'cargo audit gave no JSON (exit {proc.returncode}): {proc.stderr.strip()}'
        ) from exc


def locked_versions() -> dict[str, list[str]]:
    with open('Cargo.lock', 'rb') as f:
        versions: dict[str, list[str]] = {}
        for p in tomllib.load(f)['package']:
            versions.setdefault(p['name'], []).append(p['version'])
    return versions


def vet_failures() -> list[tuple[str, str, list[str]]]:
    """Packages `cargo vet check --locked` rejects, with the criteria they miss."""
    proc = run(
        'cargo', 'vet', 'check', '--locked', '--output-format', 'json', check=False
    )
    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError:
        report = None
    if report is not None:
        if report.get('conclusion') == 'success':
            return []
        found = [
            (f['name'], f['version'], f['missing_criteria'])
            for f in report.get('failures') or []
        ]
    else:  # text format quoted in dependencies.instructions.md section 2
        text = run('cargo', 'vet', 'check', '--locked', check=False)
        found = [
            (m[1], m[2], [c.strip() for c in m[3].split(',')])
            for m in re.finditer(
                r'^\s*(\S+):(\S+) missing \[(.*)\]', text.stdout + text.stderr, re.M
            )
        ]
    if not found:
        raise SystemExit(
            f'cargo vet check failed without a parsable failure:\n{proc.stdout}{proc.stderr}'
        )
    return found


def add_exemptions(fixed: Hits) -> list[tuple[str, str, bool]]:
    run(
        'cargo', 'vet', 'check', check=False
    )  # fetches imports, prunes stale exemptions
    failures = vet_failures()
    if not failures:
        return []
    meta = json.loads(
        run('cargo', 'metadata', '--format-version', '1', '--locked').stdout
    )
    kinds: dict[tuple[str, str], set[str]] = {}
    for p in meta['packages']:
        kinds[(p['name'], p['version'])] = {k for t in p['targets'] for k in t['kind']}
    ids_by_crate: dict[str, list[str]] = {}
    for adv, crates in fixed.items():
        for name, _ in crates:
            ids_by_crate.setdefault(name, []).append(adv)
    exemptions = []
    for name, version, criteria in failures:
        build_time = is_build_time(name, kinds.get((name, version), set()))
        cmd = ['cargo', 'vet', 'add-exemption', name, version]
        for c in criteria:
            cmd += ['--criteria', c]
        cmd += [
            '--notes',
            exemption_notes(build_time, sorted(ids_by_crate.get(name, []))),
        ]
        run(*cmd)
        exemptions.append((name, version, build_time))
    if vet_failures():
        raise SystemExit('cargo vet still fails after adding exemptions')
    return exemptions


def write_remaining(out: Path, remaining: Hits) -> None:
    for adv in sorted(remaining):
        for name, version in sorted(remaining[adv]):
            print(f'::warning::{adv} {name}@{version} needs a manual bump')
    body = remaining_body(remaining)
    (out / 'remaining.md').write_text(body, encoding='utf-8')
    summary = os.environ.get('GITHUB_STEP_SUMMARY')
    if summary:
        with open(summary, 'a', encoding='utf-8') as f:
            f.write(body)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument(
        '--out',
        required=True,
        type=Path,
        help='directory receiving pr-body.md / remaining.md',
    )
    out: Path = ap.parse_args().out
    out.mkdir(parents=True, exist_ok=True)

    before = audit()
    if not before:
        print('No RustSec vulnerability.')
        return 0
    old_versions = locked_versions()

    for name, version in sorted(
        {pair for crates in before.values() for pair in crates}
    ):
        if (
            run(
                'cargo', 'update', '--package', f'{name}@{version}', check=False
            ).returncode
            != 0
        ):
            print(f'::warning::cargo update {name}@{version} failed')

    remaining = audit()
    fixed = {adv: crates for adv, crates in before.items() if adv not in remaining}
    if not fixed:
        run('git', 'checkout', '--', 'Cargo.lock')
        write_remaining(out, remaining)
        return 0

    new_versions = locked_versions()
    bumps = {
        name: (old_versions.get(name, []), new_versions.get(name, []))
        for crates in fixed.values()
        for name, _ in crates
    }
    exemptions = add_exemptions(fixed)
    (out / 'pr-body.md').write_text(
        pr_body(fixed, remaining, bumps, exemptions), encoding='utf-8'
    )
    if remaining:
        write_remaining(out, remaining)
    for adv in sorted(fixed):
        print(f'fixed {adv}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
