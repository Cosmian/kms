#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Performance regression report between two benchmarks published on package.cosmian.com.

Fetches `<base-url>/kms/<version>/benchmarks/<dir>/{env.json,load_*.json,criterion.json}`
for both versions (falling back to the flat `benchmarks/` layout used by older releases),
compares every load-test point and Criterion benchmark, and prints a markdown report.

Usage: regression_report.py <base_version> <new_version> [--dir ckms_bench]
           [--threshold 5] [--base-url https://package.cosmian.com] [--output FILE] [--fail] [--all]
Exit status: 1 when --fail is given and a section's geometric-mean slowdown exceeds the threshold, a load point collapsed, an encryption/signature load point dropped from the new version, or no benchmark id matches the baseline. Single points beyond the threshold are reported but do not fail on their own. Benchmarks only in the new version never fail.
"""
from __future__ import annotations

import argparse
import json
import math
import re
import subprocess
import sys


def fetch(url: str) -> str | None:
    """GET url via curl (uses the system CA store; python.org builds on macOS have none)."""
    r = subprocess.run(
        ['curl', '-sSL', '--max-time', '60', '-w', '\n%{http_code}', url],
        capture_output=True,
        text=True,
    )
    if r.returncode:
        sys.exit(f"ERROR: curl failed for {url}: {r.stderr.strip()}")
    body, _, code = r.stdout.rpartition('\n')
    if code == '404':
        return None
    if code != '200':
        sys.exit(f"ERROR: GET {url} -> HTTP {code}")
    return body


def jsonl(text: str) -> list[dict]:
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def load_version(base_url: str, version: str, subdir: str) -> dict:
    """Return {'env': dict, 'load': {key: row}, 'crit': {id: ns}, 'url': str}."""
    root = f"{base_url}/kms/{version}/benchmarks"
    for url in (f"{root}/{subdir}", root):
        index = fetch(f"{url}/")
        if index and ('load_' in index or 'criterion.json' in index):
            break
    else:
        sys.exit(
            f"ERROR: no benchmark data published for {version} under {root}/{subdir}/"
        )
    files = re.findall(r'href="(load_[^"/]+\.json|criterion\.json|env\.json)"', index)
    out = {'env': {}, 'load': {}, 'crit': {}, 'url': url}
    for name in files:
        text = fetch(f"{url}/{name}")
        if text is None:
            continue
        if name == 'env.json':
            out['env'] = json.loads(text)
        elif name == 'criterion.json':
            for row in jsonl(text):
                if row.get('reason') == 'benchmark-complete':
                    # `ckms bench --version-label` rewrites "A/B/C" into "A/<label>/B - C": undo it to align with unlabelled runs.
                    section, _, rest = row['id'].partition('/')
                    label, _, row_name = rest.partition('/')
                    if re.fullmatch(r'v?\d+\.\d+\.\d+\S*', label):
                        rest = row_name.replace(' - ', '/')
                    cid = f"{section}/{rest}" if rest else section
                    m = row['median']
                    out['crit'][cid] = (
                        m['estimate'],
                        m['lower_bound'],
                        m['upper_bound'],
                    )
        else:
            for row in jsonl(text):
                out['load'][
                    (row['protocol'], row['operation'], row['concurrency'])
                ] = row
    if not out['load'] and not out['crit']:
        sys.exit(
            f"ERROR: {url} lists no usable load_*.json / criterion.json for {version}"
        )
    return out


# A healthy load sweep sustains hundreds of req/s at concurrency 1; below this the point collapsed
# (server regression, timeouts or a harness/server mismatch: the report cannot tell which).
MIN_RPS = 10.0


def pct(old: float, new: float) -> float:
    return (new - old) / old * 100.0 if old else 0.0


def geomean_shift(pairs: list[tuple[float, float]]) -> float | None:
    """Geometric-mean change in percent of new/old over positive pairs; None when there are none."""
    logs = [math.log(n / o) for o, n in pairs if o > 0 and n > 0]
    return (math.exp(sum(logs) / len(logs)) - 1) * 100.0 if logs else None


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument('base')
    ap.add_argument('new')
    ap.add_argument('--dir', default='ckms_bench')
    ap.add_argument('--threshold', type=float, default=5.0)
    ap.add_argument('--base-url', default='https://package.cosmian.com')
    ap.add_argument('--output')
    ap.add_argument('--fail', action='store_true')
    ap.add_argument(
        '--all',
        action='store_true',
        help='list every compared benchmark, not only regressions',
    )
    a = ap.parse_args()

    old, new = (load_version(a.base_url, v, a.dir) for v in (a.base, a.new))
    th = a.threshold
    lines = [
        f"# Performance regression report: {a.base} -> {a.new}",
        '',
        f"Threshold: {th:g}%. A section fails when its geometric-mean shift exceeds it (load: throughput drop and p95 increase both beyond it; Criterion: median time increase). Single points beyond it (load: both metrics; Criterion: with non-overlapping confidence intervals) are listed as REGRESSION for diagnosis only: single runs on the benchmark runner vary by 10-35% per Criterion id between runs of the same code.",
        '',
    ]

    # Comparisons are only meaningful on the same machine and parameters.
    keys = (
        'cpu_model',
        'cpu_logical_cores',
        'mem_gb',
        'variant',
        'build_mode',
        'bench_time_s',
        'bench_concurrency',
        'bench_warmup_s',
        'http_workers',
    )
    diff = [k for k in keys if old['env'].get(k) != new['env'].get(k)]
    if diff:
        lines += [
            '> **WARNING: environments differ, results are not comparable:** '
            + ', '.join(
                f"`{k}` ({old['env'].get(k)} vs {new['env'].get(k)})" for k in diff
            ),
            '',
        ]

    regress = 0
    geomean_regress = 0
    noise = 0
    collapsed = 0

    def section(
        title: str,
        header: str,
        rows: list[tuple[str, str]],
        shift: str,
        geo_bad: bool,
    ) -> None:
        """rows: (status, markdown row); status is OK / REGRESSION / noise / COLLAPSE / RECOVERED.

        Lists regressions and collapsed points (RECOVERED is informational), or every row with --all.
        `shift` describes the section's geometric-mean shift; `geo_bad` says it exceeds the threshold.
        """
        nonlocal regress, geomean_regress, noise, collapsed
        bad = sum(1 for s, _ in rows if s == 'REGRESSION')
        noisy = sum(1 for s, _ in rows if s == 'noise')
        broken = sum(1 for s, _ in rows if s == 'COLLAPSE')
        regress += bad
        geomean_regress += geo_bad
        noise += noisy
        collapsed += broken
        shown = [r for s, r in rows if a.all or s in ('REGRESSION', 'COLLAPSE')]
        lines.extend(
            [
                f"## {title}",
                '',
                f"{len(rows)} compared 1 to 1, **{bad} regression(s)**, {noisy} above threshold but within noise"
                + (
                    f", **{broken} COLLAPSE** (new throughput below {MIN_RPS:g} req/s: unexplained collapse, investigate)."
                    if broken
                    else '.'
                ),
                '',
                f"Geometric-mean shift: {shift} -> "
                + ('**GEOMEAN REGRESSION**' if geo_bad else 'OK'),
                '',
            ]
        )
        if shown:
            lines.extend([header, '|' + '---|' * (header.count('|') - 1), *shown, ''])

    # Load tests: every (protocol, operation, concurrency) present in both versions.
    # Point regression = throughput drop AND p95 increase both beyond the threshold.
    rows = []
    tp_pairs, p95_pairs = [], []
    for k in sorted(old['load'].keys() & new['load'].keys()):
        o, n = old['load'][k], new['load'][k]
        d_tp, d_p95 = pct(o['throughput_rps'], n['throughput_rps']), pct(
            o['p95_ms'], n['p95_ms']
        )
        if n['throughput_rps'] < MIN_RPS:
            status = 'COLLAPSE'
        elif o['throughput_rps'] < MIN_RPS:
            status = 'RECOVERED'
        else:
            status = 'REGRESSION' if -d_tp > th and d_p95 > th else 'OK'
            tp_pairs.append((o['throughput_rps'], n['throughput_rps']))
            p95_pairs.append((o['p95_ms'], n['p95_ms']))
        rows.append(
            (
                status,
                f"| {k[0]} | {k[1]} | {k[2]} | {o['throughput_rps']:.0f} -> {n['throughput_rps']:.0f} "
                f"({d_tp:+.1f}%) | {o['p95_ms']:.3f} -> {n['p95_ms']:.3f} ms ({d_p95:+.1f}%) | {status} |",
            )
        )
    tp_shift, p95_shift = geomean_shift(tp_pairs), geomean_shift(p95_pairs)
    load_bad = (
        tp_shift is not None
        and p95_shift is not None
        and -tp_shift > th
        and p95_shift > th
    )
    section(
        'Load tests',
        '| Protocol | Operation | Concurrency | Throughput (req/s) | p95 latency | Status |',
        rows,
        (
            'n/a'
            if tp_shift is None or p95_shift is None
            else f"throughput {tp_shift:+.1f}%, p95 {p95_shift:+.1f}%"
        ),
        load_bad,
    )

    # Criterion: lower median time is better. A single slowdown beyond the threshold only counts as a
    # point regression when the confidence intervals do not overlap (new lower bound > old upper bound).
    rows = []
    crit_pairs = []
    for k in sorted(old['crit'].keys() & new['crit'].keys()):
        (o, _, o_hi), (n, n_lo, _) = old['crit'][k], new['crit'][k]
        d = pct(o, n)
        status = 'OK' if d <= th else ('REGRESSION' if n_lo > o_hi else 'noise')
        crit_pairs.append((o, n))
        rows.append(
            (
                status,
                f"| {k} | {o / 1e3:.1f} -> {n / 1e3:.1f} us ({d:+.1f}%) | {status} |",
            )
        )
    crit_shift = geomean_shift(crit_pairs)
    section(
        'Criterion micro-benchmarks',
        '| Benchmark | Median time | Status |',
        rows,
        'n/a' if crit_shift is None else f"median time {crit_shift:+.1f}%",
        crit_shift is not None and crit_shift > th,
    )

    missing = [('load', k) for k in old['load'].keys() ^ new['load'].keys()] + [
        ('criterion', k) for k in old['crit'].keys() ^ new['crit'].keys()
    ]
    # New-only benchmarks are informational. Only encryption/signature load points dropped from the
    # new version fail; a dropped Criterion id is a warning (one-off sample gaps in published runs).
    dropped = [('load', k) for k in old['load'].keys() - new['load'].keys()]
    strict = [
        m for m in dropped if re.search(r'encrypt|sign', str(m[1]), re.IGNORECASE)
    ]
    # Baseline has data but nothing in common with the new version: keys do not line up.
    nothing_matched = [
        c for c in ('load', 'crit') if old[c] and not old[c].keys() & new[c].keys()
    ]
    if missing:
        lines[3:3] = [
            f"> **WARNING: {len(missing)} benchmark(s) exist in only one version and were NOT compared"
            + (
                f", including {len(strict)} encryption/signature one(s)"
                if strict
                else ''
            )
            + (
                f" ({', '.join(nothing_matched)}: nothing matched at all, ids do not line up)"
                if nothing_matched
                else ''
            )
            + '.** See the list at the end of this report.',
            '',
        ]
        lines += ['## Not comparable (present in only one version)', '']
        lines += [f"- {kind}: `{k}`" for kind, k in sorted(missing, key=str)] + ['']
    lines += [
        '## Sources',
        '',
        f"- {a.base}: {old['url']}/",
        f"- {a.new}: {new['url']}/",
        '',
    ]

    report = '\n'.join(lines)
    print(report)
    if a.output:
        with open(a.output, 'w', encoding='utf-8') as f:
            f.write(report)
    return (
        1
        if a.fail and (geomean_regress or collapsed or nothing_matched or strict)
        else 0
    )


if __name__ == '__main__':
    sys.exit(main())
