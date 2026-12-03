#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unit tests of the `--fail` gate of regression_report.py.

The gate fails on a geometric-mean shift per section (or a collapsed load point), not on single points:
single Criterion ids vary by 10-35% between runs of the same code on the benchmark runner.
Run: python3 -m unittest discover -s .mise/scripts/bench -p 'test_regression_report.py'
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
import regression_report  # noqa: E402

N_CRIT = 20
LOAD_KEYS = [('ttlv-json', 'encrypt', c) for c in (1, 4)] + [('jose', 'sign', 1)]


def crit_rows(
    scale: float = 1.0, outliers: int = 0, outlier_scale: float = 1.15
) -> str:
    """Criterion JSON lines; the first `outliers` ids are `outlier_scale` slower with tight CIs."""
    out = []
    for i in range(N_CRIT):
        s = outlier_scale if i < outliers else scale
        m = 1000.0 * s
        out.append(
            json.dumps(
                {
                    'reason': 'benchmark-complete',
                    'id': f"group/bench{i}",
                    'median': {
                        'estimate': m,
                        'lower_bound': m * 0.995,
                        'upper_bound': m * 1.005,
                    },
                }
            )
        )
    return '\n'.join(out)


def load_rows(tp: float = 1.0, p95: float = 1.0, collapse_first: bool = False) -> str:
    out = []
    for i, (proto, op, conc) in enumerate(LOAD_KEYS):
        rps = 5.0 if collapse_first and i == 0 else 1000.0 * tp
        out.append(
            json.dumps(
                {
                    'protocol': proto,
                    'operation': op,
                    'concurrency': conc,
                    'throughput_rps': rps,
                    'p95_ms': 2.0 * p95,
                }
            )
        )
    return '\n'.join(out)


def run_gate(new_crit: str, new_load: str) -> tuple[int, str]:
    """Run main() with --fail on in-memory published reports; returns (exit code, report)."""
    base = {
        'criterion.json': crit_rows(),
        'load_ttlv-json.json': load_rows(),
        'env.json': '{}',
    }
    new = {
        'criterion.json': new_crit,
        'load_ttlv-json.json': new_load,
        'env.json': '{}',
    }

    def fake_fetch(url: str) -> str | None:
        version, _, rest = url.removeprefix('http://x/kms/').partition(
            '/benchmarks/ckms_bench/'
        )
        files = base if version == 'base' else new
        if rest == '':
            return ''.join(f'<a href="{n}">{n}</a>' for n in files)
        return files.get(rest)

    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / 'report.md'
        argv = [
            'rr',
            'base',
            'new',
            '--base-url',
            'http://x',
            '--fail',
            '--output',
            str(out),
        ]
        with (
            mock.patch.object(regression_report, 'fetch', fake_fetch),
            mock.patch.object(sys, 'argv', argv),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            code = regression_report.main()
        return code, out.read_text(encoding='utf-8')


class GateTest(unittest.TestCase):
    def test_outliers_over_small_global_shift_pass(self) -> None:
        # +3% everywhere and two 15% outliers with non-overlapping CIs: diagnostic rows only.
        code, report = run_gate(crit_rows(scale=1.03, outliers=2), load_rows())
        self.assertEqual(code, 0, report)
        self.assertEqual(report.count('| REGRESSION |'), 2, report)
        self.assertNotIn('GEOMEAN REGRESSION', report)

    def test_global_criterion_slowdown_fails(self) -> None:
        code, report = run_gate(crit_rows(scale=1.08), load_rows())
        self.assertEqual(code, 1, report)
        self.assertIn('GEOMEAN REGRESSION', report)

    def test_load_throughput_and_p95_both_beyond_threshold_fail(self) -> None:
        code, report = run_gate(crit_rows(), load_rows(tp=0.92, p95=1.08))
        self.assertEqual(code, 1, report)
        self.assertIn('GEOMEAN REGRESSION', report)

    def test_load_throughput_drop_alone_passes(self) -> None:
        code, report = run_gate(crit_rows(), load_rows(tp=0.92, p95=1.02))
        self.assertEqual(code, 0, report)

    def test_collapsed_load_point_fails(self) -> None:
        code, report = run_gate(crit_rows(), load_rows(collapse_first=True))
        self.assertEqual(code, 1, report)
        self.assertIn('COLLAPSE', report)


if __name__ == '__main__':
    unittest.main()
