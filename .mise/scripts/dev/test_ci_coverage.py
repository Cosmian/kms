#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Regression tests of the `suites` guard of ci_coverage.py.

Run: python3 -m unittest discover -s .mise/scripts/dev -p 'test_ci_coverage.py'   (or `mise run dev:python-tests`)
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import ci_coverage as cov


def write(directory: Path, name: str, text: str) -> Path:
    path = directory / name
    path.write_text(text, encoding='utf-8')
    return path


class IntegrationTargetTest(unittest.TestCase):
    def test_lib_only_run_misses_integration_targets(self):
        run = ['test', '--workspace', '--lib']
        self.assertFalse(cov.runs_integration_target(run, 'crate_a', 'my_test'))

    def test_workspace_tests_run_covers_every_target(self):
        run = ['test', '--workspace', '--lib', '--tests']
        self.assertTrue(cov.runs_integration_target(run, 'crate_a', 'my_test'))
        self.assertTrue(
            cov.runs_integration_target(
                ['test', '--workspace', '--all-targets'], 'crate_a', 'my_test'
            )
        )

    def test_package_scope_must_name_the_package(self):
        run = ['test', '-p', 'crate_b', '--tests']
        self.assertFalse(cov.runs_integration_target(run, 'crate_a', 'my_test'))
        self.assertTrue(cov.runs_integration_target(run, 'crate_b', 'my_test'))

    def test_named_target_covers_only_itself(self):
        run = ['test', '-p', 'crate_a', '--test', 'my_test']
        self.assertTrue(cov.runs_integration_target(run, 'crate_a', 'my_test'))
        self.assertFalse(cov.runs_integration_target(run, 'crate_a', 'other_test'))

    def test_unscoped_tests_run_covers_nothing(self):
        self.assertFalse(
            cov.runs_integration_target(['test', '--tests'], 'crate_a', 'my_test')
        )


class CargoTestRunsTest(unittest.TestCase):
    def test_alias_is_expanded_and_no_run_is_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = write(
                Path(tmp),
                'run.sh',
                'cargo test-fips -- --nocapture\n'
                'cargo test --workspace --tests --no-run\n'
                '# cargo test --workspace --tests\n',
            )
            original = cov.cargo_aliases
            cov.cargo_aliases = lambda: {'test-fips': ['test', '--lib', '--workspace']}
            try:
                runs = cov.cargo_test_runs({script})
            finally:
                cov.cargo_aliases = original
        self.assertEqual(runs, [['test', '--lib', '--workspace', '--', '--nocapture']])


if __name__ == '__main__':
    unittest.main()
