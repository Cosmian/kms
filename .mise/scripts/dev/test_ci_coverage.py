#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Regression tests of the `suites` guard of ci_coverage.py.

Run: python3 -m unittest discover -s .mise/scripts/dev -p 'test_ci_coverage.py'   (or `mise run dev:python-tests`)
"""

from __future__ import annotations

import subprocess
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


class RepoFixture(unittest.TestCase):
    """Points `cov.REPO` at a throwaway git repository for the duration of a test."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self._tmp.name)
        subprocess.run(['git', 'init', '-q'], cwd=self.repo, check=True)
        self._original = cov.REPO
        cov.REPO = self.repo

    def tearDown(self):
        cov.REPO = self._original
        self._tmp.cleanup()


class VitestConfigTest(RepoFixture):
    def setUp(self):
        super().setUp()
        (self.repo / 'ui' / 'tests').mkdir(parents=True)
        write(
            self.repo / 'ui',
            'package.json',
            '{"scripts": {"test:integration": "vitest run -c tests/vitest.int.config.ts"}}',
        )
        write(self.repo / 'ui' / 'tests', 'vitest.int.config.ts', '')

    def test_config_whose_script_is_run_is_covered(self):
        script = write(self.repo, 'run.sh', 'pnpm run test:integration\n')
        self.assertEqual(cov.orphan_vitest_configs({script}), [])

    def test_commented_or_prefix_script_leaves_config_orphan(self):
        script = write(
            self.repo,
            'run.sh',
            '# pnpm run test:integration\npnpm run test:integration-extra\n',
        )
        self.assertEqual(
            cov.orphan_vitest_configs({script}),
            ['ui/tests/vitest.int.config.ts  (package.json scripts: test:integration)'],
        )


class PythonTestFileTest(RepoFixture):
    def setUp(self):
        super().setUp()
        (self.repo / 'a' / 'b').mkdir(parents=True)
        write(self.repo / 'a' / 'b', 'test_x.py', '')
        write(self.repo / 'a' / 'b', 'helper.py', '')
        subprocess.run(['git', 'add', '.'], cwd=self.repo, check=True)

    def test_discover_on_its_directory_covers_it(self):
        runner = write(
            self.repo, 'run.sh', "python3 -m unittest discover -s a/b -p 'test_*.py'\n"
        )
        self.assertEqual(cov.orphan_python_tests({runner}), [])

    def test_runner_of_another_directory_leaves_it_orphan(self):
        runner = write(
            self.repo, 'run.sh', "python3 -m unittest discover -s c/d -p 'test_*.py'\n"
        )
        self.assertEqual(cov.orphan_python_tests({runner}), ['a/b/test_x.py'])


if __name__ == '__main__':
    unittest.main()
