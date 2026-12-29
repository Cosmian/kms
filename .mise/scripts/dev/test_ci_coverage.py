#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Regression tests of the `suites` guard of ci_coverage.py.

Run: python3 -m unittest discover -s .mise/scripts/dev -p 'test_ci_coverage.py'   (or `mise run dev:python-tests`)
"""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import ci_coverage as cov


def write(directory: Path, name: str, text: str) -> Path:
    path = directory / name
    path.parent.mkdir(parents=True, exist_ok=True)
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

    def test_test_selector_is_a_glob(self):
        run = ['test', '-p', 'crate_a', '--test', 'my_*']
        self.assertTrue(cov.runs_integration_target(run, 'crate_a', 'my_test'))
        self.assertFalse(cov.runs_integration_target(run, 'crate_a', 'other_test'))
        everything = ['test', '--workspace', '--lib', '--test', '*']
        self.assertTrue(
            cov.runs_integration_target(everything, 'crate_a', 'other_test')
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


class RepoTest(unittest.TestCase):
    """Runs a detector on a throw-away git repository standing in for REPO."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        patcher = mock.patch.object(cov, 'REPO', self.root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def add(self, rel: str, text: str = '') -> Path:
        return write(self.root, rel, text)

    def index(self) -> None:
        for cmd in (['git', 'init', '-q'], ['git', 'add', '-A']):
            subprocess.run(cmd, cwd=self.root, check=True, capture_output=True)


class RustTargetsTest(RepoTest):
    def setUp(self):
        super().setUp()
        self.add('crate/a/Cargo.toml', '[package]\nname = "a"\nversion = "0.1.0"\n')
        self.add('crate/a/tests/flat.rs', '#[test]\nfn t() {}\n')
        self.add('crate/a/tests/nested/main.rs', 'mod helper;\n')
        self.add('crate/a/tests/nested/helper.rs', '#[tokio::test]\nasync fn t() {}\n')
        self.add('crate/a/tests/common/mod.rs', '#[test]\nfn shared_module() {}\n')
        self.add('crate/a/tests/wasm_only.rs', '#[wasm_bindgen_test]\nfn t() {}\n')
        self.add('crate/a/src/tests/unit.rs', '#[test]\nfn lib_unit_test() {}\n')
        self.index()

    def orphans(self, run: list[str]) -> list[str]:
        return [o.split()[0] for o in cov.orphan_rust_targets([run])]

    def test_lib_only_run_reports_each_integration_target(self):
        self.assertEqual(
            self.orphans(['test', '--workspace', '--lib']),
            ['crate/a/tests/flat.rs', 'crate/a/tests/nested/main.rs'],
        )

    def test_glob_and_named_selectors_cover_their_targets(self):
        self.assertEqual(
            self.orphans(['test', '--workspace', '--lib', '--test', '*']), []
        )
        self.assertEqual(
            self.orphans(['test', '-p', 'a', '--test', 'flat']),
            ['crate/a/tests/nested/main.rs'],
        )


class VitestConfigsTest(RepoTest):
    def setUp(self):
        super().setUp()
        scripts = {
            'test:unit': 'vitest --run -c tests/vitest.unit.config.ts',
            'test:int': 'vitest --run -c tests/vitest.int.config.ts',
            'test:int-legacy': 'echo legacy',
        }
        self.add('ui/package.json', json.dumps({'scripts': scripts}))
        for name in ('unit', 'int', 'e2e'):
            self.add(f'ui/tests/vitest.{name}.config.ts', 'export default {};\n')

    def orphans(self, script: str) -> list[str]:
        return [
            o.split()[0] for o in cov.orphan_vitest_configs({self.add('ci.sh', script)})
        ]

    def test_config_run_through_its_script_is_covered(self):
        self.assertEqual(
            self.orphans('pnpm run test:unit\nKMS_URL=x pnpm run test:int\n'),
            ['ui/tests/vitest.e2e.config.ts'],
        )

    def test_longer_script_name_or_comment_does_not_count(self):
        self.assertEqual(
            self.orphans('pnpm run test:int-legacy\n# pnpm run test:unit\n'),
            [
                'ui/tests/vitest.e2e.config.ts',
                'ui/tests/vitest.int.config.ts',
                'ui/tests/vitest.unit.config.ts',
            ],
        )


class PythonTestsTest(RepoTest):
    def setUp(self):
        super().setUp()
        for rel in (
            'pkg/test_alpha.py',
            'suites/deep/test_beta.py',
            'a/b/test_x.py',
            'a/b/helper.py',
            'other/test_gamma.py',
            'other/gamma_test.py',
            'other/conftest.py',
            'other/mytest_helpers.py',
        ):
            self.add(rel, 'import unittest\n')
        self.index()

    def coverage(self, script: str) -> dict[str, bool]:
        return cov.python_test_coverage({self.add('ci.sh', script)})

    def test_file_or_directory_named_by_a_runner_is_covered(self):
        coverage = self.coverage(
            "python3 -m unittest discover -s pkg -p 'test_alpha.py'\n"
            'pytest suites/deep\n'
            "python3 -m unittest discover -s a/b -p 'test_*.py'\n"
        )
        self.assertEqual(
            cov.orphan_python_tests(coverage),
            ['other/gamma_test.py', 'other/test_gamma.py'],
        )

    def test_runner_must_call_unittest_or_pytest(self):
        self.assertFalse(self.coverage('cat pkg/test_alpha.py\n')['pkg/test_alpha.py'])
        self.assertFalse(
            self.coverage('# python3 -m pytest pkg/test_alpha.py\n')[
                'pkg/test_alpha.py'
            ]
        )


class ShellScriptsTest(RepoTest):
    def setUp(self):
        super().setUp()
        base = '.mise/scripts/test/grp'
        self.add(f'{base}/test_called.sh', '#!/usr/bin/env bash\n')
        self.add(
            '.mise/tasks/test/grp/leaf',
            f'bash "${{REPO_ROOT}}/{base}/test_called.sh"\n',
        )
        self.add(f'{base}/test_from_rust.sh', '#!/usr/bin/env bash\n')
        self.add('crate/a/src/lib.rs', f'// spawns {base}/test_from_rust.sh\n')
        self.add(f'{base}/generate_fixtures.sh', '#!/usr/bin/env bash\n')
        self.add('.mise/tasks/test/README.md', 'Run `generate_fixtures.sh` by hand.\n')
        self.add(f'{base}/test_dead.sh', '# usage: test_dead.sh\nSELF=test_dead.sh\n')
        self.add('CHANGELOG/x.md', '- Added `test_dead.sh`.\n')
        self.add(f'{base}/test_alone.sh', '#!/usr/bin/env bash\n')
        self.index()

    def test_only_scripts_no_other_file_names_are_reported(self):
        self.assertEqual(
            cov.dead_shell_test_scripts(),
            [
                '.mise/scripts/test/grp/test_alone.sh',
                '.mise/scripts/test/grp/test_dead.sh',
            ],
        )


class SuitesCommandTest(unittest.TestCase):
    def suites(self, strict: bool, rust_orphans: list[str]) -> int:
        with mock.patch.multiple(
            cov,
            load_tasks=lambda: {},
            reachable=lambda tasks: (set(), set()),
            cargo_test_runs=lambda files: [],
            orphan_rust_targets=lambda runs: rust_orphans,
            orphan_vitest_configs=lambda files: [],
            python_test_coverage=lambda files: {},
            dead_shell_test_scripts=lambda: [],
        ), contextlib.redirect_stdout(io.StringIO()):
            return cov.cmd_suites(strict)

    def test_strict_fails_only_when_a_suite_is_orphan(self):
        self.assertEqual(self.suites(True, ['crate/a/tests/flat.rs']), 1)
        self.assertEqual(self.suites(False, ['crate/a/tests/flat.rs']), 0)
        self.assertEqual(self.suites(True, []), 0)

    def test_unknown_flag_is_rejected(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cov.main(['ci_coverage.py', 'suites', '--ci']), 2)


if __name__ == '__main__':
    unittest.main()
