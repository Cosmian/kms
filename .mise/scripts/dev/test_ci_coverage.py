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


class ReferencedScriptsTest(RepoTest):
    def test_scripts_named_with_windows_separators_are_followed(self):
        ps1 = self.add('.mise/scripts/windows/t.ps1', 'Invoke-Cargo @("test")\n')
        action = self.add(
            '.github/actions/legs/w/action.yml',
            '# .\\.mise\\scripts\\windows\\gone.ps1\n'
            'run: if ($fips) { .\\.mise\\scripts\\windows\\t.ps1 -Fips }\n',
        )
        self.assertEqual(cov.referenced_scripts(action, set()), {action, ps1})


class LocalOnlyTasksTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def task(self, name: str, text: str) -> dict:
        return {'file': str(write(self.dir, name, text)), 'description': name}

    def test_marker_needs_a_reason_at_line_start(self):
        self.assertEqual(
            cov.task_local_only(
                self.task('a', '#!/bin/sh\n#CI local-only: needs a Luna HSM\n')
            ),
            'needs a Luna HSM',
        )
        self.assertIsNone(cov.task_local_only(self.task('b', '#CI local-only:\n')))
        # an empty marker must not take the next line as its reason
        self.assertIsNone(
            cov.task_local_only(
                self.task('d', '#CI local-only:\n#USAGE flag "-v --variant <v>"\n')
            )
        )
        self.assertIsNone(cov.task_local_only(self.task('e', '#CI local-only:   \t\n')))
        self.assertIsNone(
            cov.task_local_only(self.task('c', 'echo "#CI local-only: no"\n'))
        )
        self.assertIsNone(cov.task_local_only({'file': str(self.dir / 'missing')}))

    def test_only_unmarked_test_tasks_ci_never_runs_are_orphans(self):
        tasks = {
            'test': self.task('root', 'run_test_leaves\n'),
            'test:g:run': self.task('run', ''),
            'test:g:idle': self.task('idle', ''),
            'test:g:lab': self.task('lab', '#CI local-only: needs a lab HSM\n'),
            'build:x': self.task('x', ''),
        }
        orphans = cov.orphan_test_tasks(tasks, called={'test:g:run'})
        self.assertEqual([o.split()[0] for o in orphans], ['test', 'test:g:idle'])


class IgnoredTestsTest(RepoTest):
    def setUp(self):
        super().setUp()
        self.add('crate/a/Cargo.toml', '[package]\nname = "a"\nversion = "0.1.0"\n')
        self.add(
            'crate/a/src/lib.rs',
            '#[cfg(test)]\nmod tests {\n'
            '    #[test]\n    #[ignore = "needs a database"]\n    fn plain() {}\n'
            '    #[test]\n    #[ignore = "local-only: needs a Luna HSM"]\n    fn hardware() {}\n'
            '    #[test]\n    #[ignore = "child of tests::parent"]\n    fn child() {}\n'
            '    #[test]\n    #[ignore = "needs a database"]\n    fn wired() {}\n'
            '    #[test]\n    #[cfg_attr(windows, ignore)]\n    fn conditional() {}\n'
            '}\n',
        )
        self.index()

    def test_declared_and_wired_ignores_are_not_reported(self):
        run = cov.CargoRun(
            ['cargo', 'test', '-p', 'a', '--', '--ignored', 'tests::wired']
        )
        uncovered, total, declared = cov.uncovered_ignored_tests([run])
        self.assertEqual((total, declared), (4, 2))
        self.assertEqual(
            {
                reason: [i.split()[-1] for i in items]
                for reason, items in uncovered.items()
            },
            {'needs a database': ['tests::plain']},
        )

    def test_a_declared_prefix_needs_an_explanation(self):
        self.assertTrue(cov.declares_ignore('local-only: needs a Luna HSM'))
        self.assertTrue(cov.declares_ignore('child of tests::parent'))
        for reason in (
            'local-only:',
            'local-only:   ',
            'child of ',
            'child of  ',
            '',
            'needs a database',
            'Local-only: x',
        ):
            self.assertFalse(cov.declares_ignore(reason), reason)

    def test_prose_mentioning_ignored_is_not_a_run(self):
        script = write(
            self.root,
            'ci.sh',
            'x=1  # CI runs it without --ignored\n'
            'cargo test -p a -- --ignored tests::wired\n'
            'cargo test -p a --lib -- --include-ignored tests::child\n',
        )
        runs = cov.cargo_runs({script})
        self.assertEqual(len(runs), 2)
        uncovered, _, _ = cov.uncovered_ignored_tests(runs[:1])
        self.assertEqual(
            [i.split()[-1] for items in uncovered.values() for i in items],
            ['tests::plain'],
        )
        self.assertTrue(runs[1].covers('a', 'lib', 'tests::child'))

    def test_calls_of_cargo_test_functions_are_runs(self):
        script = write(
            self.root,
            'ci.sh',
            'run_t() {\n  cargo test -p a --lib -- "$@"\n}\n'
            'run_ignored() {\n  # cargo test docs\n  cargo test -p "$1" --lib \\\n    -- --ignored "$2"\n}\n'
            'not_cargo() {\n  # cargo test -- --ignored\n  echo cargo test\n}\n'
            'run_t tests::plain --ignored --exact\n'
            'run_t tests::wired\n'
            'run_ignored a tests::child\n'
            'not_cargo tests::hardware --ignored\n',
        )
        self.assertEqual(
            cov.cargo_test_wrappers({script}), {'run_t': False, 'run_ignored': True}
        )
        covered = {
            q
            for q in ('tests::plain', 'tests::wired', 'tests::child', 'tests::hardware')
            if any(r.covers('a', 'lib', q) for r in cov.cargo_runs({script}))
        }
        self.assertEqual(covered, {'tests::plain', 'tests::child'})

    def test_powershell_script_runs_the_tests_it_quotes(self):
        ps1 = write(
            self.root,
            'ci.ps1',
            'Invoke-Cargo @("test", "-p", "a", "--",\n    "--ignored", "--exact", "tests::wired")\n'
            'foreach ($t in @("plain")) { Invoke-Cargo @("test", "--", "--ignored", "tests::$t") }\n',
        )
        quiet = write(
            self.root, 'quiet.ps1', 'Invoke-Cargo @("test", "--", "tests::plain")\n'
        )
        uncovered, _, _ = cov.uncovered_ignored_tests(cov.cargo_runs({ps1, quiet}))
        self.assertEqual(uncovered, {})
        uncovered, _, _ = cov.uncovered_ignored_tests(cov.cargo_runs({quiet}))
        self.assertEqual(
            sorted(i.split()[-1] for items in uncovered.values() for i in items),
            ['tests::plain', 'tests::wired'],
        )

    def test_without_runs_every_undeclared_ignore_is_reported(self):
        uncovered, _, _ = cov.uncovered_ignored_tests([])
        self.assertEqual(
            sorted(i.split()[-1] for items in uncovered.values() for i in items),
            ['tests::plain', 'tests::wired'],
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
            uncovered_ignored_tests=lambda runs: ({}, 0, 0),
            orphan_test_tasks=lambda tasks, called: [],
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
