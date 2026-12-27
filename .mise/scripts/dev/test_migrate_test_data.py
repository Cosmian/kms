#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests for `mise run dev:migrate-test-data` (.mise/tasks/dev/migrate-test-data).

Each case builds a throwaway superproject whose `develop` already moved test_data `vectors/` and `configs/`
in tree, starts `git merge develop` from a PR branch that changed them in the submodule (the merge conflicts
on the `test_data` gitlink), runs the task, and checks the result.

Run: python3 -m unittest discover -s .mise/scripts/dev -p 'test_migrate_test_data.py' -v
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
TASK = REPO_ROOT / '.mise' / 'tasks' / 'dev' / 'migrate-test-data'

GIT_ENV = {
    **os.environ,
    'GIT_CONFIG_GLOBAL': '/dev/null',
    'GIT_CONFIG_NOSYSTEM': '1',
    'GIT_AUTHOR_NAME': 'test',
    'GIT_AUTHOR_EMAIL': 'test@example.invalid',
    'GIT_COMMITTER_NAME': 'test',
    'GIT_COMMITTER_EMAIL': 'test@example.invalid',
}


def _git(cwd: Path, *args: str, check: bool = True) -> str:
    return subprocess.run(
        ['git', *args],
        cwd=cwd,
        env=GIT_ENV,
        capture_output=True,
        text=True,
        check=check,
    ).stdout


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


class MigrateTestDataTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix='migrate-test-data-'))
        self.addCleanup(shutil.rmtree, tmp, True)

        # test_data: F holds vectors/, configs/ and certs/; D (its develop) drops vectors/ and configs/.
        work = tmp / 'td'
        _git(tmp, 'init', '-q', '-b', 'main', str(work))
        _write(work / 'vectors' / 'a.json', 'L1\nL2\nL3\n')
        _write(work / 'configs' / 'c.toml', 'port = 1\n')
        _write(work / 'certs' / 'x.pem', 'cert\n')
        _git(work, 'add', '.')
        _git(work, 'commit', '-q', '-m', 'F')
        self.f = _git(work, 'rev-parse', 'HEAD').strip()
        _git(work, 'rm', '-q', '-r', 'vectors', 'configs')
        _git(work, 'commit', '-q', '-m', 'D')
        self.d = _git(work, 'rev-parse', 'HEAD').strip()

        # Superproject: S0 points at F; develop copies the two dirs (line 3 changed since) and points at D.
        self.repo = tmp / 'kms'
        _git(tmp, 'init', '-q', '-b', 'main', str(self.repo))
        _git(
            self.repo,
            '-c',
            'protocol.file.allow=always',
            'submodule',
            'add',
            '-q',
            str(work),
            'test_data',
        )
        self.sub = self.repo / 'test_data'
        _git(self.sub, 'checkout', '-q', self.f)
        _git(self.repo, 'add', 'test_data')
        _git(self.repo, 'commit', '-q', '-m', 'S0')
        _git(self.repo, 'switch', '-q', '-c', 'develop')
        _write(self.repo / 'test_vectors' / 'a.json', 'L1\nL2\nL3-dev\n')
        _write(self.repo / 'test_configs' / 'c.toml', 'port = 1\n')
        _git(self.sub, 'checkout', '-q', self.d)
        _git(self.repo, 'add', 'test_vectors', 'test_configs', 'test_data')
        _git(self.repo, 'commit', '-q', '-m', 'develop: move dirs in tree')
        _git(self.repo, 'switch', '-q', 'main')
        _git(self.repo, 'switch', '-q', '-c', 'pr')
        _git(self.sub, 'checkout', '-q', self.f)

    def _pr(self, files: dict[str, str], how: str = 'merge') -> None:
        """Commit `files` in the submodule on top of F, point the PR at it, then start `git <how> develop`."""
        for rel, text in files.items():
            _write(self.sub / rel, text)
        _git(self.sub, 'add', '.')
        _git(self.sub, 'commit', '-q', '-m', 'PR')
        _git(self.repo, 'add', 'test_data')
        _git(self.repo, 'commit', '-q', '-m', 'PR')
        _git(self.repo, how, '-q', 'develop', check=False)
        self.assertIn('test_data', _git(self.repo, 'ls-files', '-u'))

    def _run(self) -> subprocess.CompletedProcess:
        return subprocess.run(
            ['bash', str(TASK)],
            cwd=self.repo,
            env={
                **GIT_ENV,
                'MISE_CONFIG_ROOT': str(REPO_ROOT),
                'MIGRATE_BASE_REF': 'develop',
            },
            capture_output=True,
            text=True,
            check=False,
        )

    def _assert_pointer_resolved(self) -> None:
        self.assertEqual(_git(self.repo, 'ls-files', '-u', '--', 'test_data'), '')
        self.assertEqual(
            _git(self.repo, 'ls-files', '-s', 'test_data').split()[1], self.d
        )

    def test_added_vector_is_moved_and_paths_rewritten(self) -> None:
        self._pr({'vectors/new/m.toml': 'server_config = "test_data/configs/c.toml"\n'})
        r = self._run()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(
            (self.repo / 'test_vectors' / 'new' / 'm.toml').read_text(),
            'server_config = "test_configs/c.toml"\n',
        )
        self._assert_pointer_resolved()
        self.assertEqual(_git(self.repo, 'ls-files', '-u'), '')

    def test_rebase_takes_the_replayed_commit_side(self) -> None:
        self._pr({'vectors/new/m.toml': 'x\n'}, how='rebase')
        r = self._run()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(
            (self.repo / 'test_vectors' / 'new' / 'm.toml').read_text(), 'x\n'
        )
        self._assert_pointer_resolved()

    def test_modifications_on_both_sides_merge(self) -> None:
        self._pr({'vectors/a.json': 'L1-pr\nL2\nL3\n'})
        (self.repo / 'test_vectors' / 'a.json').chmod(0o755)
        r = self._run()
        self.assertTrue(os.access(self.repo / 'test_vectors' / 'a.json', os.X_OK))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(
            (self.repo / 'test_vectors' / 'a.json').read_text(), 'L1-pr\nL2\nL3-dev\n'
        )
        self._assert_pointer_resolved()
        self.assertEqual(_git(self.repo, 'ls-files', '-u'), '')

    def test_same_line_conflict_leaves_markers(self) -> None:
        self._pr({'vectors/a.json': 'L1\nL2\nL3-pr\n'})
        r = self._run()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        text = (self.repo / 'test_vectors' / 'a.json').read_text()
        self.assertIn('<<<<<<< PR\nL3-pr\n', text)
        self.assertIn('L3-dev\n>>>>>>> develop\n', text)
        self._assert_pointer_resolved()

    def test_change_outside_vectors_and_configs_writes_nothing(self) -> None:
        self._pr({'certs/x.pem': 'cert2\n'})
        before = _git(self.repo, 'status', '--porcelain')
        r = self._run()
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn('certs/x.pem', r.stderr)
        self.assertEqual(_git(self.repo, 'status', '--porcelain'), before)


if __name__ == '__main__':
    unittest.main()
