"""Option 4 / webhook update (`git pull` + restart) against REAL git repositories.

Only systemctl, sudo and the health check are the harness fakes; git is the real one, so what git actually does
(detached HEAD, another branch checked out, diverged history, dirty tree, unreachable origin) is what is tested.
"""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')      # the host's own gh login must not change what these tests see
import asyncio
import io
import os
from contextlib import redirect_stdout
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import unittest.mock

import test_findings as base

ENV = dict(os.environ, GIT_AUTHOR_NAME='t', GIT_AUTHOR_EMAIL='t@example.com', GIT_COMMITTER_NAME='t', GIT_COMMITTER_EMAIL='t@example.com', GIT_TERMINAL_PROMPT='0')


def git(cwd, *args):
    return subprocess.run(['git', '-C', str(cwd), *args], check=True, capture_output=True, text=True, env=ENV).stdout.strip()


@unittest.skipUnless(shutil.which('git'), 'git is not installed')
class RealGitUpdateTests(base.AppTestCase):
    def setUp(self):
        super().setUp()
        (Path(self.env.bin) / 'git').unlink(missing_ok=True)                  # from here on the real git runs
        self.assertNotEqual(os.path.dirname(shutil.which('git')), self.env.bin)
        self.svc = self.add_service(runtime='python')
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.origin = Path(self.tmp.name) / 'origin'
        self.origin.mkdir()
        git(self.origin, 'init', '-q', '-b', 'main')
        self.commit('1\n')
        self.dir = Path(self.env.storage) / 'api' / 'svc'
        shutil.rmtree(self.dir)
        subprocess.run(['git', 'clone', '-q', str(self.origin), str(self.dir)], check=True, env=ENV)

    def commit(self, text, name='app.py'):
        (self.origin / name).write_text(text)
        git(self.origin, 'add', '-A')
        git(self.origin, 'commit', '-q', '-m', text.strip() or 'c')

    def restarts(self):
        return self.env.calls().count('systemctl restart svc')

    def option4(self):
        self.fake_input([''])
        out = io.StringIO()
        with redirect_stdout(out):
            asyncio.run(self.app.direct_update('svc', self.svc))
        return out.getvalue()

    def test_a_new_commit_is_pulled_and_the_service_restarted(self):
        self.commit('2\n')
        shown = self.option4()
        self.assertEqual((self.dir / 'app.py').read_text(), '2\n')
        self.assertEqual(self.restarts(), 1)
        self.assertIn('restarted with new code', shown)

    def test_nothing_new_changes_nothing_and_says_so(self):
        shown = self.option4()
        self.assertEqual(self.restarts(), 0)
        self.assertIn('Already up to date', shown)

    def test_a_detached_checkout_or_another_branch_still_gets_new_code_AND_a_restart(self):
        # The branch switch itself moves to the new commit, so the pull that follows says "up to date";
        # the service must be restarted anyway because the code on disk changed.
        for prepare in (lambda: git(self.dir, 'checkout', '-q', '--detach'), lambda: git(self.dir, 'checkout', '-q', '-b', 'side')):
            before = self.restarts()
            prepare()
            self.commit(f'{before + 10}\n')
            shown = self.option4()
            self.assertEqual((self.dir / 'app.py').read_text(), f'{before + 10}\n')
            self.assertEqual(self.restarts(), before + 1, shown)
            self.assertIn('restarted with new code', shown)
            self.assertEqual(git(self.dir, 'rev-parse', '--abbrev-ref', 'HEAD'), 'main')

    def test_a_dirty_tree_is_refused_without_touching_anything(self):
        (self.dir / 'app.py').write_text('local edit\n')
        self.commit('2\n')
        shown = self.option4()
        self.assertIn('local changes', shown)
        self.assertEqual((self.dir / 'app.py').read_text(), 'local edit\n')
        self.assertEqual(self.restarts(), 0)

    def test_diverged_history_is_explained_in_plain_words(self):
        (self.dir / 'extra.py').write_text('x')
        git(self.dir, 'add', '-A')
        git(self.dir, 'commit', '-qm', 'local only')
        self.commit('2\n')
        shown = self.option4()
        self.assertIn('cannot be fast-forwarded', shown)
        self.assertNotIn('hint:', shown)
        self.assertEqual(self.restarts(), 0)

    def test_an_unreachable_origin_shows_git_reason_and_restarts_nothing(self):
        git(self.dir, 'remote', 'set-url', 'origin', str(Path(self.tmp.name) / 'gone'))
        shown = self.option4()
        self.assertIn('does not appear to be a git repository', shown)
        self.assertEqual(self.restarts(), 0)

    def test_changed_requirements_trigger_a_dependency_reinstall(self):
        self.commit('flask\n', name='requirements.txt')
        with unittest.mock.patch('ats_manage_runtime.dependencies') as deps:
            self.option4()
        self.assertEqual(deps.call_count, 1)
        self.assertEqual(self.restarts(), 1)


if __name__ == '__main__':
    unittest.main()
