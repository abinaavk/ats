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
        import ats_manage_runtime                     # the unit as ATS writes it for THIS fresh checkout (not the previous test's)
        Path(self.systemd_dir, 'svc.service').write_text(ats_manage_runtime.unit(self.app, self.svc))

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

    def unit(self):
        return Path(self.systemd_dir, 'svc.service').read_text()

    def test_an_app_with_its_own_gunicorn_config_is_started_with_it(self):
        # ATS Monitor needs ONE gevent-websocket worker; ATS's usual "--workers N --worker-class sync" broke its Socket.IO.
        before = self.unit()
        self.assertIn('--worker-class sync', before)
        (self.dir / 'gunicorn.conf.py').write_text("workers = 1\nworker_class = 'gevent'\n")
        import ats_manage_runtime
        wanted = ats_manage_runtime.unit(self.app, self.svc)
        self.assertIn(f'--config {self.dir}/gunicorn.conf.py', wanted)
        self.assertIn(f'--bind 127.0.0.1:{self.svc["port"]}', wanted)                   # ATS still decides the port
        self.assertIn(f'--access-logfile {self.dir}/logs/access.log', wanted)            # and where the logs go
        self.assertNotIn('--workers', wanted)
        self.assertNotIn('--worker-class', wanted)

    def test_an_outdated_unit_is_brought_up_to_date_and_restarted_even_without_new_code(self):
        (self.dir / 'gunicorn.conf.py').write_text("workers = 1\n")              # e.g. ATS upgraded under a deployed Monitor
        shown = self.option4()
        self.assertIn('--config', self.unit())
        self.assertEqual(self.restarts(), 1)
        self.assertIn('brought up to date', shown)
        self.assertEqual(self.option4().count('brought up to date'), 0)          # once only: the next update leaves it alone

    def test_a_unit_changed_by_hand_is_never_replaced(self):
        # The ATS Monitor's instructions ask users to edit its unit (start command, user, environment): ATS must keep it.
        user = f'User={self.app.SERVICE_USER}'                                     # root or not, depending on who runs the tests
        edited = self.unit().replace(user, user + '\nEnvironment="ATS_SECURITY_DB=/var/lib/monitor/security.sqlite3"')
        self.assertNotEqual(edited, self.unit())
        Path(self.systemd_dir, 'svc.service').write_text(edited)
        (self.dir / 'gunicorn.conf.py').write_text("workers = 1\n")
        shown = self.option4()
        self.assertEqual(self.unit(), edited)
        self.assertEqual(self.restarts(), 0)
        self.assertIn('changed by hand', shown)

    def test_a_replaced_unit_is_backed_up_first(self):
        before = self.unit()
        (self.dir / 'gunicorn.conf.py').write_text("workers = 1\n")
        self.option4()
        folder = Path(self.app.ATS_HOME, 'unit-backups')
        kept = sorted(folder.glob('svc.*.service'))
        self.assertTrue(kept, 'no backup was kept')
        self.assertEqual(kept[-1].read_text(), before)
        self.assertEqual(oct(kept[-1].stat().st_mode & 0o777), '0o600')

    def test_a_refreshed_unit_that_does_not_come_up_healthy_is_put_back(self):
        before = self.unit()
        (self.dir / 'gunicorn.conf.py').write_text("workers = 1\n")
        with unittest.mock.patch.object(self.app, 'health_check_deployment', return_value=False):
            try:
                self.option4()
            except Exception:
                pass
        self.assertEqual(self.unit(), before)

    def test_an_update_run_from_inside_the_service_itself_does_not_rewrite_its_unit(self):
        # Restarting would kill the update before it could check the new unit and put the old one back.
        before = self.unit()
        (self.dir / 'gunicorn.conf.py').write_text("workers = 1\n")
        import ats_manage_runtime
        with unittest.mock.patch.object(ats_manage_runtime, 'inside_unit', return_value=True):
            shown = self.option4()
        self.assertEqual(self.unit(), before)
        self.assertNotIn('brought up to date', shown)

    def test_inside_unit_reads_the_cgroup(self):
        import ats_manage_runtime
        cgroup = Path(self.tmp.name) / 'cgroup'
        cgroup.write_text('0::/system.slice/svc.service\n')
        self.assertTrue(ats_manage_runtime.inside_unit('svc', str(cgroup)))
        self.assertFalse(ats_manage_runtime.inside_unit('sv', str(cgroup)))
        cgroup.write_text('0::/system.slice/ats.service\n')
        self.assertFalse(ats_manage_runtime.inside_unit('svc', str(cgroup)))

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
