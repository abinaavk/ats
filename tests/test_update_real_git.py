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

    def test_backup_names_sort_in_the_order_the_backups_were_made(self):
        import ats_manage_runtime
        made = [ats_manage_runtime.backup_unit(self.app, 'order', f'version {i}\n') for i in range(5)]   # all within one second
        self.assertTrue(all(made))
        folder = Path(self.app.ATS_HOME, 'unit-backups')
        newest_by_name = sorted(folder.glob('order.*.service'))
        self.assertEqual([p.read_text() for p in newest_by_name], [f'version {i}\n' for i in range(5)])

    def test_a_refreshed_unit_that_does_not_come_up_healthy_is_put_back(self):
        before = self.unit()
        (self.dir / 'gunicorn.conf.py').write_text("workers = 1\n")
        with unittest.mock.patch.object(self.app, 'health_check_deployment', return_value=False):
            try:
                self.option4()
            except Exception:
                pass
        self.assertEqual(self.unit(), before)

    def test_new_code_that_fails_its_health_check_is_replaced_by_the_previous_code(self):
        # A bad push used to stay in place: only the unit was put back, so the service kept running (or failing on) the new code.
        before = git(self.dir, 'rev-parse', 'HEAD')
        self.commit('2\n')
        with unittest.mock.patch.object(self.app, 'health_check_deployment', return_value=False):
            shown = self.option4()
        self.assertEqual(git(self.dir, 'rev-parse', 'HEAD'), before)
        self.assertEqual((self.dir / 'app.py').read_text(), '1\n')
        self.assertEqual(self.restarts(), 2)                                       # the new code, then the previous code again
        self.assertIn('previous code', shown)
        failed = self.app.db.query("SELECT error_message FROM deployments WHERE service_name='svc' ORDER BY id DESC LIMIT 1", fetch_one=True)
        self.assertIn('was put back and restarted', failed['error_message'])

    def test_a_failed_branch_switch_leaves_a_checkout_the_next_update_can_use(self):
        # dev branched from an OLDER main commit than the one running: resetting dev to the running commit made every later
        # update fail with "cannot be fast-forwarded".
        base = git(self.origin, 'rev-parse', 'HEAD')
        self.commit('main-2\n')
        git(self.dir, 'pull', '-q', 'origin', 'main')
        running = git(self.dir, 'rev-parse', 'HEAD')
        git(self.origin, 'checkout', '-q', '-b', 'dev', base)
        self.commit('dev-1\n')
        self.app.db.query("UPDATE services SET branch='dev' WHERE name='svc'")
        svc = dict(self.app.db.query("SELECT * FROM services WHERE name='svc'", fetch_one=True))
        import ats_manage_runtime
        with unittest.mock.patch.object(self.app, 'health_check_deployment', return_value=False):
            with self.assertRaisesRegex(self.app.ServiceOpError, 'put back and restarted'):
                ats_manage_runtime.update(self.app, 'svc', svc)
        self.assertEqual(git(self.dir, 'rev-parse', 'HEAD'), running)
        self.assertEqual((self.dir / 'app.py').read_text(), 'main-2\n')
        self.commit('dev-2 fixed\n')                                               # the fix is pushed to dev
        result = ats_manage_runtime.update(self.app, 'svc', svc)
        self.assertTrue(result['updated'])
        self.assertEqual((self.dir / 'app.py').read_text(), 'dev-2 fixed\n')
        self.assertEqual(git(self.dir, 'branch', '--show-current'), 'dev')

    def deliver(self, commit):
        import ats_manage_runtime
        return ats_manage_runtime.run(self.app, 'webhook.deliver', {'name': 'svc', 'delivery': 'd' + commit[:8], 'commit': commit, 'exact': True})

    def head(self, where=None):
        return git(where or self.origin, 'rev-parse', 'HEAD')

    def test_a_push_whose_checks_passed_brings_that_commit_and_not_the_ones_after_it(self):
        self.commit('2\n')
        checked = self.head()
        self.commit('3 not checked yet\n')
        self.assertTrue(self.deliver(checked)['updated'])
        self.assertEqual((self.head(self.dir), (self.dir / 'app.py').read_text()), (checked, '2\n'))
        newest = self.head()
        self.assertTrue(self.deliver(newest)['updated'])
        self.assertFalse(self.deliver(checked)['updated'])                         # its checks ended late: what runs is newer already
        self.assertEqual((self.head(self.dir), self.restarts()), (newest, 2))
        self.assertEqual(self.app.list_webhook_events('svc', 5)[0]['result'], 'updated')

    def test_a_checked_commit_that_was_taken_off_the_branch_is_not_deployed(self):
        running = self.head()
        self.commit('2\n')
        gone = self.head()
        git(self.origin, 'reset', '-q', '--hard', running)
        self.commit('2 again\n')
        with self.assertRaisesRegex(self.app.ServiceOpError, 'not on main any more'):
            self.deliver(gone)
        self.assertEqual((self.head(self.dir), self.restarts()), (running, 0))

    def test_a_checked_commit_reaches_a_service_that_was_rolled_back(self):
        old = self.head()
        self.commit('2\n')
        self.deliver(self.head())
        git(self.dir, 'checkout', '-q', '--detach', old)                          # what a rollback leaves
        self.commit('3\n')
        checked = self.head()
        self.commit('4\n')
        self.assertTrue(self.deliver(checked)['updated'])
        self.assertEqual((self.head(self.dir), git(self.dir, 'branch', '--show-current')), (checked, 'main'))

    def test_a_failed_update_that_never_moved_the_code_restores_nothing(self):
        before = git(self.dir, 'rev-parse', 'HEAD')
        git(self.dir, 'remote', 'set-url', 'origin', str(Path(self.tmp.name) / 'gone'))
        self.option4()
        self.assertEqual(git(self.dir, 'rev-parse', 'HEAD'), before)
        self.assertEqual(self.restarts(), 0)

    # ---- saving the configuration never rewrites a unit edited by hand ----
    def configure(self, **changes):
        import ats_manage_runtime
        return ats_manage_runtime.configure(self.app, dict(changes, name='svc'))

    def hand_edit(self):
        user = f'User={self.app.SERVICE_USER}'
        edited = self.unit().replace(user, user + '\nEnvironment="ATS_SECURITY_DB=/var/lib/monitor/security.sqlite3"')
        self.assertNotEqual(edited, self.unit())
        Path(self.systemd_dir, 'svc.service').write_text(edited)
        return edited

    def test_saving_the_environment_keeps_a_hand_edited_unit(self):
        edited = self.hand_edit()
        self.configure(env={'FEATURE': 'on'})
        self.assertEqual(self.unit(), edited)
        self.assertIn('FEATURE="on"', (self.dir / '.ats.env').read_text())
        self.assertEqual(self.restarts(), 1)                                       # the new environment is picked up

    def test_a_setting_that_lives_in_a_hand_edited_unit_changes_only_its_own_line(self):
        edited = self.hand_edit()
        row = self.app.db.query("SELECT workers, max_memory_mb, cpu_quota FROM services WHERE name='svc'", fetch_one=True)
        self.configure(workers=row['workers'] + 1, max_memory_mb=row['max_memory_mb'] + 128, cpu_quota=row['cpu_quota'] + 10)
        expected = (edited.replace(f"--workers {row['workers']}", f"--workers {row['workers'] + 1}")
                    .replace(f"MemoryMax={row['max_memory_mb']}M", f"MemoryMax={row['max_memory_mb'] + 128}M")
                    .replace(f"MemoryHigh={int(row['max_memory_mb'] * 0.9)}M", f"MemoryHigh={int((row['max_memory_mb'] + 128) * 0.9)}M")
                    .replace(f"CPUQuota={row['cpu_quota']}%", f"CPUQuota={row['cpu_quota'] + 10}%"))
        self.assertNotEqual(expected, edited)
        self.assertEqual(self.unit(), expected)                                    # the hand-added Environment= line is still there
        self.assertEqual(self.app.db.query("SELECT workers FROM services WHERE name='svc'", fetch_one=True)['workers'], row['workers'] + 1)

    def test_a_setting_whose_line_was_removed_by_hand_is_refused_and_nothing_changes(self):
        edited = '\n'.join(l for l in self.hand_edit().splitlines() if not l.startswith('CPUQuota=')) + '\n'
        Path(self.systemd_dir, 'svc.service').write_text(edited)
        cpu = self.app.db.query("SELECT cpu_quota FROM services WHERE name='svc'", fetch_one=True)['cpu_quota']
        with self.assertRaises(self.app.ServiceOpError) as caught:
            self.configure(cpu_quota=cpu + 10, env={'FEATURE': 'on'})
        self.assertIn('cpu_quota', str(caught.exception))
        self.assertEqual(self.unit(), edited)
        self.assertEqual(self.app.db.query("SELECT cpu_quota FROM services WHERE name='svc'", fetch_one=True)['cpu_quota'], cpu)
        self.assertFalse((self.dir / '.ats.env').exists() and 'FEATURE' in (self.dir / '.ats.env').read_text())
        self.assertEqual(self.restarts(), 0)

    def test_a_changed_main_domain_does_not_make_a_unit_look_hand_edited(self):
        self.app.MAIN_DOMAIN = 'renamed.example.org'                               # Settings: main domain changed after the deploy
        workers = self.app.db.query("SELECT workers FROM services WHERE name='svc'", fetch_one=True)['workers']
        self.configure(workers=workers + 1)
        self.assertIn(f'--workers {workers + 1}', self.unit())
        self.assertIn('Documentation=https://renamed.example.org/docs/svc', self.unit())   # ATS's own unit: fully regenerated

    def test_a_unit_from_before_the_group_default_changed_keeps_its_group(self):
        unit = Path(self.systemd_dir, 'svc.service')
        unit.write_text(unit.read_text().replace(f'Group={self.app.SERVICE_GROUP}', 'Group=oldgroupname'))
        cpu = self.app.db.query("SELECT cpu_quota FROM services WHERE name='svc'", fetch_one=True)['cpu_quota']
        self.configure(cpu_quota=cpu + 5)
        self.assertIn('Group=oldgroupname', self.unit())
        self.assertIn(f'CPUQuota={cpu + 5}%', self.unit())

    def test_the_port_line_is_changed_in_a_hand_edited_unit(self):
        self.hand_edit()
        import socket
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0)); port = probe.getsockname()[1]
        self.configure(port=port)
        self.assertIn(f'--bind 127.0.0.1:{port}', self.unit())
        self.assertIn('ATS_SECURITY_DB', self.unit())

    def test_a_unit_written_by_ats_is_still_regenerated(self):
        workers = self.app.db.query("SELECT workers FROM services WHERE name='svc'", fetch_one=True)['workers']
        self.configure(workers=workers + 1)
        self.assertIn(f'--workers {workers + 1}', self.unit())

    def test_saving_from_inside_the_service_restarts_it_last(self):
        # Restarting the service this process runs in (the Monitor saving its own settings) would end the save halfway.
        import ats_manage_runtime
        with unittest.mock.patch.object(ats_manage_runtime, 'inside_unit', return_value=True):
            detail = self.configure(env={'FEATURE': 'on'})
        calls = self.env.calls()
        self.assertTrue(detail['restart_deferred'])
        self.assertNotIn('systemctl restart svc', calls)
        self.assertTrue(calls.rstrip().endswith('systemctl --no-block restart svc'), calls[-300:])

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

    def test_the_app_entry_point_can_be_chosen(self):
        self.assertIn('\n    app:app\n', self.unit())
        change = lambda value: self.configure(entrypoint=value)
        change('shop.main:create_app()')
        self.assertIn('\n    shop.main:create_app()\n', self.unit())
        self.assertEqual(self.restarts(), 1)
        self.assertEqual(self.app.db.query("SELECT entrypoint FROM services WHERE name='svc'", fetch_one=True)['entrypoint'], 'shop.main:create_app()')
        with open(Path(self.systemd_dir, 'svc.service'), 'a') as unit:
            unit.write('# mine\n')                                             # a hand-edited unit changes only its own line
        change('wsgi:application')
        self.assertIn('\n    wsgi:application\n', self.unit())
        self.assertIn('# mine', self.unit())
        change('./app.py:app')                                                  # the same as app:app, the default
        self.assertIsNone(self.app.db.query("SELECT entrypoint FROM services WHERE name='svc'", fetch_one=True)['entrypoint'])
        for bad in ('app', 'a b:app', 'a:b; rm -rf /', 'a:b\nExecStart=x', '-c:evil', 'a:b(1)'):
            with self.assertRaises(ValueError):
                change(bad)

    # ── redeploy: what an app keeps in its own folder ──
    def redeploy(self, healthy=True):
        import ats_manage_runtime as runtime
        with unittest.mock.patch.object(self.app, 'validate_git_url', lambda url: url), \
                unittest.mock.patch.object(runtime, 'dependencies', lambda *a, **k: None), \
                unittest.mock.patch.object(self.app, 'health_check_deployment', lambda *a, **k: healthy):
            return runtime.run(self.app, 'services.redeploy', {'name': 'svc', 'repo_url': str(self.origin), 'branch': 'main'})

    def live_files(self):
        self.commit('*.sqlite3\nuploads/\n.env\n', '.gitignore')
        self.commit('seed', 'shop.db')
        self.commit('a = 1\n', 'settings.py')
        git(self.dir, 'pull', '-q')
        (self.dir / 'uploads' / 'a').mkdir(parents=True)
        (self.dir / 'uploads' / 'a' / 'photo.jpg').write_text('photo')
        (self.dir / 'app.sqlite3').write_text('users')
        (self.dir / '.env').write_text('KEY=1')
        (self.dir / 'shop.db').write_text('live orders')                       # tracked, but the live data
        (self.dir / 'settings.py').write_text('a = 2\n')                       # edited by hand on the server
        (self.dir / 'notes.txt').write_text('mine')
        (self.dir / 'venv').mkdir(exist_ok=True)
        (self.dir / 'venv' / 'old').write_text('old')
        self.commit('theirs', 'notes.txt')                                     # the repository has this file now

    def test_a_redeploy_keeps_uploads_databases_and_untracked_files(self):
        self.live_files()
        self.redeploy()
        read = lambda name: (self.dir / name).read_text()
        self.assertEqual((read('uploads/a/photo.jpg'), read('app.sqlite3'), read('.env'), read('shop.db')), ('photo', 'users', 'KEY=1', 'live orders'))
        self.assertEqual((read('settings.py'), read('notes.txt')), ('a = 1\n', 'theirs'))
        (patch,) = (self.dir / 'logs').glob('before-redeploy-*.patch')
        self.assertIn('+a = 2', patch.read_text())
        self.assertFalse((self.dir / 'venv').exists())                         # built again, never carried over
        self.assertEqual([p.name for p in self.dir.parent.iterdir() if p.name.startswith('.')], [])

    def test_a_failed_redeploy_puts_every_file_back_and_restarts_the_old_code(self):
        self.live_files()
        with self.assertRaises(self.app.ServiceOpError):
            self.redeploy(healthy=False)
        self.assertEqual([(self.dir / n).read_text() for n in ('uploads/a/photo.jpg', 'app.sqlite3', 'shop.db', 'settings.py', 'notes.txt')],
                         ['photo', 'users', 'live orders', 'a = 2\n', 'mine'])
        calls = [c for c in self.env.calls().splitlines() if c in ('systemctl stop svc', 'systemctl start svc')]
        self.assertEqual(calls, ['systemctl stop svc', 'systemctl start svc'] * 2)       # the unhealthy new code is stopped first

    def test_the_old_logs_are_there_before_the_new_code_starts(self):
        # Starting hands them to the service's user. Copied after the start, a log only the app writes stayed owned by root.
        logs, seen = self.dir / 'logs', []
        logs.mkdir(exist_ok=True)
        (logs / 'app.log').write_text('before')
        start = self.app._systemctl_and_verify
        with unittest.mock.patch.object(self.app, '_systemctl_and_verify', lambda action, name: (seen.append((logs / 'app.log').exists()), start(action, name))):
            self.redeploy()
        self.assertEqual((seen, (logs / 'app.log').read_text()), ([True], 'before'))

    def test_the_command_line_redeploy_keeps_them_too(self):
        import ats_manage_runtime as runtime
        self.live_files()
        with unittest.mock.patch.object(self.app, 'validate_git_url', lambda url: url), unittest.mock.patch.object(self.app, 'RESTART_SETTLE_SECONDS', 0), \
                unittest.mock.patch.object(runtime, 'dependencies', lambda *a, **k: None):
            self.app.service_redeploy('svc', dict(self.svc, runtime='node'), str(self.origin), 'main', lambda *a: None)
        self.assertEqual([(self.dir / n).read_text() for n in ('uploads/a/photo.jpg', 'app.sqlite3', 'shop.db', 'notes.txt')], ['photo', 'users', 'live orders', 'theirs'])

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
