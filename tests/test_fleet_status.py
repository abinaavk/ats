"""Fleet status and safe self-update, using real git repositories in temporary directories."""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')      # the host's own gh login must not change what these tests see
import http.client
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

import ats_cluster as cluster
import ats_fleet
import ats_remote
import ats_status
import ats_update

GIT = {'GIT_AUTHOR_NAME': 't', 'GIT_AUTHOR_EMAIL': 't@example.com', 'GIT_COMMITTER_NAME': 't', 'GIT_COMMITTER_EMAIL': 't@example.com'}


def git(directory, *args):
    return subprocess.run(['git', '-C', str(directory), *args], check=True, capture_output=True, text=True, env=dict(os.environ, **GIT)).stdout.strip()


class Repos(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.origin = self.root / 'origin'
        self.origin.mkdir()
        git(self.origin, 'init', '-q', '-b', 'main')
        self.commit(self.origin, 'first')
        self.clone = self.root / 'clone'
        subprocess.run(['git', 'clone', '-q', str(self.origin), str(self.clone)], check=True, env=dict(os.environ, **GIT))
        ats_status.forget()

    def commit(self, directory, message, name='file.py', body=None):
        (Path(directory) / name).write_text(body if body is not None else message + '\n')
        git(directory, 'add', '-A')
        git(directory, 'commit', '-q', '-m', message)
        return git(directory, 'rev-parse', 'HEAD')


class StatusTests(Repos):
    def test_repo_info_reports_commit_branch_and_detached_state(self):
        info = ats_status.repo_info(self.clone, ttl=0)
        self.assertEqual((info['available'], info['branch'], info['detached'], info['subject']), (True, 'main', False, 'first'))
        self.assertEqual(info['commit'], git(self.clone, 'rev-parse', 'HEAD'))
        git(self.clone, 'checkout', '-q', '--detach')
        info = ats_status.repo_info(self.clone, ttl=0)
        self.assertEqual((info['detached'], info['branch']), (True, None))
        self.assertEqual(ats_status.repo_info(self.root / 'nowhere', ttl=0), {'available': False})

    def test_repo_info_is_cached_briefly(self):
        first = ats_status.repo_info(self.clone, ttl=60)
        self.commit(self.clone, 'second')
        self.assertEqual(ats_status.repo_info(self.clone, ttl=60), first)
        self.assertEqual(ats_status.repo_info(self.clone, ttl=0)['subject'], 'second')

    def test_metrics_have_sane_ranges_and_no_secrets(self):
        data = ats_status.collect(adapter=None)
        metrics = data['metrics']
        self.assertTrue(0 <= metrics['cpu_percent'] <= 100)
        self.assertTrue(0 < metrics['memory']['used_percent'] <= 100)
        self.assertTrue(metrics['disks'] and all(0 <= d['used_percent'] <= 100 for d in metrics['disks']))
        self.assertEqual(len(metrics['load']), 3)
        self.assertEqual(data['companion'], {'available': False})
        # The checkout's latest commit subject is free text written by people (it may well say "token"): judge everything else.
        text = json.dumps(dict(data, ats={k: v for k, v in data.get('ats', {}).items() if k != 'subject'}))
        for private in ('secret', 'password', 'token', 'ATS_CLUSTER_DB'):
            self.assertNotIn(private, text)

    def test_cpu_percent_is_a_delta_between_calls(self):
        ats_status.cpu_percent()                      # takes its own short sample and remembers the totals
        import time as real_time
        real_time.sleep(0.6)                          # long enough to reuse the remembered totals
        with mock.patch.object(ats_status.time, 'sleep') as slept:
            value = ats_status.cpu_percent()
        slept.assert_not_called()
        self.assertTrue(0 <= value <= 100)
        with mock.patch.object(ats_status, '_cpu_times', return_value=None):
            self.assertIsNone(ats_status.cpu_percent())


class CollectorFindingsTests(unittest.TestCase):
    """Failed systemd units and the alerts ATS's own collector raised, with a fake systemctl and a temporary database."""
    def runner(self, stdout='', returncode=0, error=None):
        def run(argv, **kwargs):
            self.argv = argv
            if error:
                raise error
            return subprocess.CompletedProcess(argv, returncode, stdout, '')
        return run

    def test_failed_units_are_parsed_and_junk_is_dropped(self):
        out = ('atopacct.service loaded failed failed Atop process accounting daemon\n'
               'morphic.service  loaded failed failed Morphic AI\n'
               'bad name.service loaded failed failed x\n'
               'evil;rm.service loaded failed failed x\n'
               'backup@db.timer loaded failed failed ok\n\n')
        self.assertEqual(ats_status.failed_units(self.runner(out)), ['atopacct.service', 'morphic.service', 'backup@db.timer'])
        self.assertEqual(self.argv[:2], ['systemctl', 'list-units'])             # read-only: it never starts, stops or resets anything
        many = ''.join(f'u{i}.service loaded failed failed x\n' for i in range(40))
        self.assertEqual(len(ats_status.failed_units(self.runner(many))), 20)

    def test_a_host_without_systemd_or_with_a_slow_one_reports_nothing(self):
        for runner in (self.runner(error=FileNotFoundError()), self.runner(error=subprocess.TimeoutExpired('systemctl', 8)), self.runner('x.service l f f', returncode=1)):
            self.assertEqual(ats_status.failed_units(runner), [])

    def test_only_active_unacknowledged_alerts_are_reported(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'ats.db'
            db = sqlite3.connect(path)
            db.executescript('''CREATE TABLE ops_alerts (id INTEGER PRIMARY KEY, alert_key TEXT UNIQUE, name TEXT, kind TEXT, message TEXT, active INTEGER, acknowledged INTEGER, started REAL, last_seen REAL);
              INSERT INTO ops_alerts(alert_key,name,kind,message,active,acknowledged) VALUES ('site:deployment','site','deployment','Deployment failed',1,0),
                ('old:service','old','service','was down',0,0),('quiet:backup','quiet','backup','known',1,1);''')
            db.commit(); db.close()
            before = path.read_bytes()
            found = ats_status.ops_alerts(str(path))
            self.assertEqual(found, [{'key': 'site:deployment', 'name': 'site', 'kind': 'deployment', 'message': 'Deployment failed'}])
            self.assertEqual(path.read_bytes(), before)                            # opened read-only
            path.write_bytes(b'not a database' * 100)
            self.assertEqual(ats_status.ops_alerts(str(path)), [])
        self.assertEqual(ats_status.ops_alerts('/nonexistent/ats.db'), [])
        self.assertEqual(ats_status.ops_alerts(None), [])

    def test_collect_carries_both_without_leaking_anything_else(self):
        data = ats_status.collect(ops_db='/nonexistent/ats.db')
        self.assertIsInstance(data['host']['failed_units'], list)
        self.assertEqual(data['alerts'], [])


class UpdateTests(Repos):
    def update(self, **kwargs):
        with mock.patch.object(ats_update, 'check_code', kwargs.pop('check', lambda name, directory, owner=None: None)):
            return ats_update.update_one('companion', self.clone, **kwargs)

    def test_fast_forward_on_a_branch(self):
        head = self.commit(self.origin, 'second')
        self.commit(self.origin, 'third')
        result = self.update()
        self.assertEqual((result['changed'], result['commits']), (True, ['third', 'second']))
        self.assertEqual(git(self.clone, 'rev-parse', '--abbrev-ref', 'HEAD'), 'main')
        self.assertEqual(git(self.clone, 'log', '-1', '--format=%s'), 'third')
        self.assertEqual(self.update()['changed'], False)

    def test_detached_checkout_is_advanced_without_attaching(self):
        git(self.clone, 'checkout', '-q', '--detach')
        self.commit(self.origin, 'second')
        result = self.update(branch='main')
        self.assertTrue(result['changed'] and result['detached'])
        self.assertEqual(git(self.clone, 'rev-parse', '--abbrev-ref', 'HEAD'), 'HEAD')
        self.assertEqual(git(self.clone, 'log', '-1', '--format=%s'), 'second')

    def test_local_changes_and_diverged_history_are_refused_and_nothing_moves(self):
        self.commit(self.origin, 'second')
        (self.clone / 'file.py').write_text('edited locally\n')
        before = git(self.clone, 'rev-parse', 'HEAD')
        with self.assertRaisesRegex(ats_update.UpdateError, 'local changes'):
            self.update()
        git(self.clone, 'checkout', '--', 'file.py')
        self.commit(self.clone, 'local only', name='other.py')
        before = git(self.clone, 'rev-parse', 'HEAD')
        with self.assertRaisesRegex(ats_update.UpdateError, 'cannot be fast-forwarded'):
            self.update()
        self.assertEqual(git(self.clone, 'rev-parse', 'HEAD'), before)

    def test_new_code_that_fails_its_check_is_rolled_back(self):
        before = git(self.clone, 'rev-parse', 'HEAD')
        self.commit(self.origin, 'broken release')

        def failing(name, directory, owner=None):
            raise ats_update.UpdateError('the new code failed its check: SyntaxError')
        with self.assertRaisesRegex(ats_update.UpdateError, 'previous version was restored'):
            self.update(check=failing)
        self.assertEqual(git(self.clone, 'rev-parse', 'HEAD'), before)
        self.assertEqual(git(self.clone, 'rev-parse', '--abbrev-ref', 'HEAD'), 'main')
        self.assertEqual(git(self.clone, 'status', '--porcelain'), '')

    def test_detached_rollback_restores_the_exact_commit(self):
        git(self.clone, 'checkout', '-q', '--detach')
        before = git(self.clone, 'rev-parse', 'HEAD')
        self.commit(self.origin, 'broken')
        with self.assertRaises(ats_update.UpdateError):
            self.update(branch='main', check=mock.Mock(side_effect=ats_update.UpdateError('bad')))
        self.assertEqual(git(self.clone, 'rev-parse', 'HEAD'), before)

    def test_unreachable_remote_and_non_repositories_are_explained(self):
        git(self.clone, 'remote', 'set-url', 'origin', str(self.root / 'gone'))
        with self.assertRaisesRegex(ats_update.UpdateError, 'git fetch failed'):
            self.update()
        with self.assertRaisesRegex(ats_update.UpdateError, 'not a git checkout'):
            ats_update.update_one('ats', self.root)

    def test_the_real_ats_checkout_passes_its_own_import_check(self):
        ats_update.check_code('ats', Path(ats_update.__file__).parent)
        broken = self.root / 'broken'
        broken.mkdir()
        with self.assertRaisesRegex(ats_update.UpdateError, 'failed its check'):
            ats_update.check_code('ats', broken)

    def test_update_requests_are_validated_and_restart_only_when_ats_changed(self):
        restarts = []
        dirs = {'ats': self.clone}
        with mock.patch.object(ats_update, 'check_code', lambda *a: None):
            idle = ats_update.update('ats', dirs=dirs, restarter=lambda: restarts.append(1))
            self.assertEqual((idle['restart'], restarts), (False, []))
            self.commit(self.origin, 'second')
            done = ats_update.update('ats', dirs=dirs, restarter=lambda: restarts.append(1))
            self.assertEqual((done['restart'], restarts), (True, [1]))
            self.commit(self.origin, 'third')
            quiet = ats_update.update('ats', restart=False, dirs=dirs, restarter=lambda: restarts.append(1))
            self.assertEqual((quiet['ats']['changed'], quiet['restart'], restarts), (True, False, [1]))
        for bad in ('everything', None, 'ats; rm -rf /'):
            with self.assertRaises(ats_update.UpdateError):
                ats_update.update(bad, dirs=dirs)
        with self.assertRaisesRegex(ats_update.UpdateError, 'companion is not installed'):
            ats_update.update('companion', dirs=dirs)
        self.assertNotIn('companion', ats_update.update('both', dirs=dirs, restarter=lambda: None))

    def test_a_syntax_error_in_app_py_fails_the_check(self):
        # The daemon re-executes app.py ("app.py server serve") and the Monitor runs "app.py --api": the module imports
        # alone never touched it, so a broken app.py passed the check and the restart took the Global down.
        copy = self.root / 'ats-copy'
        source = Path(ats_update.__file__).parent
        copy.mkdir()
        for f in source.glob('*.py'):
            (copy / f.name).write_bytes(f.read_bytes())
        ats_update.check_code('ats', copy)
        (copy / 'app.py').write_text((copy / 'app.py').read_text() + '\ndef broken(:\n')
        with self.assertRaisesRegex(ats_update.UpdateError, 'failed its check'):
            ats_update.check_code('ats', copy)

    def test_when_the_companion_fails_after_ats_moved_ats_still_restarts_into_its_new_code(self):
        restarts = []
        self.commit(self.origin, 'second')
        dirs = {'ats': self.clone, 'companion': self.root / 'not-a-checkout'}
        (self.root / 'not-a-checkout').mkdir()
        with mock.patch.object(ats_update, 'check_code', lambda *a: None):
            with self.assertRaisesRegex(ats_update.UpdateError, 'not a git checkout.*ATS itself was updated and is restarting'):
                ats_update.update('both', dirs=dirs, restarter=lambda: restarts.append(1))
        self.assertEqual(restarts, [1])
        self.assertEqual(git(self.clone, 'log', '-1', '--format=%s'), 'second')
        self.assertFalse(ats_update.LOCK.locked())

    def test_two_updates_cannot_run_at_once(self):
        self.assertTrue(ats_update.LOCK.acquire(blocking=False))
        try:
            with self.assertRaisesRegex(ats_update.UpdateError, 'already running'):
                ats_update.update('ats', dirs={'ats': self.clone})
        finally:
            ats_update.LOCK.release()

    def test_restart_reexecutes_the_original_command_line(self):
        with mock.patch.object(ats_update.os, 'execv') as execv, mock.patch.object(ats_update.time, 'sleep'), \
                mock.patch.object(ats_update.sys, 'orig_argv', ['python3', '/opt/ats/app.py', '--daemon'], create=True):
            ats_update.schedule_restart(0)
            for thread in threading.enumerate():
                if thread is not threading.current_thread() and thread.daemon:
                    thread.join(2)
        execv.assert_called_once_with(ats_update.sys.executable, ['python3', '/opt/ats/app.py', '--daemon'])

    def restarted(self, unit, asked):
        """schedule_restart() with a way back, in a daemon that `unit` runs. Returns what was re-executed."""
        with mock.patch.object(ats_update.os, 'execv') as execv, mock.patch.object(ats_update.time, 'sleep'), \
                mock.patch.object(ats_update, 'unit_of', return_value=unit), mock.patch.object(ats_update, 'schedule_units_restart', asked):
            ats_update.schedule_restart(0, undo='put it back')
            for thread in threading.enumerate():
                if thread is not threading.current_thread() and thread.daemon:
                    thread.join(2)
        return execv

    def test_a_version_that_came_over_the_signed_channel_can_be_taken_back(self):
        asked = mock.Mock()
        self.assertFalse(self.restarted('ats.service', asked).called)
        asked.assert_called_once_with(['ats.service'], delay=0, undo='put it back')
        self.assertTrue(self.restarted(None, asked).called)                                       # not run by systemd
        self.assertTrue(self.restarted('ats.service', mock.Mock(side_effect=ats_update.UpdateError('no systemd-run'))).called)

    def test_the_daemon_passes_the_way_back_on(self):
        dirs = {'ats': self.clone}
        self.commit(self.origin, 'second')
        with mock.patch.object(ats_update, 'check_code'), mock.patch.object(ats_update, 'schedule_restart') as restart:
            before = git(self.clone, 'rev-parse', 'HEAD')
            self.assertTrue(ats_update.update('ats', dirs=dirs)['restart'])
        self.assertIn(before, restart.call_args.kwargs['undo'])


class OwnerTests(unittest.TestCase):
    """A root daemon runs a person's checkout's git (fetch, merge, code check) as that person: their SSH key reaches a
    private repo, and the files written stay theirs. Tests cannot switch users, so they check what subprocess is given."""

    owner = mock.Mock(pw_uid=1000, pw_gid=1000, pw_name='abi', pw_dir='/home/abi')

    def test_owner_is_used_only_when_root_acts_on_someone_elses_checkout(self):
        here = Path(__file__).parent
        with mock.patch.object(ats_update.os, 'geteuid', return_value=1000):
            self.assertIsNone(ats_update.checkout_owner(here))
        stat = mock.Mock(st_uid=1000)
        with mock.patch.object(ats_update.os, 'geteuid', return_value=0), mock.patch.object(Path, 'stat', return_value=stat), \
                mock.patch.object(ats_update.pwd, 'getpwuid', return_value=self.owner) as lookup:
            self.assertIs(ats_update.checkout_owner(here), self.owner)
            lookup.assert_called_once_with(1000)
            stat.st_uid = 0
            self.assertIsNone(ats_update.checkout_owner(here))

    def test_git_runs_as_the_owner_with_their_home(self):
        done = subprocess.CompletedProcess([], 0, 'ok\n', '')
        with mock.patch.object(ats_update.subprocess, 'run', return_value=done) as run:
            ats_update.git('/home/abi/ats', 'rev-parse', 'HEAD', owner=self.owner)
            kwargs = run.call_args.kwargs
            self.assertEqual((kwargs['user'], kwargs['group'], kwargs['env']['HOME']), (1000, 1000, '/home/abi'))
            ats_update.git('/opt/x', 'rev-parse', 'HEAD')
            self.assertNotIn('user', run.call_args.kwargs)

    def test_fetch_falls_back_to_root_and_names_both_when_both_fail(self):
        calls = []

        def fake(directory, *args, owner=None, **kwargs):
            calls.append(owner)
            if owner is not None or fake.root_fails:
                raise ats_update.UpdateError('git fetch failed: Permission denied (publickey).')
        fake.root_fails = False
        with mock.patch.object(ats_update, 'git', side_effect=fake):
            ats_update.fetch('/home/abi/ats', 'main', self.owner)
            self.assertEqual(calls, [self.owner, None])
            fake.root_fails = True
            with self.assertRaisesRegex(ats_update.UpdateError, r'publickey.*as abi; as root too'):
                ats_update.fetch('/home/abi/ats', 'main', self.owner)
            calls.clear()
            with self.assertRaisesRegex(ats_update.UpdateError, 'publickey'):
                ats_update.fetch('/opt/x', 'main', None)
            self.assertEqual(calls, [None])      # no owner: root only, tried once


class AccessTests(Repos):
    """Update access is found out ahead of time with a read-only ls-remote, tried the way an update fetches."""

    def test_reachable_origin_is_ok_and_names_branch_and_account(self):
        with mock.patch.object(ats_update, 'undone', return_value='v2'), mock.patch.object(ats_update, 'followed', side_effect=ats_update.UpdateError('GitHub is away')):
            away = ats_update.check_access(self.clone)
        self.assertEqual((away['ok'], away['undone']), (False, 'v2'))                         # taken back by itself: said whether or not GitHub answers
        self.assertEqual(ats_fleet.versions({'updates': {'ats': away}})['ats'], {'previous': None, 'undone': 'v2', 'follows': None})
        result = ats_update.check_access(self.clone)
        self.assertEqual((result['ok'], result['branch'], result['user']), (True, 'main', ats_update._me()))

    def test_unreachable_origin_is_reported_and_nothing_changes(self):
        git(self.clone, 'remote', 'set-url', 'origin', str(self.root / 'gone'))
        result = ats_update.check_access(self.clone)
        self.assertFalse(result['ok'])
        self.assertIn('git ls-remote failed', result['error'])
        self.assertIn('origin repository', result['fix'])   # git words every remote failure the same
        self.assertEqual(self.commit(self.clone, 'still local'), git(self.clone, 'rev-parse', 'HEAD'))   # nothing moved

    def test_it_says_which_version_an_update_would_bring(self):
        self.assertIsNone(ats_update.check_access(self.clone)['newer'])                       # the same commit
        self.commit(self.clone, 'only here')
        self.assertIsNone(ats_update.check_access(self.clone)['newer'])                       # ahead of origin
        git(self.clone, 'reset', '-q', '--hard', 'origin/main')
        tip = self.commit(self.origin, 'fresh')
        self.assertEqual(ats_update.check_access(self.clone)['newer'], tip[:7])               # never fetched, still known
        import ats_fleet
        data = {'updates': {'ats': ats_update.check_access(self.clone), 'companion': {'ok': True, 'newer': None}}}
        self.assertEqual(ats_fleet.compact(data, 1)['update_waiting'], {'ats': tip[:7], 'companion': None})
        self.assertIsNone(ats_fleet.compact({'updates': {'ats': {'ok': True}}}, 1)['update_waiting'])     # an older ATS

    def test_a_server_set_up_from_releases_is_checked_against_the_newest_release(self):
        base = self.root / 'opt'
        folder = base / 'releases' / 'v1.0.0'
        folder.mkdir(parents=True)
        (base / 'current').symlink_to(folder)
        with mock.patch.object(ats_update, 'latest_tag', return_value='v1.1.0') as latest:
            result = ats_update.check_access(folder, 'companion')
        latest.assert_called_once_with('ats-monitor')
        self.assertEqual((result['ok'], result['newer']), (True, 'v1.1.0'))
        with mock.patch.object(ats_update, 'latest_tag', return_value='v1.0.0'):
            self.assertIsNone(ats_update.check_access(folder)['newer'])
        with mock.patch.object(ats_update, 'latest_tag', side_effect=ats_update.UpdateError('GitHub is away')):
            self.assertEqual(ats_update.check_access(folder)['error'], 'GitHub is away')
        import ats_status
        self.assertEqual(ats_status.repo_info(folder)['short'], 'v1.0.0')

    def test_updating_this_server_also_brings_the_monitor_it_runs(self):
        tip = self.commit(self.origin, 'fresh')
        for leaf in ('app.py', 'manage_api.py', 'cluster_support.py'):
            (self.clone / leaf).write_text('')
        shown = subprocess.CompletedProcess([], 0, str(self.clone) + '\n', '')
        real = subprocess.run
        fake = lambda argv, **kw: shown if 'WorkingDirectory' in argv else real(argv, **kw)
        with mock.patch.object(ats_update.subprocess, 'run', side_effect=fake), mock.patch.object(ats_update.shutil, 'which', return_value='/bin/systemctl'):
            self.assertEqual(ats_update.monitor_checkout(['monitor.service']), self.clone.resolve())
        restarted = []
        with mock.patch.object(ats_update, 'monitor_checkout', return_value=self.clone), mock.patch.object(ats_update, 'local_state', return_value={'unit': 'ats.service', 'stale': False}), \
                mock.patch.object(ats_update, 'update_one', side_effect=lambda name, d, real=ats_update.update_one: {'changed': False} if name == 'ats' else real(name, d)):
            result = ats_update.local_update(['monitor.service'], dirs={'ats': '/opt/ats'}, restarter=lambda units: restarted.append(units) or units)
        self.assertEqual((result['monitor']['changed'], result['monitor']['after']), (True, tip[:7]))
        self.assertEqual(restarted, [['monitor.service']])                                    # ATS itself did not change

    def test_a_monitor_that_cannot_be_updated_never_stops_the_ats_update(self):
        tracked = next(p for p in self.clone.iterdir() if p.is_file())
        tracked.write_text('edited by hand')
        result = ats_update.update_monitor(self.clone)
        self.assertFalse(result['changed'])
        self.assertIn('local changes', result['error'])

    def test_new_python_packages_are_installed_or_the_monitor_goes_back(self):
        before = git(self.clone, 'rev-parse', 'HEAD')
        (self.origin / 'requirements.txt').write_text('flask\n')
        git(self.origin, 'add', '-A')
        self.commit(self.origin, 'packages')
        python = self.clone / 'venv' / 'bin' / 'python'
        python.parent.mkdir(parents=True)
        python.write_text('#!/bin/sh\necho "$@" >> "$0.calls"\nexit 1\n')
        python.chmod(0o755)
        self.assertIn('packages', ats_update.update_monitor(self.clone)['error'])
        self.assertEqual(git(self.clone, 'rev-parse', 'HEAD'), before)
        python.write_text('#!/bin/sh\necho "$@" >> "$0.calls"\n')
        self.assertTrue(ats_update.update_monitor(self.clone)['changed'])
        self.assertIn('-r ' + str(self.clone / 'requirements.txt'), (python.parent / 'python.calls').read_text())

    def test_github_access_errors_get_the_ownership_fix(self):
        fix = ats_update.access_fix('git ls-remote failed: and the repository exists.', '/opt/ats-monitor-x', 'root')
        self.assertIn('sudo chown -R <that account>: /opt/ats-monitor-x', fix)
        self.assertIn('root cannot read the origin', fix)
        self.assertEqual(ats_update.access_fix('git ls-remote failed: Could not resolve host', '/x', 'root'), '')

    def test_cached_result_is_refreshed_in_the_background_and_after_updates(self):
        seen = threading.Event()

        def fake():
            seen.set()
            return {'ats': {'ok': True}}
        ats_update._access.update(at=0.0, result=None, running=False)
        with mock.patch.object(ats_update, 'access', side_effect=fake):
            self.assertIsNone(ats_update.access_cached())          # first call never waits on the network
            self.assertTrue(seen.wait(5))
            for _ in range(50):
                if ats_update._access['result']:
                    break
                threading.Event().wait(0.05)
            self.assertEqual(ats_update.access_cached(), {'ats': {'ok': True}})
            ats_update.forget_access()
            seen.clear()
            ats_update.access_cached()
            self.assertTrue(seen.wait(5))                          # re-checked once marked stale
        ats_update._access.update(at=0.0, result=None, running=False)

    def test_doctor_lines_warn_with_the_fix(self):
        import ats_doctor
        report = ats_doctor.Report()
        results = {str(self.clone): {'ok': True, 'user': 'abi', 'branch': 'main'}}
        adapter = self.clone / 'remote_host.py'
        adapter.write_text('# adapter\n')
        bad = {'ok': False, 'user': 'root', 'error': 'git ls-remote failed: and the repository exists.', 'fix': 'chown it'}
        ats_doctor.update_access_lines(report, str(adapter), check=lambda path: results.get(str(path), bad))
        levels = {item['title']: (item['level'], item['fix']) for item in report.items}
        self.assertEqual(levels['Updates: ATS'], ('warn', 'chown it'))          # the real ATS checkout gets `bad` here
        self.assertEqual(levels['Updates: Monitor companion'][0], 'ok')


class SignedChannelTests(Repos):
    def setUp(self):
        super().setUp()
        self.store = cluster.Store(self.root / 'global.db')
        self.node = self.store.configure('global', 'Global', 'https://localhost')
        self.http = ats_remote.Server(('127.0.0.1', 0), self.store)
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.addCleanup(self.http.server_close)
        self.addCleanup(self.http.shutdown)

    def call(self, payload, secret=None):
        body = json.dumps(payload).encode()
        conn = http.client.HTTPConnection('127.0.0.1', self.http.server_port, timeout=60)
        conn.request('POST', '/v1/request', body, cluster.signed_headers(secret or self.node['secret'], self.node['id'], body))
        response = conn.getresponse()
        data = json.loads(response.read())
        conn.close()
        return response.status, data

    def test_status_is_available_to_the_signed_caller_only(self):
        status, data = self.call({'kind': 'status'})
        self.assertEqual(status, 200)
        self.assertIn('metrics', data['data'])
        self.assertTrue(data['data']['ats']['available'])
        self.assertEqual(self.call({'kind': 'status'}, secret='0' * 64)[0], 401)

    def test_update_errors_reach_the_caller_as_plain_messages(self):
        status, data = self.call({'kind': 'update', 'targets': 'everything'})
        self.assertEqual(status, 422)
        self.assertIn('Choose ats, companion or both', data['error'])
        status, data = self.call({'kind': 'update', 'restart': 'yes'})
        self.assertEqual((status, data['error']), (422, 'restart must be true or false'))
        with mock.patch.object(ats_update, 'update', side_effect=ats_update.UpdateError('ats: the checkout has local changes; commit or discard them first')):
            status, data = self.call({'kind': 'update'})
        self.assertIn('local changes', data['error'])


if __name__ == '__main__':
    unittest.main()
