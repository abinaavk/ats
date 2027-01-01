"""What ATS does for the Monitor's jobs: waiting for a lock instead of failing, and updating itself from outside its daemon."""
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import ats_agent
import ats_api
import ats_manage_runtime
import ats_turn
import ats_update


class Busy(Exception):
    pass


class StepTests(unittest.TestCase):
    """What a job's log says it is doing."""
    def test_every_step_has_words_of_its_own(self):
        used = {}
        for path in ROOT.glob('*.py'):
            for name in re.findall(r"\bstep\(\s*a\w*\s*,\s*'([a-z_]+)'", path.read_text()):
                used.setdefault(name, path.name)
        self.assertGreater(len(used), 20)
        self.assertEqual({n: f for n, f in used.items() if n not in ats_manage_runtime.STEP_TITLES}, {})

    def test_setting_up_databases_does_not_say_that_files_are_deleted(self):
        text = (ROOT / 'ats_databases.py').read_text() + (ROOT / 'ats_copies.py').read_text()
        shared = re.findall(r"step\(a, '(?:files|start|swap)'.*", text)
        self.assertTrue(shared)
        for line in shared:
            self.assertRegex(line, r", '[A-Z][^']+'\)")
        said = []
        ats_manage_runtime.step(mock.Mock(api_log=lambda m, level: said.append(m)), 'files', lambda: None, 'Creating the data folder')
        self.assertEqual(said, ['▸ Creating the data folder...'])


class TurnTests(unittest.TestCase):
    def test_only_a_job_waits(self):
        def take():
            raise Busy('taken')
        with mock.patch.dict(os.environ):
            os.environ.pop('ATS_JOB_WAIT', None)
            started = time.monotonic()
            with self.assertRaises(Busy):
                ats_turn.wait(take, Busy)
            self.assertLess(time.monotonic() - started, 0.2)
            os.environ['ATS_JOB_WAIT'] = '0.3'
            with self.assertRaises(Busy):
                ats_turn.wait(take, Busy, pause=0.05)
            self.assertGreater(time.monotonic() - started, 0.25)
            for value, seconds in (('nonsense', 0), ('-5', 0), ('99999', 3600)):
                os.environ['ATS_JOB_WAIT'] = value
                self.assertEqual(ats_turn.patience(), seconds)

    def test_it_goes_on_when_the_lock_is_free_and_says_once_what_it_waits_for(self):
        tries, said = [], []
        def take():
            tries.append(1)
            if len(tries) < 4:
                raise Busy("Service 'shop' is busy")
            return 'handle'
        with mock.patch.dict(os.environ, ATS_JOB_WAIT='5'):
            self.assertEqual(ats_turn.wait(take, Busy, said.append, pause=0.01), 'handle')
        self.assertEqual(said, ["Service 'shop' is busy. Waiting for it to finish..."])

    def test_the_locks_of_two_processes(self):
        """The service's lock and the one for the whole server, held by another process, as a nightly backup does."""
        script = textwrap.dedent('''
            import sys, time, types
            import app, ats_manage_runtime as runtime
            hold, name = float(sys.argv[1]), sys.argv[2]
            try:
                with (app.service_lock('shop') if name == 'service' else runtime.global_lock(app)):
                    print('got it', flush=True); time.sleep(hold)
            except app.ServiceBusyError:
                print('busy', flush=True)
        ''')
        with tempfile.TemporaryDirectory() as home:
            config = Path(home) / 'config.yml'
            config.write_text(f'ats_home: {home}\nservice_user: nobody\ndefault_storage: {home}\nmain_domain: example.com\n')
            env = dict(os.environ, ATS_HOME=home, ATS_CONFIG_FILE=str(config), PYTHONPATH=str(ROOT))
            env.pop('ATS_JOB_WAIT', None)
            def run(hold, name, **more):
                return subprocess.Popen([sys.executable, '-c', script, str(hold), name], env=dict(env, **more), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True, cwd=home)
            for name in ('service', 'server'):
                first = run(5, name)
                self.assertTrue(any('got it' in line for line in iter(first.stdout.readline, '')))
                with run(0, name) as menu, run(0, name, ATS_JOB_WAIT='60') as job:
                    self.assertIn('busy', menu.stdout.read(), name)
                    self.assertIsNone(job.poll())
                    self.assertIn('got it', job.stdout.read(), name)
                first.stdout.close()
                first.wait()


class ServerUpdateTests(unittest.TestCase):
    def update(self, changed, states, targets='both'):
        calls = []
        with mock.patch.object(ats_update, 'update_one', return_value={'changed': changed, 'before': 'a' * 7, 'after': 'b' * 7, 'commits': []}), \
                mock.patch.object(ats_update, 'local_state', side_effect=states):
            return ats_update.server_update(targets, dirs={'ats': Path('/x')}, restarter=calls.append), calls

    def test_the_daemon_is_restarted_by_systemd(self):
        result, calls = self.update(True, [{'unit': 'ats.service', 'stale': False}])
        self.assertEqual((calls, result['restart'], result['ats']['after']), (['ats.service'], True, 'b' * 7))

    def test_an_update_that_was_cut_off_before_its_restart_is_finished_by_the_next(self):
        result, calls = self.update(False, [{'unit': 'ats.service', 'stale': True}] * 2)
        self.assertEqual((calls, result['restart']), (['ats.service'], True))

    def test_nothing_new_and_nothing_old_running(self):
        result, calls = self.update(False, [{'unit': 'ats.service', 'stale': False}] * 2)
        self.assertEqual((calls, result['restart']), ([], False))

    def test_a_daemon_that_systemd_does_not_run_is_left_to_the_old_way(self):
        class App:
            class ServiceOpError(Exception):
                def __init__(self, message, code):
                    super().__init__(message)
                    self.code = code
        with mock.patch.object(ats_update, 'local_state', return_value={'unit': None, 'stale': False}), self.assertRaises(App.ServiceOpError) as caught:
            ats_api.run(App, 'ats.update.server', {})
        self.assertEqual(caught.exception.code, 'unsupported')


class AdapterTests(unittest.TestCase):
    def test_a_separate_older_adapter_is_not_said_to_know_jobs(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.dict(os.environ):
            os.environ.pop('ATS_MONITOR_ADAPTER', None)
            self.assertEqual(ats_agent.knows_jobs(), True)
            old = Path(folder) / 'remote_host.py'
            old.write_text('')
            os.environ['ATS_MONITOR_ADAPTER'] = str(old)
            self.assertEqual(ats_agent.knows_jobs(), False)
            (Path(folder) / 'job_run.py').write_text('')
            self.assertEqual(ats_agent.knows_jobs(), True)


if __name__ == '__main__':
    unittest.main()
