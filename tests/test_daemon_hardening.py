"""Small daemon behaviours that were untested: the instance lock, the offload timeout, and the Python version guard."""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')      # the host's own gh login must not change what these tests see
import asyncio
import io
import os
from contextlib import redirect_stdout
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest import mock

import test_findings as base


class LockTests(base.AppTestCase):
    def setUp(self):
        super().setUp()
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.lock = os.path.join(self.dir.name, 'ats.lock')
        for patcher in (mock.patch.object(self.app, 'LOCK_FILE', self.lock), mock.patch.object(self.app.atexit, 'register', lambda *a, **k: None)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_the_first_instance_records_its_pid_and_a_second_one_is_refused_without_wiping_it(self):
        first = self.app.acquire_lock()
        self.addCleanup(first.close)
        self.assertEqual(Path(self.lock).read_text(), str(os.getpid()))
        out = io.StringIO()
        with redirect_stdout(out), self.assertRaises(SystemExit) as stopped:
            self.app.acquire_lock()
        self.assertEqual(stopped.exception.code, 1)
        self.assertIn('Another instance running', out.getvalue())
        self.assertEqual(Path(self.lock).read_text(), str(os.getpid()))              # the running instance's record is intact

    def test_a_lock_file_that_cannot_be_opened_is_not_reported_as_another_instance(self):
        out = io.StringIO()
        with mock.patch.object(self.app, 'LOCK_FILE', os.path.join(self.dir.name, 'missing-dir', 'ats.lock')), redirect_stdout(out), \
                self.assertRaises(SystemExit):
            self.app.acquire_lock()
        self.assertIn('cannot use the ATS lock file', out.getvalue())
        self.assertNotIn('Another instance', out.getvalue())

    def test_a_stale_lock_file_from_a_dead_process_does_not_block_a_new_start(self):
        Path(self.lock).write_text('999999')                                          # leftover file, nobody holds the flock
        held = self.app.acquire_lock()
        self.addCleanup(held.close)
        self.assertEqual(Path(self.lock).read_text(), str(os.getpid()))


class FakeProcess:
    def __init__(self, returncode=0, hang=False):
        self.returncode, self.hang, self.killed = returncode, hang, False

    async def wait(self):
        if self.hang and not self.killed:
            await asyncio.sleep(3600)
        return self.returncode

    def kill(self):
        self.killed = True
        self.returncode = -9


class OffloadTests(base.AppTestCase):
    CONFIG = {'type': 'rclone', 'target': 'remote:bucket', 'service_name': 'svc'}

    def offload(self, process=None, config=None, error=None):
        commands = []

        async def fake_exec(*cmd, **kwargs):
            commands.append(cmd)
            if error:
                raise error
            return process
        events = []
        with mock.patch.object(self.app.asyncio, 'create_subprocess_exec', fake_exec), \
                mock.patch.object(self.app, 'audit_log', lambda action, target, details=None: events.append((action, details))), \
                mock.patch.object(self.app, 'print_status', lambda *a, **k: None):
            result = asyncio.run(self.app.offload_backup('/b/svc.zip', config or self.CONFIG))
        return result, commands, events

    def test_success_failure_and_a_missing_tool_are_reported_plainly(self):
        ok, commands, events = self.offload(FakeProcess(0))
        self.assertTrue(ok)
        self.assertEqual(commands[0][:3], ('rclone', 'copy', '/b/svc.zip'))
        self.assertIn('--bwlimit', commands[0])
        self.assertEqual(events[0][0], 'BACKUP_OFFLOAD')
        self.assertFalse(self.offload(FakeProcess(1))[0])
        self.assertFalse(self.offload(error=FileNotFoundError('rclone'))[0])

    def test_scp_never_waits_for_a_password(self):
        _, commands, _ = self.offload(FakeProcess(0), config=dict(self.CONFIG, type='scp', target='user@host:/backups'))
        self.assertEqual(commands[0][0], 'scp')
        self.assertIn('BatchMode=yes', commands[0])
        self.assertIn('ConnectTimeout=10', commands[0])

    def test_a_stalled_copy_is_stopped_instead_of_hanging_the_nightly_job_forever(self):
        process = FakeProcess(hang=True)
        with mock.patch.object(self.app, 'OFFLOAD_TIMEOUT', 0.2):
            result, _, events = self.offload(process)
        self.assertFalse(result)
        self.assertTrue(process.killed)
        self.assertEqual(events, [])                                                  # no "offloaded" audit entry for a copy that never finished


class PythonGuardTests(unittest.TestCase):
    def guard(self):
        source = (Path(__file__).resolve().parents[1] / 'app.py').read_text()
        match = re.search(r'^if sys\.version_info < \(3, 9\):\n(?:    .*\n)+', source, re.M)
        self.assertIsNotNone(match, 'app.py must refuse to start on a Python older than 3.9')
        self.assertLess(match.start(), source.index('import subprocess'), 'the guard must run before the other imports')
        return match.group(0)

    def test_an_old_python_gets_a_clear_message_and_a_new_one_passes(self):
        code = self.guard()
        old = type('Sys', (), {'version_info': (3, 8, 10, 'final', 0), 'exit': staticmethod(lambda message: (_ for _ in ()).throw(SystemExit(message)))})
        with self.assertRaises(SystemExit) as stopped:
            exec(code, {'sys': old})
        self.assertIn('3.9 or newer', str(stopped.exception))
        self.assertIn('3.8', str(stopped.exception))
        exec(code, {'sys': sys})                                                       # this interpreter is new enough: nothing happens


if __name__ == '__main__':
    unittest.main()
