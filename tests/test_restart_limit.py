"""Deliberate restarts clear systemd's start limit first, so rapid deploys cannot leave a service down."""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')
import subprocess
import unittest
from unittest import mock

import harness


class RestartLimitTests(unittest.TestCase):
    def setUp(self):
        self.env = harness.load_app()
        self.addCleanup(self.env.close)
        global app
        app = self.env.app

    def run_with(self, action):
        calls = []
        def fake(argv, **kw):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, '', '')
        with mock.patch.object(app.subprocess, 'run', fake), mock.patch.object(app, '_own_service_logs', lambda name: None):
            app._systemctl(action, 'monitor')
        return calls

    def test_start_and_restart_reset_the_start_limit_first(self):
        for action in ('start', 'restart'):
            self.assertEqual(self.run_with(action), [['systemctl', 'reset-failed', 'monitor'], ['systemctl', action, 'monitor']])

    def test_stop_does_not(self):
        self.assertEqual(self.run_with('stop'), [['systemctl', 'stop', 'monitor']])

    def test_a_failing_reset_never_blocks_the_restart(self):
        calls = []
        def fake(argv, **kw):
            calls.append(argv)
            if argv[1] == 'reset-failed':
                raise OSError('no systemctl')
            return subprocess.CompletedProcess(argv, 0, '', '')
        with mock.patch.object(app.subprocess, 'run', fake), mock.patch.object(app, '_own_service_logs', lambda name: None):
            app._systemctl('restart', 'monitor')
        self.assertEqual(calls[-1], ['systemctl', 'restart', 'monitor'])


if __name__ == '__main__':
    unittest.main()
