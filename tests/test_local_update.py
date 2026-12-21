import os
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

import ats_update as u


class LocalUpdateTests(unittest.TestCase):
    def run_update(self, changed, stale, unit='ats.service', also=('monitor.service',)):
        calls = []
        with patch.object(u, 'update_one', return_value={'changed': changed, 'before': 'a' * 7, 'after': 'b' * 7, 'commits': []}), \
                patch.object(u, 'local_state', return_value={'unit': unit, 'stale': stale}):
            result = u.local_update(list(also), dirs={'ats': Path('/x')}, restarter=lambda units: calls.append(units) or units)
        return result, calls

    def test_new_code_restarts_ats_and_the_monitor(self):
        result, calls = self.run_update(changed=True, stale=False)
        self.assertEqual(calls, [['ats.service', 'monitor.service']])
        self.assertEqual(result['restart'], ['ats.service', 'monitor.service'])

    def test_code_pulled_by_hand_still_gets_a_restart(self):
        result, calls = self.run_update(changed=False, stale=True)
        self.assertEqual(calls, [['ats.service', 'monitor.service']])

    def test_current_and_running_it_changes_nothing(self):
        result, calls = self.run_update(changed=False, stale=False)
        self.assertEqual((calls, result['restart']), ([], []))

    def test_bad_unit_names_are_never_passed_on(self):
        result, calls = self.run_update(changed=True, stale=False, also=('monitor.service; rm -rf /', '../x.service', 'ok@1.service'))
        self.assertEqual(calls, [['ats.service', 'ok@1.service']])

    def test_no_daemon_unit_is_reported(self):
        with self.assertRaises(u.UpdateError):
            self.run_update(changed=True, stale=False, unit=None)

    def test_restart_is_a_delayed_systemd_job_that_resets_failures_first(self):
        seen = {}
        def fake_run(argv, **kwargs):
            seen['argv'] = argv
            return subprocess.CompletedProcess(argv, 0, '', '')
        with patch.object(u.shutil, 'which', side_effect=lambda name, path=None: '/usr/bin/' + name), \
                patch.object(u.os.path, 'isdir', return_value=True), patch.object(u.subprocess, 'run', fake_run):
            units = u.schedule_units_restart(['ats.service', 'monitor.service', 'ats.service', 'bad name'])
        self.assertEqual(units, ['ats.service', 'monitor.service'])
        argv = seen['argv']
        self.assertEqual(argv[0], '/usr/bin/systemd-run')
        self.assertIn(f'--on-active={u.RESTART_DELAY}', argv)
        script = argv[-1]
        self.assertTrue(script.startswith('/usr/bin/systemctl reset-failed ats.service monitor.service; '))
        self.assertTrue(script.endswith('/usr/bin/systemctl restart ats.service monitor.service'))

    def test_unit_of_reads_the_cgroup(self):
        self.assertIsNone(u.unit_of(10 ** 9))
        if os.path.exists('/proc/self/cgroup'):
            value = u.unit_of(os.getpid())
            self.assertTrue(value is None or value.endswith('.service'))

    def test_daemon_pids_ignore_cli_calls(self):
        fake = {'11': ['/usr/bin/python3', '/srv/ats/app.py', '--daemon'], '12': ['/usr/bin/python3', '/srv/ats/app.py', '--api', 'ats.update'],
                '13': ['python3', '/srv/ats/app.py', 'server', 'serve'], '14': ['python3', '/other/app.py', '--daemon']}
        real_open = open
        def fake_open(path, mode='r', *args, **kwargs):
            parts = str(path).split('/')
            if len(parts) == 4 and parts[1] == 'proc' and parts[3] == 'cmdline' and parts[2] in fake:
                import io
                return io.BytesIO(b'\0'.join(x.encode() for x in fake[parts[2]]))
            return real_open(path, mode, *args, **kwargs)
        with patch.object(u.os, 'listdir', return_value=list(fake)), patch('builtins.open', fake_open):
            self.assertEqual(u.daemon_pids('/srv/ats'), [11, 13])


if __name__ == '__main__':
    unittest.main()
