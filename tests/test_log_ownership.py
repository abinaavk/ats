"""A service's log files left owned by another user are handed back to the user its unit runs as, before it starts.
(ATS Monitor went down when gunicorn could not open logs/error.log left owned by root: "isn't writable".)"""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')      # the host's own gh login must not change what these tests see
import grp
import pwd
import tempfile
import unittest
import unittest.mock

import test_findings as base

OTHER_UID = 65534                                     # nobody: exists on every Linux host
OTHER_USER = pwd.getpwuid(OTHER_UID).pw_name
OTHER_GROUP = grp.getgrgid(pwd.getpwuid(OTHER_UID).pw_gid).gr_name


class UnitRunAsTests(base.AppTestCase):
    def write_unit(self, name, service_lines):
        with open(os.path.join(self.systemd_dir, f'{name}.service'), 'w') as f:
            f.write('[Unit]\nDescription=x\nUser=ignored-outside-service\n\n[Service]\n' + service_lines + '\n[Install]\nWantedBy=multi-user.target\n')

    def test_the_units_own_user_and_group_win(self):
        self.write_unit('a', 'User=alice\nGroup=staff\n')
        self.assertEqual(self.app._unit_run_as('a'), ('alice', 'staff'))

    def test_no_group_means_the_users_primary_group(self):
        self.write_unit('b', 'User=alice\n')
        self.assertEqual(self.app._unit_run_as('b'), ('alice', None))

    def test_a_unit_without_user_runs_as_root(self):
        self.write_unit('c', 'ExecStart=/bin/true\n')
        self.assertEqual(self.app._unit_run_as('c')[0], 'root')

    def test_without_a_unit_the_configured_service_user_is_used(self):
        self.assertEqual(self.app._unit_run_as('no-unit'), (str(self.app.SERVICE_USER), str(self.app.SERVICE_GROUP)))


@unittest.skipUnless(os.geteuid() == 0, 'changing file owners needs root')
class LogOwnershipTests(base.AppTestCase):
    def setUp(self):
        super().setUp()
        self.add_service(name='logsvc', port=18077, runtime='python')
        self.logs = os.path.join(self.env.storage, 'api', 'logsvc', 'logs')
        os.makedirs(self.logs, exist_ok=True)
        self.error_log = os.path.join(self.logs, 'error.log')
        open(self.error_log, 'w').close()
        os.chown(self.error_log, 0, 0)                                    # left behind by a root run

    def unit(self, service_lines):
        with open(os.path.join(self.systemd_dir, 'logsvc.service'), 'w') as f:
            f.write('[Service]\n' + service_lines)

    def owner(self, path):
        info = os.lstat(path)
        return info.st_uid, info.st_gid

    def test_logs_are_given_to_the_user_the_unit_runs_as_before_a_start(self):
        self.unit(f'User={OTHER_USER}\nGroup={OTHER_GROUP}\n')
        outside = tempfile.NamedTemporaryFile(delete=False); outside.close()
        self.addCleanup(os.unlink, outside.name)
        os.symlink(outside.name, os.path.join(self.logs, 'planted.log'))   # must never be followed
        self.app._systemctl('restart', 'logsvc')
        expected = (OTHER_UID, grp.getgrnam(OTHER_GROUP).gr_gid)
        self.assertEqual(self.owner(self.error_log), expected)
        self.assertEqual(self.owner(self.logs), expected)
        self.assertEqual(self.owner(outside.name), (0, 0))               # the link's target was not touched

    def test_a_service_that_runs_as_root_keeps_its_logs_as_they_are(self):
        os.chown(self.error_log, OTHER_UID, pwd.getpwuid(OTHER_UID).pw_gid)
        before = self.owner(self.error_log)
        self.unit('User=root\n')
        self.app._systemctl('restart', 'logsvc')
        self.assertEqual(self.owner(self.error_log), before)

    def test_a_stop_changes_nothing(self):
        self.unit(f'User={OTHER_USER}\n')
        self.app._systemctl('stop', 'logsvc')
        self.assertEqual(self.owner(self.error_log), (0, 0))


if __name__ == '__main__':
    unittest.main()
