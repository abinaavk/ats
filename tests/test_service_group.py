"""The group ATS hands service files to: the configured one, else the service user's real primary group."""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')      # the host's own gh login must not change what these tests see
import grp
import pwd
import unittest
from unittest import mock

import yaml

import test_findings as base


class ServiceGroupTests(base.AppTestCase):
    def _load_with(self, **changes):
        with open(os.environ['ATS_CONFIG_FILE']) as f:
            cfg = yaml.safe_load(f)
        for key, value in changes.items():
            if value is None:
                cfg.pop(key, None)
            else:
                cfg[key] = value
        with open(os.environ['ATS_CONFIG_FILE'], 'w') as f:
            yaml.safe_dump(cfg, f)
        return self.app.load_ats_config()

    def test_the_configured_group_is_used_not_replaced_by_the_user_name(self):
        group = grp.getgrgid(os.getgid()).gr_name
        self.assertEqual(self._load_with(service_group=group)['service_group'], group)
        self.assertEqual(self.app.SERVICE_GROUP, group)                      # what chown and the unit's Group= use

    def test_without_a_configured_group_the_users_primary_group_is_used(self):
        user = pwd.getpwuid(os.getuid()).pw_name
        expected = grp.getgrgid(pwd.getpwnam(user).pw_gid).gr_name
        self.assertEqual(self._load_with(service_group=None)['service_group'], expected)

    def test_a_primary_group_not_named_after_the_user_is_found(self):
        user = pwd.struct_passwd(('svc', 'x', 4242, 4343, '', '/home/svc', '/bin/sh'))
        group = grp.struct_group(('www-data', 'x', 4343, []))
        with mock.patch('pwd.getpwnam', return_value=user), mock.patch('grp.getgrgid', return_value=group):
            self.assertEqual(self.app._ats_primary_group('svc'), 'www-data')

    def test_an_unknown_user_falls_back_to_its_own_name(self):
        self.assertEqual(self.app._ats_primary_group('no-such-user-ats-test'), 'no-such-user-ats-test')

    def test_the_group_can_come_from_the_environment(self):
        with mock.patch.dict(os.environ, {'ATS_SERVICE_GROUP': 'from-env'}):
            self.assertEqual(self._load_with(service_group=None)['service_group'], 'from-env')


if __name__ == '__main__':
    unittest.main()
