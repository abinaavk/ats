"""A service's log files left owned by another user are handed back to the service user before it starts.
(ATS Monitor went down when gunicorn could not open logs/error.log left owned by root: "isn't writable".)"""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')      # the host's own gh login must not change what these tests see
import tempfile
import unittest
import unittest.mock

import test_findings as base


@unittest.skipUnless(os.geteuid() == 0, 'changing file owners needs root')
class LogOwnershipTests(base.AppTestCase):
    def test_logs_are_given_back_to_the_service_user_before_a_start(self):
        svc = self.add_service(name='logsvc', port=18077, runtime='python')
        logs = os.path.join(self.env.storage, 'api', 'logsvc', 'logs')
        error_log = os.path.join(logs, 'error.log')
        open(error_log, 'w').close()
        os.chown(error_log, 65534, 65534)                                   # e.g. left behind by another account
        outside = tempfile.NamedTemporaryFile(delete=False); outside.close()
        os.chown(outside.name, 65534, 65534)
        os.symlink(outside.name, os.path.join(logs, 'planted.log'))         # must never be followed
        with unittest.mock.patch.object(self.app, 'SERVICE_USER', 'root'), unittest.mock.patch.object(self.app, 'SERVICE_GROUP', 'root'):
            self.app._systemctl('restart', 'logsvc')
        self.assertEqual((os.stat(error_log).st_uid, os.stat(error_log).st_gid), (0, 0))
        self.assertEqual(os.stat(outside.name).st_uid, 65534)              # the link's target was not touched
        os.unlink(outside.name)


if __name__ == '__main__':
    unittest.main()
