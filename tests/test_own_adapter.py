"""The host adapter that comes with ATS (companion/): which copy runs, what it is given, and that it really answers."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import ats_adapter
import ats_ai_access
import ats_remote
import ats_status
import ats_update
from ats_cluster import Store


class OwnAdapterTests(unittest.TestCase):
    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)
        self.store = Store(self.root / 'etc' / 'cluster.sqlite3')
        self.node = self.store.configure('global', 'web-1', 'https://web-1.example.com')
        environ = patch.dict(os.environ)
        environ.start()
        self.addCleanup(environ.stop)
        for name in ('ATS_MONITOR_ADAPTER', 'ATS_MODULE_DIR', 'ATS_CLI', 'ATS_SECURITY_DB', 'ATS_MONITOR_JOBS_DIR', 'ATS_CLUSTER_DB', 'ATS_HOME'):
            os.environ.pop(name, None)

    def separate(self):
        folder = self.root / 'ats-monitor'
        folder.mkdir()
        (folder / 'remote_host.py').write_text('')
        return folder / 'remote_host.py'

    def test_the_files_are_the_ones_that_were_copied(self):
        source = json.loads((ROOT / 'companion' / 'SOURCE.json').read_text())
        self.assertRegex(source['commit'], '^[0-9a-f]{40}$')
        self.assertEqual(sorted(p.name for p in (ROOT / 'companion').glob('*.py')), sorted(source['files']))
        for name, digest in source['files'].items():
            self.assertEqual(hashlib.sha256((ROOT / 'companion' / name).read_bytes()).hexdigest(), digest, name + ' was changed here instead of in ats-monitor')

    def test_a_separate_copy_is_used_only_while_it_exists(self):
        self.assertEqual(ats_adapter.path(), str(ats_adapter.INCLUDED))
        self.assertIsNone(ats_adapter.separate())
        old = self.separate()
        os.environ['ATS_MONITOR_ADAPTER'] = str(old)
        self.assertEqual((ats_adapter.path(), ats_adapter.separate()), (str(old), str(old)))
        self.assertEqual(ats_adapter.environment(self.store, str(old)), dict(os.environ))            # its settings are its own, as before
        old.unlink()                                                                                  # the Monitor was removed from this server
        self.assertEqual((ats_adapter.path(), ats_adapter.separate()), (str(ats_adapter.INCLUDED), None))

    def test_a_path_saved_by_another_version_of_ats_means_the_current_one(self):
        other = self.root / 'releases' / 'v1.0.0'
        (other / 'companion').mkdir(parents=True)
        for name in ('ats_cluster.py', 'companion/SOURCE.json', 'companion/remote_host.py'):
            (other / name).write_text('')
        os.environ['ATS_MONITOR_ADAPTER'] = str(other / 'companion' / 'remote_host.py')
        self.assertEqual(ats_adapter.path(), str(ats_adapter.INCLUDED))

    def test_it_is_updated_with_ats_and_has_no_version_of_its_own(self):
        self.assertEqual(list(ats_update.directories()), ['ats'])
        self.assertEqual(ats_status.collect(ats_adapter.separate())['companion'], {'available': False})
        os.environ['ATS_MONITOR_ADAPTER'] = str(self.separate())
        self.assertEqual(sorted(ats_update.directories()), ['ats', 'companion'])

    def test_a_broken_included_file_fails_the_check_of_new_code(self):
        (self.root / 'new' / 'companion').mkdir(parents=True)
        (self.root / 'new' / 'companion' / 'remote_host.py').write_text('def (:\n')
        with self.assertRaisesRegex(ats_update.UpdateError, 'failed its check'):
            ats_update.check_code('companion', self.root / 'new')

    def test_it_gets_this_installations_own_values_and_private_folders(self):
        os.environ['ATS_CLI'] = 'python3 /srv/ats/app.py'
        env = ats_adapter.environment(self.store, ats_adapter.path())
        self.assertEqual((env['ATS_MODULE_DIR'], env['ATS_CLI'], env['ATS_CLUSTER_DB']), (str(ROOT), 'python3 /srv/ats/app.py', str(Path(self.store.path).resolve())))
        for name in (Path(env['ATS_SECURITY_DB']).parent, env['ATS_MONITOR_JOBS_DIR']):
            self.assertEqual(os.stat(name).st_mode & 0o777, 0o700)
        self.assertNotIn(self.node['secret'], json.dumps(env))

    @unittest.skipUnless(importlib.util.find_spec('flask'), 'needs flask, as the adapter does')
    def test_it_answers_a_signed_request_with_no_monitor_installed(self):
        reply = ats_remote.dispatch(self.store, {'kind': 'http', 'method': 'GET', 'path': '/api/host'})
        self.assertEqual(reply['status'], 200)
        self.assertIn('ram', reply['body'])
        refused = subprocess.run([sys.executable, str(ats_adapter.INCLUDED)], input=json.dumps({'kind': 'http', 'method': 'GET', 'path': '/api/settings'}).encode(),
                                 env=ats_adapter.environment(self.store, ats_adapter.path()), capture_output=True)
        self.assertNotEqual(refused.returncode, 0)

    def test_the_monitor_reads_and_changes_this_servers_ai_rules(self):
        ask = lambda **data: ats_remote.dispatch(self.store, dict(data, kind='ai.access'))
        self.assertFalse(ask(action='get')['policy']['enabled'])
        saved = ask(action='set', policy={'enabled': True, 'rules': {'delete': 'off'}})
        self.assertEqual((saved['before']['enabled'], saved['policy']['enabled'], saved['policy']['rules']['delete']), (False, True, 'off'))
        entry = ats_ai_access.record(self.store, 'services.deploy', {'name': 'shop'}, 'create', 'pending')
        self.assertEqual([p['id'] for p in ask(action='pending')['pending']], [entry['id']])
        self.assertEqual(ask(action='decide', id=entry['id'], approve=True)['request']['status'], 'approved')
        for bad in ({'action': 'decide', 'id': entry['id'], 'approve': True}, {'action': 'decide', 'id': entry['id'], 'approve': 'yes'},
                    {'action': 'set', 'policy': {'rules': {'root': 'allow'}}}, {'action': 'drop'}):
            with self.assertRaises(ats_remote.PublicError):
                ask(**bad)


if __name__ == '__main__':
    unittest.main()
