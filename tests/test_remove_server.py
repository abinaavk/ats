import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')
import secrets
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import ats_cluster as c
import ats_mutes


class RemoveServerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.store = c.Store(Path(self.temp.name) / 'cluster.db')
        self.local = self.store.configure('local', 'Primary', webhook='hooks.example.com')
        self.sid = secrets.token_hex(16)
        with self.store.db() as db:
            db.execute('INSERT INTO servers(id,name,domain,secret,connected,local) VALUES(?,?,?,?,1,0)',
                       (self.sid, 'server2', 'https://server2.example.com', secrets.token_hex(32)))
        self.store.mapping('owner/cadence', self.sid, 'cadence', 'main', secrets.token_hex(32))
        self.store.mapping('owner/folio', self.sid, 'folio', 'main', secrets.token_hex(32))
        self.store.mapping('owner/site', self.local['id'], 'site', 'main', secrets.token_hex(32))
        ats_mutes.add(self.store, self.sid, 'unit:x.service', '1d')
        ats_mutes.add(self.store, self.local['id'], 'unit:y.service', '1d')

    def routes(self):
        with self.store.db() as db:
            return sorted(r['repository'] for r in db.execute('SELECT repository FROM routes'))

    def test_removal_lists_what_goes(self):
        impact = self.store.removal(self.sid)
        self.assertEqual(impact['name'], 'server2')
        self.assertEqual([r['repository'] for r in impact['routes']], ['owner/cadence', 'owner/folio'])
        self.assertEqual(impact['mutes'], 1)
        self.assertNotIn('secret', impact)

    def test_remove_revokes_then_deletes_server_routes_and_mutes(self):
        with patch('ats_cluster.remote', return_value={'revoked': True}) as remote:
            result = self.store.remove(self.sid, 'server2')
        remote.assert_called_once()
        self.assertEqual(remote.call_args[0][1], {'kind': 'revoke'})
        self.assertEqual(result, {'removed': True, 'id': self.sid, 'name': 'server2', 'revoked': True, 'routes': 2, 'mutes': 1})
        self.assertEqual([s['id'] for s in self.store.servers()], [self.local['id']])
        self.assertEqual(self.routes(), ['owner/site'])
        self.assertEqual([m['server_id'] for m in ats_mutes.load(self.store)], [self.local['id']])

    def test_name_must_match_exactly(self):
        for typed in ('', 'Server2', 'server', None, 'server22'):
            with patch('ats_cluster.remote') as remote, self.assertRaises(ValueError):
                self.store.remove(self.sid, typed)
            remote.assert_not_called()
        self.assertEqual(len(self.store.servers()), 2)

    def test_unreachable_global_changes_nothing_unless_forced(self):
        with patch('ats_cluster.remote', side_effect=c.TransportError('Cannot reach server2', 'timeout')):
            with self.assertRaises(c.TransportError) as caught:
                self.store.remove(self.sid, 'server2')
        self.assertEqual(caught.exception.code, 'timeout')
        self.assertIn('Nothing was removed', str(caught.exception))
        self.assertEqual(len(self.store.servers()), 2)
        self.assertEqual(len(self.routes()), 3)
        with patch('ats_cluster.remote', side_effect=OSError('offline')):
            result = self.store.remove(self.sid, 'server2', force=True)
        self.assertIs(result['revoked'], False)
        self.assertEqual(len(self.store.servers()), 1)

    def test_unconfirmed_revocation_is_a_failure(self):
        with patch('ats_cluster.remote', return_value={'revoked': False}), self.assertRaises(c.TransportError):
            self.store.remove(self.sid, 'server2')
        self.assertEqual(len(self.store.servers()), 2)

    def test_already_revoked_server_is_removed_without_contacting_it(self):
        with self.store.db() as db:
            db.execute('UPDATE servers SET secret=NULL,connected=0 WHERE id=?', (self.sid,))
        with patch('ats_cluster.remote') as remote:
            result = self.store.remove(self.sid, 'server2')
        remote.assert_not_called()
        self.assertIsNone(result['revoked'])
        self.assertEqual(len(self.store.servers()), 1)

    def test_local_cannot_be_removed(self):
        with self.assertRaises(ValueError):
            self.store.remove(self.local['id'], 'Primary', force=True)
        with self.assertRaises(ValueError):
            self.store.removal(self.local['id'])


class SettingsProblemTests(unittest.TestCase):
    def test_missing_yaml_is_named_instead_of_ai_user(self):
        import ats_ai_launch
        with patch.dict(sys.modules, {'ats_server_cli': None}), patch.dict(os.environ, {'ATS_AI_USER': '', 'ATS_TERMINAL_USER': ''}), \
                patch.object(ats_ai_launch, '_settings', return_value={}):
            with self.assertRaises(ats_ai_launch.LaunchError) as caught:
                ats_ai_launch.ai_user()
        self.assertIn('PyYAML', str(caught.exception))
        self.assertNotIn('ai_user', str(caught.exception))

    def test_readable_settings_keep_the_old_message(self):
        import ats_ai_launch
        with patch.object(ats_ai_launch, 'settings_problem', return_value=''), \
                patch.dict(os.environ, {'ATS_AI_USER': '', 'ATS_TERMINAL_USER': ''}), patch.object(ats_ai_launch, '_settings', return_value={}):
            with self.assertRaises(ats_ai_launch.LaunchError) as caught:
                ats_ai_launch.ai_user()
        self.assertIn('ai_user', str(caught.exception))


if __name__ == '__main__':
    unittest.main()
