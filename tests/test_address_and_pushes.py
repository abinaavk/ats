"""A joined server: its own subdomain (ats_address.py), which pushes it missed (ats_pushes.py), and no webhooks any more."""
import asyncio
import json
import os
import tempfile
import unittest
from unittest import mock

import harness
import yaml

import ats_address
import ats_agent
import ats_api
import ats_cluster
import ats_manage_runtime
import ats_old_receiver
import ats_operations
import ats_pushes

A, B = 'a' * 40, 'b' * 40


class Joined(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.env = harness.load_app()
        cls.app = cls.env.app

    @classmethod
    def tearDownClass(cls):
        cls.env.close()

    def setUp(self):
        self.app.db.query('DELETE FROM services')
        self.app.db.query('DELETE FROM webhook_events')
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        env = mock.patch.dict(os.environ, {'ATS_CLUSTER_DB': folder.name + '/c.sqlite3'})
        env.start()
        self.addCleanup(env.stop)
        self.store = ats_cluster.Store()
        self.store.configure_outbound('Gaia Server')
        self.config = self.app.cloudflare.config_path
        with open(self.config, 'w') as f:
            f.write('tunnel: t\ncredentials-file: /x.json\ningress:\n- hostname: site.example.com\n  service: http://localhost:8001\n- service: http_status:404\n')

    def routes(self):
        with open(self.config) as f:
            return {r['hostname']: r['service'] for r in yaml.safe_load(f)['ingress'] if r.get('hostname')}

    def service(self, name='site', **values):
        row = dict({'name': name, 'port': 8001, 'domain': name + '.example.com', 'storage_path': self.env.storage, 'repo_url': f'https://github.com/o/{name}.git',
                    'workers': 1, 'max_memory_mb': 256, 'cpu_quota': 50, 'runtime': 'node', 'branch': 'main', 'webhook_secret': 's' * 64, 'auto_update': 1}, **values)
        self.app.db.query(f"INSERT INTO services({','.join(row)}) VALUES({','.join('?' * len(row))})", tuple(row.values()))


class AddressTests(Joined):
    def test_joining_gives_a_subdomain_of_the_main_domain(self):
        with mock.patch.object(self.app, 'MAIN_DOMAIN', 'example.com'):
            line = ats_address.first(self.app, self.store)
        self.assertIn('gaia-server.example.com', line)
        self.assertEqual(ats_address.current(self.store), 'gaia-server.example.com')
        self.assertEqual(self.routes(), {'site.example.com': 'http://localhost:8001', 'gaia-server.example.com': f'http://localhost:{ats_address.PORT}'})

    def test_it_can_be_changed_and_removed(self):
        ats_address.change(self.app, self.store, 'one.example.com')
        ats_address.change(self.app, self.store, 'https://two.example.com/')
        self.assertEqual((self.store.node()['domain'], set(self.routes())), ('https://two.example.com', {'site.example.com', 'two.example.com'}))
        ats_address.change(self.app, self.store, None)
        self.assertEqual((ats_address.current(self.store), set(self.routes())), (None, {'site.example.com'}))

    def test_an_address_that_is_taken_is_refused_and_nothing_changes(self):
        self.service()
        ats_address.change(self.app, self.store, 'one.example.com')
        before = self.routes()
        for host, why in (('site.example.com', 'service site'), ('not a host', ''), ('-x.example.com', '')):
            with self.assertRaises(ValueError) as caught:
                ats_address.change(self.app, self.store, host)
            self.assertIn(why, str(caught.exception))
        self.app.db.query('DELETE FROM services')                                             # in the tunnel, but not one of ATS's services
        with self.assertRaisesRegex(ValueError, 'something else in the tunnel'):
            ats_address.change(self.app, self.store, 'site.example.com')
        self.assertEqual((ats_address.current(self.store), self.routes()), ('one.example.com', before))

    def test_a_tunnel_that_fails_leaves_the_old_address_and_never_stops_a_join(self):
        ats_address.change(self.app, self.store, 'one.example.com')
        with mock.patch.object(type(self.app.cloudflare), 'add_route', side_effect=RuntimeError('cloudflared did not start')):
            with self.assertRaisesRegex(ValueError, 'did not start'):
                ats_address.change(self.app, self.store, 'two.example.com')
            self.assertEqual(ats_address.current(self.store), 'one.example.com')
            ats_address.change(self.app, self.store, None)
            with mock.patch.object(self.app, 'MAIN_DOMAIN', 'example.com'):
                self.assertIn('works without an address', ats_address.first(self.app, self.store))
        self.assertIsNone(ats_address.current(self.store))

    def test_a_server_that_joined_nothing_has_no_address(self):
        with self.store.db() as db:
            db.execute("UPDATE node SET role='local'")
        with self.assertRaisesRegex(ValueError, 'Join a Monitor first'):
            ats_address.change(self.app, self.store, 'one.example.com')

    def test_the_monitor_hears_of_it_in_the_next_poll(self):
        sent = []

        def post(origin, path, body, headers, timeout):
            sent.append(json.loads(body))
            return 200, {'ok': True, 'monitor_id': 'a' * 32, 'requests': []}
        self.store.kv_set('monitor', {'url': 'https://m.example.com', 'id': 'a' * 32, 'name': 'M'})
        ats_address.change(self.app, self.store, 'one.example.com')
        with mock.patch.object(ats_agent, '_post', post):
            ats_agent.Agent(self.store)._poll([], False)
        self.assertEqual(sent[0]['address'], 'https://one.example.com')


class PushTests(Joined):
    def heads(self, names, answer=None, error=None):
        def remote(a, command, *_args, **_kwargs):
            self.asked = command
            if error:
                raise error
            return answer
        with mock.patch.object(ats_manage_runtime, 'git_remote', remote), mock.patch.object(ats_operations, 'commit', return_value=A):
            return ats_pushes.heads(self.app, {'names': names})['services']

    def test_it_says_which_commit_is_newest_and_whether_it_was_seen(self):
        self.service()
        ats_operations.init(self.app)
        found = self.heads(['site', 'gone'], f'{B}\trefs/heads/main\n')
        self.assertEqual(found, [{'name': 'site', 'branch': 'main', 'auto_update': True, 'repository': 'o/site', 'head': B, 'deployed': A, 'known': False}])
        self.assertEqual(self.asked[:3], ['git', 'ls-remote', '--exit-code'])
        self.app.db.query("INSERT INTO webhook_events(service_name,event,commit_sha,result) VALUES('site','push',?,'failed')", (B,))
        self.assertTrue(self.heads(['site'], f'{B}\trefs/heads/main\n')[0]['known'])

    def test_a_repository_that_cannot_be_read_is_told_without_its_token(self):
        self.service(repo_url='https://user:tok3n@github.com/o/site.git')
        found = self.heads(['site'], error=self.app.ServiceOpError('fatal: https://user:tok3n@github.com/o/site.git not found'))[0]
        self.assertIsNone(found['head'])
        self.assertIn('not found', found['error'])
        self.assertNotIn('tok3n', json.dumps(found))

    def test_only_a_short_list_of_names_is_taken(self):
        for names in (None, [], ['x'] * 11, [1], 'site'):
            with self.assertRaises(ValueError):
                ats_pushes.heads(self.app, {'names': names})

    def test_a_joined_server_receives_no_webhooks(self):
        self.service()
        with self.assertRaisesRegex(ValueError, 'the Monitor does'):
            asyncio.run(ats_old_receiver.start(self.app))
        shown = ats_api.webhook(self.app, {'name': 'site'})
        self.assertEqual((shown['service']['url'], shown['service']['secret'], shown['listener']['active']), ('', '', False))
        for gone in ('start_webhook_server', 'handle_webhook', 'manage_webhook_menu', 'WEBHOOK_PORT'):
            self.assertFalse(hasattr(self.app, gone), gone)


if __name__ == '__main__':
    unittest.main()
