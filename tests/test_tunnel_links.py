"""The server link on a tunnel of its own, moving routes between tunnels, tunnels made outside ATS, and a new tunnel per deploy
(ats_tunnel_links.py), through the real headless CLI against a fake host and tests/fake_cloudflare.py."""
import os
from pathlib import Path
import sys
import unittest
from unittest import mock

import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
import ats_cluster  # noqa: E402
import test_tunnels as base  # noqa: E402

ADDRESS = 'gaia.example.com'
MONITOR = 'monitor.example.com'


class LinkTests(base.TunnelTests):
    def setUp(self):
        super().setUp()
        root = Path(self.env.root)
        patch = mock.patch.dict(os.environ, {'ATS_CLUSTER_DB': str(root / 'cluster.sqlite3'), 'ATS_TUNNEL_PROBE': 'off',
                                             'ATS_TUNNEL_SCAN_UNITS': str(root / 'units-scan'),
                                             'ATS_TUNNEL_SCAN_CONFIGS': str(root / 'configs-scan')})
        patch.start()
        self.addCleanup(patch.stop)
        (root / 'units-scan').mkdir()
        (root / 'configs-scan').mkdir()
        store = ats_cluster.Store()
        store.configure_outbound('Gaia')
        with store.db() as db:
            db.execute('UPDATE node SET domain=?', ('https://' + ADDRESS,))
        self.legacy.write_text(yaml.safe_dump({'tunnel': base.LEGACY_TUNNEL, 'ingress': [
            {'hostname': ADDRESS, 'service': 'http://localhost:9997'},
            {'hostname': MONITOR, 'service': 'http://127.0.0.1:9998'},
            {'service': 'http_status:404'}]}, sort_keys=False))

    def test_the_tunnel_that_carries_the_server_link_says_so_and_is_not_cut_by_accident(self):
        (t,) = self.api('tunnels.list')['tunnels']
        self.assertEqual(t['server_link'], {'server_tunnel': True, 'server_address': [ADDRESS], 'monitor': [MONITOR]})
        self.assertEqual({r['hostname']: r['owner'] for r in t['routes']},
                         {ADDRESS: 'this server (ATS)', MONITOR: 'the Monitor (this server)'})
        impact = self.api('tunnels.impact', {'id': t['id']})
        self.assertTrue(impact['cuts_server_link'])
        for act in ('restart', 'stop'):
            refused = self.api('tunnels.action', {'id': t['id'], 'action': act}, ok=False)
            self.assertEqual(refused['code'], 'conflict')
            self.assertIn('the Monitor itself', refused['error'])
        self.assertTrue(self.api('tunnels.action', {'id': t['id'], 'action': 'restart', 'confirm_server_link': True})['active'])

    def test_the_server_link_moves_to_a_tunnel_of_its_own_and_app_deploys_no_longer_restart_it(self):
        made = self.create('link')
        moved = self.api('tunnels.server', {'id': made['id']})
        self.assertEqual(sorted(moved['moved']), [ADDRESS, MONITOR])
        self.assertEqual(moved['undo'], {'id': base.LEGACY_TUNNEL})
        self.assertEqual(self.hostnames(self.legacy), [])
        self.assertEqual(sorted(self.hostnames(made['config'])), [ADDRESS, MONITOR])
        (record,) = self.cf.named(ADDRESS)
        self.assertEqual(record['content'], made['id'] + '.cfargotunnel.com')
        listed = {t['id']: t for t in self.api('tunnels.list')['tunnels']}
        self.assertTrue(listed[made['id']]['server_link']['server_tunnel'])
        self.assertFalse(listed[base.LEGACY_TUNNEL]['server_link']['server_tunnel'])
        self.assertIn('this server (ATS)', listed[made['id']]['services'])
        # Apps still go to the default tunnel: a deploy restarts that one only.
        calls = Path(self.env.state) / 'calls.log'
        calls.write_text('')
        self.deploy_on('demo')
        self.assertEqual(self.hostnames(self.legacy), ['demo.example.com'])
        self.assertNotIn(made['service'], calls.read_text())

    def test_a_route_whose_dns_record_ats_cannot_change_stays_where_it_is(self):
        made = self.create('link')
        self.api('tunnels.server', {'id': made['id']})
        # The old tunnel has no Cloudflare account and there is no DNS token in Settings: its records cannot be pointed back.
        back = self.api('tunnels.server', {'id': base.LEGACY_TUNNEL})
        self.assertEqual(back['moved'], [])
        self.assertEqual(sorted(back['kept']), [ADDRESS, MONITOR])
        self.assertTrue(any('cannot change its DNS record' in w for w in back['warnings']))
        self.assertEqual(sorted(self.hostnames(made['config'])), [ADDRESS, MONITOR])
        self.assertEqual(self.hostnames(self.legacy), [])

    def test_a_service_moves_to_another_tunnel_and_running_the_move_again_changes_nothing(self):
        self.deploy_on('demo')
        made = self.create('apps')
        args = {'from': base.LEGACY_TUNNEL, 'to': made['id'], 'hostnames': ['demo.example.com']}
        moved = self.api('tunnels.routes.move', args)
        self.assertEqual((moved['moved'], moved['kept']), (['demo.example.com'], []))
        self.assertEqual(moved['undo'], {'from': made['id'], 'to': base.LEGACY_TUNNEL, 'hostnames': ['demo.example.com']})
        self.assertEqual(self.hostnames(made['config']), ['demo.example.com'])
        self.assertNotIn('demo.example.com', self.hostnames(self.legacy))
        self.assertEqual(self.api('services.get', {'name': 'demo'})['tunnel']['id'], made['id'])
        again = self.api('tunnels.routes.move', args)              # cut off after it finished: safe to run again
        self.assertEqual(again['moved'], ['demo.example.com'])
        self.assertEqual(self.hostnames(made['config']), ['demo.example.com'])
        self.assertEqual(self.api('tunnels.routes.move', dict(args, hostnames=['nope.example.com']), ok=False)['code'], 'notfound')

    def test_deleting_the_tunnel_with_the_server_link_needs_a_clear_yes(self):
        made = self.create('link')
        self.api('tunnels.server', {'id': made['id']})
        refused = self.api('tunnels.delete', {'id': made['id'], 'confirm': 'link'}, ok=False)
        self.assertEqual(refused['code'], 'conflict')
        self.assertIn('this server (ATS)', refused['error'])      # the server address counts as something it serves

    def test_tunnels_made_by_hand_are_found_and_can_be_added(self):
        root = Path(self.env.root)
        config = root / 'configs-scan' / 'old.yml'
        config.write_text('tunnel: 99999999-2222-3333-4444-555555555555\ningress:\n  - hostname: hand.example.com\n'
                          '    service: http://localhost:7000\n  - service: http_status:404\n')
        (root / 'units-scan' / 'cloudflared-old.service').write_text(
            '[Service]\nExecStart=/usr/bin/cloudflared --no-autoupdate --config %s tunnel run\n' % config)
        (root / 'units-scan' / 'cloudflared-remote.service').write_text(
            '[Service]\nExecStart=/usr/bin/cloudflared tunnel run --token SECRETVALUE\n')
        (root / 'units-scan' / 'nginx.service').write_text('[Service]\nExecStart=/usr/sbin/nginx\n')
        found = {f['service']: f for f in self.api('tunnels.list')['found']}
        self.assertEqual(set(found), {'cloudflared-old', 'cloudflared-remote'})
        self.assertEqual((found['cloudflared-old']['config'], found['cloudflared-old']['routes'], found['cloudflared-old']['remote']),
                         (str(config), ['hand.example.com'], False))
        self.assertTrue(found['cloudflared-remote']['remote'])
        self.assertNotIn('SECRETVALUE', str(found))
        self.api('tunnels.adopt', {'config': str(config), 'service': 'cloudflared-old'})
        self.assertEqual([f['service'] for f in self.api('tunnels.list')['found']], ['cloudflared-remote'])

    def test_a_deploy_can_make_a_tunnel_for_its_service_and_a_failed_deploy_deletes_it_again(self):
        account = self.add_account()['id']
        done = self.api('services.deploy', dict(name='demo', domain='demo.example.com', repo_url='https://github.com/o/r.git',
                                                 runtime='node', new_tunnel={'name': 'demo-own', 'account': account}))
        listed = {t['name']: t for t in self.api('tunnels.list')['tunnels']}
        self.assertEqual(done['tunnel'], listed['demo-own']['id'])
        self.assertFalse(listed['demo-own']['default'])
        self.assertEqual(listed['demo-own']['services'], ['demo'])
        self.assertEqual(self.hostnames(listed['demo-own']['config']), ['demo.example.com'])
        self.assertEqual(self.api('services.deploy', dict(name='x', domain='x.example.com', repo_url='https://github.com/o/r.git',
                                                          runtime='node', tunnel='default', new_tunnel={'name': 'n', 'account': account}),
                              ok=False)['code'], 'validation')
        with mock.patch.dict(os.environ, {'FAIL_CLONE': '1'}):
            self.api('services.deploy', dict(name='broken', domain='broken.example.com', repo_url='https://github.com/o/r.git',
                                             runtime='node', new_tunnel={'name': 'broken-own', 'account': account}), ok=False)
        self.assertNotIn('broken-own', {t['name'] for t in self.api('tunnels.list')['tunnels']})
        self.assertFalse([t for t in self.cf.tunnels.values() if t['name'] == 'broken-own' and not t['deleted']])


def load_tests(loader, tests, pattern):
    """Only the tests written here: the ones LinkTests inherits run in their own modules."""
    return unittest.TestSuite(LinkTests(name) for name in sorted(LinkTests.__dict__) if name.startswith('test_'))


if __name__ == '__main__':
    unittest.main()
