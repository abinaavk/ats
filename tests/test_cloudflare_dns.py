"""Cloudflare DNS records for services (ats_dns + CloudflareManager + the cloudflare.dns.* ops).

Everything talks to tests/fake_cloudflare.py on 127.0.0.1; the real Cloudflare API is never contacted.
"""
import os
import socket
os.environ.setdefault('ATS_GITHUB_CLI', 'off')      # the host's own gh login must not change what these tests see
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
import ats_dns  # noqa: E402
import fake_cloudflare  # noqa: E402
import test_manage_integration as base  # noqa: E402

TUNNEL = '11111111-2222-3333-4444-555555555555'
TARGET = TUNNEL + '.cfargotunnel.com'
TOKEN = fake_cloudflare.TOKEN


class ClientTests(unittest.TestCase):
    def setUp(self):
        self.cf = fake_cloudflare.FakeCloudflare(zones=('example.com', 'sub.example.com', 'other.org'))
        self.addCleanup(self.cf.close)
        patch = mock.patch.object(ats_dns, 'API', self.cf.url)
        patch.start()
        self.addCleanup(patch.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.config = os.path.join(self.tmp.name, 'tunnel.yml')
        Path(self.config).write_text('tunnel: %s\ningress:\n  - service: http_status:404\n' % TUNNEL.upper())
        self.client = ats_dns.Client(TOKEN, self.config)

    def test_ensure_creates_one_proxied_cname_to_our_tunnel_and_is_idempotent(self):
        self.assertEqual(self.client.ensure('app.example.com'), 'created')
        (record,) = self.cf.named('app.example.com')
        self.assertEqual((record['type'], record['content'], record['proxied'], record['ttl']), ('CNAME', TARGET, True, 1))
        self.assertEqual(record['comment'], 'Managed by ATS')
        posts = len(self.cf.calls('POST'))
        self.assertEqual(self.client.ensure('APP.example.com'), 'exists')              # case-insensitive, nothing else is sent
        self.assertEqual(len(self.cf.calls('POST')), posts)
        self.assertEqual(len(self.cf.named('app.example.com')), 1)

    def test_the_most_specific_zone_is_used(self):
        self.client.ensure('a.sub.example.com')
        self.client.ensure('b.example.com')
        zone_of = {r['name']: r['zone'] for r in self.cf.records}
        self.assertEqual(zone_of['a.sub.example.com'], self.cf.zones['sub.example.com'])
        self.assertEqual(zone_of['b.example.com'], self.cf.zones['example.com'])
        self.assertEqual(self.client.zone_for('example.com')['name'], 'example.com')    # the apex itself
        self.assertIsNone(self.client.zone_for('notexample.com'))                       # a suffix match must be on a label boundary

    def test_zone_listing_follows_pagination(self):
        self.cf.page_size = 1
        self.assertEqual(self.client.zone_for('x.other.org')['name'], 'other.org')
        self.assertEqual(len([c for c in self.cf.calls('GET') if '/zones?' in c[1]]), 3)

    def test_a_domain_in_no_visible_zone_is_unmanaged_not_an_error(self):
        self.assertEqual(self.client.ensure('app.nowhere.net'), 'unmanaged')
        self.assertEqual(self.cf.calls('POST'), [])
        self.assertEqual(self.client.remove('app.nowhere.net')[0], 'unmanaged')

    def test_a_different_record_at_the_name_is_never_overwritten_or_deleted(self):
        zone = self.cf.zones['example.com']
        self.cf.add_record(zone, 'A', 'web.example.com', '192.0.2.1')
        self.cf.add_record(zone, 'CNAME', 'alias.example.com', 'elsewhere.example.net', proxied=True)
        for name, kind in (('web.example.com', 'A'), ('alias.example.com', 'CNAME')):
            with self.assertRaises(ats_dns.DnsError) as caught:
                self.client.ensure(name)
            self.assertIn('will not overwrite', str(caught.exception))
            self.assertIn(kind, str(caught.exception))
            state, message = self.client.remove(name)
            self.assertEqual(state, 'kept')
            self.assertIn('left alone', message)
        self.assertEqual(sorted((r['type'], r['content']) for r in self.cf.records),
                         [('A', '192.0.2.1'), ('CNAME', 'elsewhere.example.net')])
        self.assertEqual(self.cf.calls('POST') + self.cf.calls('DELETE') + self.cf.calls('PATCH'), [])

    def test_our_own_unproxied_record_is_corrected_in_place(self):
        record = self.cf.add_record(self.cf.zones['example.com'], 'CNAME', 'app.example.com', TARGET, proxied=False)
        self.assertEqual(self.client.ensure('app.example.com'), 'fixed')
        self.assertTrue(record['proxied'])
        self.assertEqual(len(self.cf.named('app.example.com')), 1)
        self.assertEqual(self.client.check('app.example.com'), ('ok', ''))

    def test_remove_deletes_only_our_tunnel_record(self):
        zone = self.cf.zones['example.com']
        self.client.ensure('gone.example.com')
        self.cf.add_record(zone, 'TXT', 'gone.example.com', 'v=keep-me')
        self.cf.add_record(zone, 'CNAME', 'neighbour.example.com', TARGET, proxied=True)
        self.assertEqual(self.client.remove('gone.example.com'), ('removed', ''))
        self.assertEqual([(r['type'], r['name']) for r in self.cf.records], [('TXT', 'gone.example.com'), ('CNAME', 'neighbour.example.com')])
        self.assertEqual(self.client.remove('gone.example.com'), ('absent', ''))

    def test_a_tunnel_cname_for_a_different_tunnel_is_not_ours(self):
        other = '99999999-8888-7777-6666-555555555555.cfargotunnel.com'
        self.cf.add_record(self.cf.zones['example.com'], 'CNAME', 'app.example.com', other, proxied=True)
        with self.assertRaises(ats_dns.DnsError):
            self.client.ensure('app.example.com')
        self.assertEqual(self.client.remove('app.example.com')[0], 'kept')
        self.assertEqual(len(self.cf.records), 1)

    def test_check_reports_every_state_without_changing_anything(self):
        zone = self.cf.zones['example.com']
        self.client.ensure('ok.example.com')
        self.cf.add_record(zone, 'A', 'clash.example.com', '192.0.2.9')
        self.cf.add_record(zone, 'CNAME', 'slow.example.com', TARGET, proxied=False)
        before = [dict(r) for r in self.cf.records]
        states = {d: self.client.check(d)[0] for d in ('ok.example.com', 'new.example.com', 'clash.example.com', 'slow.example.com', 'x.nowhere.net')}
        self.assertEqual(states, {'ok.example.com': 'ok', 'new.example.com': 'missing', 'clash.example.com': 'conflict',
                                  'slow.example.com': 'unproxied', 'x.nowhere.net': 'unmanaged'})
        self.assertEqual(self.cf.records, before)

    def test_a_reply_cut_short_or_not_http_is_a_dns_error_not_a_traceback(self):
        import http.client
        for failure in (http.client.IncompleteRead(b'{"succ'), http.client.BadStatusLine('garbage')):
            with mock.patch.object(ats_dns._opener, 'open', side_effect=failure), self.assertRaises(ats_dns.DnsError) as caught:
                self.client.zones()
            self.assertIn('Cannot reach Cloudflare', str(caught.exception))
            self.assertNotIn(TOKEN, str(caught.exception))

    def test_a_rejected_token_gives_an_actionable_error_that_never_contains_the_token(self):
        bad = ats_dns.Client('Z' * 40, self.config)
        with self.assertRaises(ats_dns.DnsError) as caught:
            bad.ensure('app.example.com')
        text = str(caught.exception)
        self.assertIn('rejected the API token', text)
        self.assertIn('DNS > Edit', text)
        self.assertNotIn('Z' * 40, text)
        self.assertNotIn(TOKEN, text)

    def test_missing_permissions_and_cloudflare_errors_are_reported_plainly(self):
        self.cf.allow_edit = False
        with self.assertRaises(ats_dns.DnsError) as caught:
            self.client.ensure('app.example.com')
        self.assertIn('rejected the API token', str(caught.exception))
        self.cf.allow_edit = True
        self.cf.fail['GET'] = 500
        with self.assertRaises(ats_dns.DnsError) as caught:
            self.client.ensure('app.example.com')
        self.assertIn('HTTP 500', str(caught.exception))
        self.cf.fail['GET'] = 429
        with self.assertRaises(ats_dns.DnsError) as caught:
            self.client.ensure('app.example.com')
        self.assertIn('rate limiting', str(caught.exception))

    def test_an_unreachable_cloudflare_is_an_error_not_a_hang_or_a_crash(self):
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            port = probe.getsockname()[1]
        with mock.patch.object(ats_dns, 'API', 'http://127.0.0.1:%d/client/v4' % port), mock.patch.object(ats_dns, 'TIMEOUT', 3):
            with self.assertRaises(ats_dns.DnsError) as caught:
                self.client.ensure('app.example.com')
        self.assertIn('Cannot reach Cloudflare', str(caught.exception))

    def test_a_redirect_is_never_followed_so_the_token_cannot_be_forwarded(self):
        seen = []

        class Sink(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.headers.get('Authorization'))
                self.send_response(200); self.end_headers()
            log_message = lambda *a: None

        sink = HTTPServer(('127.0.0.1', 0), Sink)
        threading.Thread(target=sink.serve_forever, daemon=True).start()
        self.addCleanup(sink.server_close)
        self.addCleanup(sink.shutdown)

        class Redirect(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302); self.send_header('Location', 'http://127.0.0.1:%d/steal' % sink.server_port); self.end_headers()
            log_message = lambda *a: None

        redirect = HTTPServer(('127.0.0.1', 0), Redirect)
        threading.Thread(target=redirect.serve_forever, daemon=True).start()
        self.addCleanup(redirect.server_close)
        self.addCleanup(redirect.shutdown)
        with mock.patch.object(ats_dns, 'API', 'http://127.0.0.1:%d/client/v4' % redirect.server_port):
            with self.assertRaises(ats_dns.DnsError):
                self.client.zones()
        self.assertEqual(seen, [])

    def test_a_race_that_creates_the_right_record_first_is_not_an_error(self):
        def create_meanwhile(cf):
            cf.add_record(cf.zones['example.com'], 'CNAME', 'race.example.com', TARGET, proxied=True)
        self.cf.after_list = create_meanwhile                 # appears right after ATS looked and found nothing
        self.assertEqual(self.client.ensure('race.example.com'), 'exists')
        self.assertEqual(len(self.cf.named('race.example.com')), 1)

    def test_a_tunnel_config_without_an_id_cannot_point_anywhere(self):
        for text in ('ingress: []\n', 'tunnel: my-named-tunnel\n', 'tunnel: ""\n', '- just\n- a list\n', ':::'):
            Path(self.config).write_text(text)
            with self.assertRaises(ats_dns.DnsError, msg=text):
                ats_dns.Client(TOKEN, self.config).ensure('app.example.com')
        with self.assertRaises(ats_dns.DnsError):
            ats_dns.Client(TOKEN, os.path.join(self.tmp.name, 'absent.yml')).ensure('app.example.com')
        self.assertEqual(self.cf.records, [])

    def test_the_feature_is_off_without_a_valid_token(self):
        for config in (None, {}, {'cloudflare_api_token': ''}, {'cloudflare_api_token': 'short'}, {'cloudflare_api_token': 'has space ' * 5}, {'cloudflare_api_token': 12345}):
            self.assertIsNone(ats_dns.client(config, self.config), config)
        self.assertIsInstance(ats_dns.client({'cloudflare_api_token': TOKEN}, self.config), ats_dns.Client)
        for bad in ('', 'short', 'a b' * 20, None, 5, 'x' * 129, 'tok\nen' * 8):
            with self.assertRaises(ValueError, msg=repr(bad)):
                ats_dns.validate_token(bad)
        self.assertEqual(ats_dns.validate_token('  ' + TOKEN + '\n'), TOKEN)


class DnsHostTests(base.HostAPI):
    """The real headless CLI against a disposable fake host and the fake Cloudflare API."""

    def setUp(self):
        super().setUp()
        self.cf = fake_cloudflare.FakeCloudflare(zones=('example.com',))
        self.addCleanup(self.cf.close)
        patch = mock.patch.dict(os.environ, {'ATS_CLOUDFLARE_API': self.cf.url})
        patch.start()
        self.addCleanup(patch.stop)
        self.tunnel_file = Path(self.env.root) / 'cloudflared.yml'
        self.tunnel_file.write_text('tunnel: %s\ningress:\n  - service: http_status:404\n' % TUNNEL)
        self.zone = self.cf.zones['example.com']

    def enable(self):
        return self.api('cloudflare.dns.set', {'token': TOKEN})

    def hostnames(self):
        import yaml
        return [r.get('hostname') for r in yaml.safe_load(self.tunnel_file.read_text())['ingress'] if r.get('hostname')]

    def requests_after(self, mark):
        return self.cf.requests[mark:]

    # ── token handling ──────────────────────────────────────────────────────
    def test_the_token_is_validated_stored_privately_and_never_shown(self):
        self.assertEqual(self.api('cloudflare.dns.get'), {'configured': False, 'target': None, 'target_error': None})
        saved = self.enable()
        self.assertEqual((saved['configured'], saved['zones']), (True, ['example.com']))
        self.assertEqual(self.api('cloudflare.dns.get')['target'], TARGET)
        self.deploy()
        everything = json.dumps([self.api('cloudflare.dns.get'), self.api('settings.get'), self.api('services.list'), self.api('services.get', {'name': 'demo'}),
                                 self.api('cloudflare.status'), self.api('cloudflare.dns.check'), self.api('cloudflare.sync')])
        self.assertNotIn(TOKEN, everything)
        config = Path(self.env.root) / 'config.yml'
        self.assertIn(TOKEN, config.read_text())
        self.assertEqual(config.stat().st_mode & 0o777, 0o600)
        for path in Path(self.env.root).rglob('*'):                      # no log, audit trail, database or backup holds it
            if path.is_file() and path != config and path.stat().st_size < 5_000_000:
                self.assertNotIn(TOKEN.encode(), path.read_bytes(), str(path))
        self.assertTrue(self.api('cloudflare.status')['dns']['configured'])

    def test_a_token_cloudflare_rejects_or_that_sees_no_zone_is_not_saved(self):
        bad = self.api('cloudflare.dns.set', {'token': 'B' * 40}, ok=False)
        self.assertEqual(bad['code'], 'validation')
        self.assertIn('rejected the API token', bad['error'])
        self.assertNotIn('B' * 40, json.dumps(bad))
        self.cf.zones.clear()
        empty = self.api('cloudflare.dns.set', {'token': TOKEN}, ok=False)
        self.assertIn('cannot see any Cloudflare zone', empty['error'])
        self.api('cloudflare.dns.set', {'token': 'short'}, ok=False)
        self.api('cloudflare.dns.set', {'token': TOKEN, 'extra': 1}, ok=False)
        self.assertFalse(self.api('cloudflare.dns.get')['configured'])

    def test_clearing_the_token_switches_the_feature_off_again(self):
        self.enable()
        self.assertEqual(self.api('cloudflare.dns.clear'), {'configured': False})
        mark = len(self.cf.requests)
        self.deploy()
        self.assertEqual(self.requests_after(mark), [])
        self.assertEqual(self.cf.records, [])

    # ── without a token nothing changes ─────────────────────────────────────
    def test_without_a_token_deploy_and_delete_never_contact_cloudflare(self):
        self.deploy()
        self.assertEqual(self.api('cloudflare.dns.check'), {'configured': False, 'domains': []})
        deleted = self.api('services.delete', {'name': 'demo', 'confirm': 'demo', 'delete_files': True, 'delete_backups': False})
        self.assertEqual(deleted['warnings'], [])
        self.assertEqual(self.cf.requests, [])
        self.assertEqual(self.hostnames(), [])

    # ── deploy and delete ───────────────────────────────────────────────────
    def test_deploy_creates_the_dns_record_and_delete_removes_it(self):
        self.enable()
        self.deploy()
        (record,) = self.cf.named('demo.example.com')
        self.assertEqual((record['type'], record['content'], record['proxied']), ('CNAME', TARGET, True))
        self.assertEqual(self.hostnames(), ['demo.example.com'])
        self.assertEqual(self.api('cloudflare.dns.check')['domains'], [{'name': 'demo', 'domain': 'demo.example.com', 'state': 'ok', 'detail': ''}])
        deleted = self.api('services.delete', {'name': 'demo', 'confirm': 'demo', 'delete_files': True, 'delete_backups': False})
        self.assertEqual(deleted['warnings'], [])
        self.assertEqual(self.cf.records, [])
        self.assertEqual(self.hostnames(), [])

    def test_a_conflicting_record_fails_the_deploy_and_leaves_nothing_behind(self):
        self.enable()
        a_record = self.cf.add_record(self.zone, 'A', 'demo.example.com', '192.0.2.50')
        failed = self.api('services.deploy', dict(name='demo', domain='demo.example.com', repo_url='https://github.com/o/r.git', runtime='node'), ok=False)
        self.assertIn('will not overwrite', failed['error'])
        self.assertEqual(self.cf.records, [a_record])                    # untouched
        self.assertEqual(self.hostnames(), [])                           # the route was rolled back
        self.assertFalse((Path(self.env.storage) / 'api' / 'demo').exists())
        self.assertFalse((self.systemd / 'demo.service').exists())
        self.assertEqual(self.api('services.list')['services'], [])

    def test_a_deploy_that_fails_later_takes_the_record_it_created_back_out(self):
        self.enable()
        with mock.patch.dict(os.environ, {'FAIL_ACTION': 'start'}):
            self.deploy_fail = self.api('services.deploy', dict(name='demo', domain='demo.example.com', repo_url='https://github.com/o/r.git', runtime='node'), ok=False)
        self.assertEqual(self.cf.records, [])
        self.assertEqual(self.hostnames(), [])

    def test_delete_succeeds_with_a_warning_when_cloudflare_cannot_be_reached(self):
        self.enable()
        self.deploy()
        self.cf.fail['GET'] = 500
        deleted = self.api('services.delete', {'name': 'demo', 'confirm': 'demo', 'delete_files': True, 'delete_backups': False})
        self.assertTrue(deleted['deleted'])
        self.assertEqual(self.api('services.list')['services'], [])
        self.assertEqual(self.hostnames(), [])
        self.assertEqual(len(deleted['warnings']), 1)
        self.assertIn('demo.example.com was not removed', deleted['warnings'][0].replace('The DNS record for ', ''))
        self.assertIn('Delete it in the Cloudflare dashboard', deleted['warnings'][0])
        self.assertEqual(len(self.cf.named('demo.example.com')), 1)      # still there, and the operator was told

    def test_delete_keeps_the_address_when_another_program_took_over_the_port(self):
        self.enable()
        self.deploy()
        with socket.create_server(('127.0.0.1', self.api('services.get', {'name': 'demo'})['port'])):      # e.g. it runs in a container of its own now
            deleted = self.api('services.delete', {'name': 'demo', 'confirm': 'demo', 'delete_files': True, 'delete_backups': False})
        self.assertEqual(self.api('services.list')['services'], [])
        self.assertIn('keeps its Cloudflare route', deleted['warnings'][0])
        self.assertEqual((self.hostnames(), len(self.cf.named('demo.example.com'))), (['demo.example.com'], 1))
        self.api('cloudflare.sync')
        self.assertEqual(self.hostnames(), ['demo.example.com'])         # and nothing removes it later

    def test_delete_leaves_a_record_pointing_elsewhere_alone_and_says_so(self):
        self.enable()
        self.deploy()
        record = self.cf.named('demo.example.com')[0]
        record['content'] = 'moved.example.net'                         # the operator re-pointed it by hand
        deleted = self.api('services.delete', {'name': 'demo', 'confirm': 'demo', 'delete_files': True, 'delete_backups': False})
        self.assertEqual(self.cf.named('demo.example.com'), [record])
        self.assertIn('left alone', deleted['warnings'][0])

    def test_a_domain_outside_the_tokens_zones_deploys_and_deletes_without_complaint(self):
        self.enable()
        self.api('settings.set', {'domains': ['example.com', 'example.org'], 'main_domain': 'example.com'})
        self.api('services.deploy', dict(name='away', domain='away.example.org', repo_url='https://github.com/o/r.git', runtime='node'))
        self.assertEqual(self.cf.records, [])
        self.assertEqual(self.api('cloudflare.dns.check')['domains'][0]['state'], 'unmanaged')
        deleted = self.api('services.delete', {'name': 'away', 'confirm': 'away', 'delete_files': True, 'delete_backups': False})
        self.assertEqual(deleted['warnings'], [])

    # ── editing a service ───────────────────────────────────────────────────
    def test_a_port_change_never_touches_dns_even_when_the_token_has_stopped_working(self):
        self.enable()
        self.deploy()
        self.cf.token = 'R' * 40                                         # revoked since: every API call now fails
        mark = len(self.cf.requests)
        with socket.socket() as probe:                                   # any port that is free on this host, not a fixed one
            probe.bind(('0.0.0.0', 0))
            port = probe.getsockname()[1]
        changed = self.api('services.config.set', {'name': 'demo', 'port': port})
        self.assertEqual(changed['port'], port)
        self.assertEqual(self.requests_after(mark), [])

    def test_renaming_a_domain_moves_the_record_only_after_the_change_succeeded(self):
        self.enable()
        self.deploy()
        self.api('services.config.set', {'name': 'demo', 'domain': 'renamed.example.com'})
        self.assertEqual([r['name'] for r in self.cf.records], ['renamed.example.com'])
        self.assertEqual(self.hostnames(), ['renamed.example.com'])

    def test_a_failed_rename_keeps_the_old_domain_fully_working(self):
        self.enable()
        self.deploy()
        blocker = self.cf.add_record(self.zone, 'A', 'new.example.com', '192.0.2.77')
        failed = self.api('services.config.set', {'name': 'demo', 'domain': 'new.example.com'}, ok=False)
        self.assertIn('will not overwrite', failed['error'])
        self.assertEqual(sorted(r['name'] for r in self.cf.records), ['demo.example.com', 'new.example.com'])   # old record NOT deleted
        self.assertIn(blocker, self.cf.records)
        self.assertEqual(self.hostnames(), ['demo.example.com'])
        self.assertEqual(self.api('services.get', {'name': 'demo'})['domain'], 'demo.example.com')

    def test_a_rename_that_fails_after_creating_the_record_removes_that_record(self):
        self.enable()
        self.deploy()
        with mock.patch.dict(os.environ, {'FAIL_ACTION': 'restart'}):
            self.api('services.config.set', {'name': 'demo', 'domain': 'late.example.com', 'workers': 7}, ok=False)
        self.assertEqual([r['name'] for r in self.cf.records], ['demo.example.com'])
        self.assertEqual(self.hostnames(), ['demo.example.com'])

    # ── sync ────────────────────────────────────────────────────────────────
    def test_sync_recreates_missing_records_and_reports_a_conflict_without_stopping(self):
        self.enable()
        self.deploy('demo')
        self.deploy('second')
        self.cf.records[:] = [r for r in self.cf.records if r['name'] != 'demo.example.com']
        second = self.cf.named('second.example.com')[0]
        self.cf.records.remove(second)
        clash = self.cf.add_record(self.zone, 'A', 'second.example.com', '192.0.2.5')
        result = self.api('cloudflare.sync')
        self.assertEqual(result['dns']['created'], ['demo.example.com'])
        self.assertEqual([p['domain'] for p in result['dns']['problems']], ['second.example.com'])
        self.assertIn('will not overwrite', result['dns']['problems'][0]['error'])
        self.assertEqual(self.cf.named('second.example.com'), [clash])
        self.assertEqual(len(self.cf.named('demo.example.com')), 1)

    def test_sync_without_a_token_reports_no_dns_section(self):
        self.deploy()
        self.assertIsNone(self.api('cloudflare.sync')['dns'])
        self.assertEqual(self.cf.requests, [])

    def test_check_reports_each_domains_state(self):
        self.enable()
        self.deploy('demo')
        self.deploy('second')
        self.cf.records[:] = [r for r in self.cf.records if r['name'] != 'second.example.com']
        states = {d['name']: d['state'] for d in self.api('cloudflare.dns.check')['domains']}
        self.assertEqual(states, {'demo': 'ok', 'second': 'missing'})


# The inherited HostAPI tests belong to test_manage_integration; do not run them a second time under this class.
for _name in [n for n in dir(base.HostAPI) if n.startswith('test_')]:
    setattr(DnsHostTests, _name, None)

if __name__ == '__main__':
    unittest.main()
