"""Cloudflare accounts and tunnels (ats_tunnels.py) through the real headless CLI.

Runs against a disposable fake host (fake systemctl, git and cloudflared) and tests/fake_cloudflare.py on 127.0.0.1; the real
Cloudflare API and real tunnels are never touched.
"""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')      # the host's own gh login must not change what these tests see
import base64
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
import ats_dns  # noqa: E402
import fake_cloudflare  # noqa: E402
import test_manage_integration as base  # noqa: E402

TOKEN = fake_cloudflare.TOKEN
OTHER_TOKEN = 'O' * 40
ACCOUNT = 'a' * 32
SECOND = 'b' * 32
LEGACY_TUNNEL = '11111111-2222-3333-4444-555555555555'


class TunnelTests(base.HostAPI):
    def setUp(self):
        super().setUp()
        root = Path(self.env.root)
        self.cf = fake_cloudflare.FakeCloudflare(zones=('example.com', 'other.org'), accounts={ACCOUNT: 'Main', SECOND: 'Second'})
        self.cf.tokens = {TOKEN: [ACCOUNT], OTHER_TOKEN: [SECOND]}
        self.cf.zone_account = {'example.com': ACCOUNT, 'other.org': SECOND}
        self.addCleanup(self.cf.close)
        self.tunnel_dir = root / 'etc-cloudflared'
        self.cloudflared = Path(self.env.bin) / 'cloudflared'
        self.fake('cloudflared', '#!/bin/sh\necho "cloudflared $*" >> "$FAKE_STATE/calls.log"\n'
                                 'if [ -n "$FAKE_CF_INVALID" ]; then echo "error parsing ingress" >&2; exit 1; fi\nexit 0\n')
        # systemctl that also understands enable/disable --now, as the tunnel units are started that way
        self.fake('systemctl', '''#!/bin/sh
echo "systemctl $*" >> "$FAKE_STATE/calls.log"
if [ "$FAIL_ACTION" = "$1" ]; then echo "injected failure" >&2; exit 1; fi
unit="$2"; [ "$2" = "--now" ] && unit="$3"
case "$1" in
stop) echo inactive > "$FAKE_STATE/active_$2";;
start|restart) echo active > "$FAKE_STATE/active_$2";;
enable) if [ "$2" = "--now" ]; then if [ -z "$FAKE_TUNNEL_DEAD" ]; then echo active; else echo failed; fi > "$FAKE_STATE/active_$unit"; fi;;
disable) [ "$2" = "--now" ] && echo inactive > "$FAKE_STATE/active_$unit";;
is-active) if [ -f "$FAKE_STATE/active_$2" ]; then cat "$FAKE_STATE/active_$2"; [ "$(cat "$FAKE_STATE/active_$2")" = active ]; exit $?; else echo active; fi;;
show) echo 0;;
status) echo "Active: active (running)";;
esac
exit 0
''')
        patch = mock.patch.dict(os.environ, {'ATS_CLOUDFLARE_API': self.cf.url, 'ATS_TUNNEL_DIR': str(self.tunnel_dir),
                                             'ATS_CLOUDFLARED_BIN': str(self.cloudflared)})
        patch.start()
        self.addCleanup(patch.stop)
        self.legacy = Path(self.env.cf_config)
        self.legacy.write_text('tunnel: %s\ningress:\n  - service: http_status:404\n' % LEGACY_TUNNEL)
        self.config = root / 'config.yml'

    # ── helpers ─────────────────────────────────────────────────────────────
    def add_account(self, token=TOKEN, **extra):
        return self.api('cloudflare.accounts.add', dict(token=token, **extra))

    def create(self, name='second', account=None, **extra):
        account = account or self.add_account()['id']
        return self.api('tunnels.create', dict(name=name, account=account, **extra))

    def hostnames(self, path):
        return [r.get('hostname') for r in yaml.safe_load(Path(path).read_text())['ingress'] if r.get('hostname')]

    def deploy_on(self, name, tunnel=None, domain=None, ok=True):
        args = dict(name=name, domain=domain or name + '.example.com', repo_url='https://github.com/o/r.git', runtime='node')
        if tunnel:
            args['tunnel'] = tunnel
        return self.api('services.deploy', args, ok=ok)

    def everything_but_config(self):
        return [p for p in Path(self.env.root).rglob('*') if p.is_file() and p != self.config and p.stat().st_size < 5_000_000]

    # ── an existing server keeps working ────────────────────────────────────
    def test_the_existing_tunnel_shows_as_the_default_and_services_use_it(self):
        listed = self.api('tunnels.list')
        self.assertFalse(listed['setup_needed'])
        (t,) = listed['tunnels']
        self.assertEqual((t['id'], t['name'], t['default'], t['created_by_ats'], t['config']), (LEGACY_TUNNEL, 'default', True, False, str(self.legacy)))
        self.assertNotIn('tunnels', yaml.safe_load(self.config.read_text()))       # nothing is written until something changes
        self.deploy_on('demo')
        self.assertEqual(self.hostnames(self.legacy), ['demo.example.com'])
        self.assertEqual(self.api('services.get', {'name': 'demo'})['tunnel'], {'id': LEGACY_TUNNEL, 'name': 'default'})
        self.assertEqual(self.api('tunnels.list')['tunnels'][0]['services'], ['demo'])

    def test_a_server_without_any_tunnel_says_so_and_first_run_setup_creates_one(self):
        self.legacy.unlink()
        listed = self.api('tunnels.list')
        self.assertTrue(listed['setup_needed'])
        self.assertEqual(listed['tunnels'], [])
        made = self.api('tunnels.setup', {'token': TOKEN, 'name': 'home'})
        self.assertTrue(made['default'])
        self.assertTrue(made['created_by_ats'])
        self.assertEqual(made['account']['label'], 'Main')
        self.deploy_on('demo')
        self.assertEqual(self.hostnames(made['config']), ['demo.example.com'])
        (record,) = self.cf.named('demo.example.com')
        self.assertEqual(record['content'], made['id'] + '.cfargotunnel.com')
        self.assertEqual(self.api('tunnels.setup', {'token': TOKEN}, ok=False)['code'], 'conflict')   # only for the first one

    # ── accounts ────────────────────────────────────────────────────────────
    def test_an_account_token_is_checked_stored_privately_and_never_shown(self):
        added = self.add_account(label='Personal')
        self.assertEqual((added['label'], added['account_id'], added['account_name'], added['zones'], added['token_hint']),
                         ('Personal', ACCOUNT, 'Main', ['example.com'], '…' + TOKEN[-4:]))
        outputs = json.dumps([self.api('tunnels.list', {'status': True}), self.api('cloudflare.accounts.list'), self.api('settings.get')])
        self.assertNotIn(TOKEN, outputs)
        self.assertIn(TOKEN, self.config.read_text())
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o600)
        for path in self.everything_but_config():
            self.assertNotIn(TOKEN.encode(), path.read_bytes(), str(path))
        self.assertEqual(self.add_account(label='Renamed')['id'], added['id'])      # the same account again replaces it
        self.assertEqual(len(self.api('cloudflare.accounts.list')['accounts']), 1)

    def test_a_bad_token_or_one_with_several_accounts_needs_fixing_first(self):
        bad = self.api('cloudflare.accounts.add', {'token': 'B' * 40}, ok=False)
        self.assertIn('rejected the API token', bad['error'])
        self.assertIn('Cloudflare Tunnel', bad['error'])
        self.assertNotIn('B' * 40, json.dumps(bad))
        self.cf.add_token('M' * 40, [ACCOUNT, SECOND])
        many = self.api('cloudflare.accounts.add', {'token': 'M' * 40}, ok=False)
        self.assertIn('choose one', many['error'])
        self.assertEqual([x['id'] for x in self.api('cloudflare.accounts.check', {'token': 'M' * 40})['accounts']], [ACCOUNT, SECOND])
        self.assertEqual(self.api('cloudflare.accounts.add', {'token': 'M' * 40, 'account_id': SECOND})['account_id'], SECOND)
        self.assertEqual(self.api('cloudflare.accounts.add', {'token': TOKEN, 'account_id': SECOND}, ok=False)['code'], 'validation')
        self.cf.allow_tunnels = False
        self.assertIn('Cloudflare Tunnel', self.api('cloudflare.accounts.add', {'token': TOKEN}, ok=False)['error'])

    def test_an_account_in_use_is_only_removed_when_forced(self):
        made = self.create()
        account = made['account']['id']
        refused = self.api('cloudflare.accounts.remove', {'id': account}, ok=False)
        self.assertEqual(refused['code'], 'conflict')
        self.assertIn('second', refused['error'])
        removed = self.api('cloudflare.accounts.remove', {'id': account, 'force': True})
        self.assertEqual(removed['tunnels_without_account'], ['second'])
        t = next(x for x in self.api('tunnels.list')['tunnels'] if x['name'] == 'second')
        self.assertIsNone(t['account'])
        self.assertNotIn(TOKEN, self.config.read_text())

    # ── creating, listing and controlling tunnels ───────────────────────────
    def test_creating_a_tunnel_makes_it_in_cloudflare_and_runs_it_here(self):
        made = self.create('web-2')
        (remote,) = self.cf.tunnels.values()
        self.assertEqual((remote['name'], remote['config_src'], remote['account']), ('web-2', 'local', ACCOUNT))
        self.assertEqual(made['id'], remote['id'])
        credentials = self.tunnel_dir / (made['id'] + '.json')
        self.assertEqual(json.loads(credentials.read_text()), {'AccountTag': ACCOUNT, 'TunnelSecret': remote['secret'], 'TunnelID': made['id']})
        self.assertEqual(len(base64.b64decode(remote['secret'])), 32)
        self.assertEqual(credentials.stat().st_mode & 0o777, 0o600)
        config = yaml.safe_load(Path(made['config']).read_text())
        self.assertEqual(config, {'tunnel': made['id'], 'credentials-file': str(credentials), 'ingress': [{'service': 'http_status:404'}]})
        unit = self.systemd / (made['service'] + '.service')
        self.assertEqual(made['service'], 'cloudflared-ats-' + made['id'][:8])
        self.assertIn('ExecStart=%s --no-autoupdate --config %s tunnel run' % (self.cloudflared, made['config']), unit.read_text())
        self.assertIn('Restart=always', unit.read_text())
        self.assertIn('systemctl enable --now ' + made['service'], self.env.calls())
        self.assertIn('ingress validate', self.env.calls())
        self.assertTrue(made['active'])
        self.assertFalse(made['default'])                                     # the old tunnel stays the default
        listed = self.api('tunnels.list', {'status': True})
        self.assertEqual([t['name'] for t in listed['tunnels']], ['default', 'web-2'])
        self.assertEqual(listed['tunnels'][1]['cloud']['status'], 'inactive')
        self.assertEqual(self.api('tunnels.create', {'name': 'web-2', 'account': made['account']['id']}, ok=False)['code'], 'conflict')
        self.assertEqual(self.api('tunnels.create', {'name': 'bad name!', 'account': made['account']['id']}, ok=False)['code'], 'validation')

    def test_any_number_of_tunnels_from_different_accounts(self):
        first = self.add_account()['id']
        second = self.add_account(OTHER_TOKEN)['id']
        for i in range(3):
            self.create('main-%d' % i, first)
        self.create('other', second)
        listed = self.api('tunnels.list')
        self.assertEqual(len(listed['tunnels']), 5)
        self.assertEqual({t['account']['label'] for t in listed['tunnels'] if t['account']}, {'Main', 'Second'})
        self.assertEqual({t['account'] for t in self.cf.tunnels.values()}, {ACCOUNT, SECOND})

    def test_a_failed_creation_leaves_nothing_behind_here_or_in_cloudflare(self):
        account = self.add_account()['id']
        with mock.patch.dict(os.environ, {'FAKE_CF_INVALID': '1'}):
            failed = self.api('tunnels.create', {'name': 'broken', 'account': account}, ok=False)
        self.assertIn('cloudflared rejected', failed['error'])
        self.assertTrue(all(t['deleted'] for t in self.cf.tunnels.values()))
        self.assertEqual(list(self.tunnel_dir.iterdir()) if self.tunnel_dir.exists() else [], [])
        self.assertEqual(len(self.api('tunnels.list')['tunnels']), 1)
        with mock.patch.dict(os.environ, {'FAKE_TUNNEL_DEAD': '1'}):
            self.assertIn('did not start', self.api('tunnels.create', {'name': 'dead', 'account': account}, ok=False)['error'])
        self.assertFalse(list(self.systemd.glob('cloudflared-ats-*')))
        self.cf.fail['POST-tunnel'] = 500
        self.api('tunnels.create', {'name': 'down', 'account': account}, ok=False)
        with mock.patch.dict(os.environ, {'ATS_CLOUDFLARED_BIN': str(Path(self.env.root) / 'missing')}):
            self.assertEqual(self.api('tunnels.create', {'name': 'x', 'account': account}, ok=False)['code'], 'unsupported')

    def test_start_stop_restart_rename_and_default(self):
        made = self.create()
        self.assertFalse(self.api('tunnels.action', {'id': made['id'], 'action': 'stop'})['active'])
        self.assertTrue(self.api('tunnels.action', {'id': made['id'], 'action': 'start'})['active'])
        self.assertTrue(self.api('tunnels.action', {'id': made['id'], 'action': 'restart'})['active'])
        self.assertIn('systemctl restart ' + made['service'], self.env.calls())
        self.api('tunnels.action', {'id': made['id'], 'action': 'reload'}, ok=False)
        renamed = self.api('tunnels.rename', {'id': made['id'], 'name': 'edge'})
        self.assertTrue(renamed['renamed_in_cloudflare'])
        self.assertEqual(self.cf.tunnels[made['id']]['name'], 'edge')
        self.api('tunnels.rename', {'id': made['id'], 'name': 'default'}, ok=False)          # names stay unique
        self.deploy_on('old')                                                                # on the default tunnel
        self.api('tunnels.default', {'id': made['id']})
        settings = yaml.safe_load(self.config.read_text())
        self.assertEqual((settings['cloudflare_config'], settings['cloudflared_service']), (made['config'], made['service']))
        self.deploy_on('new')
        self.assertEqual(self.hostnames(self.legacy), ['old.example.com'])                   # changing the default moves nothing
        self.assertEqual(self.hostnames(made['config']), ['new.example.com'])
        self.assertEqual(self.api('services.get', {'name': 'old'})['tunnel']['name'], 'default')

    # ── deploying to a chosen tunnel ────────────────────────────────────────
    def test_a_deploy_uses_the_tunnel_it_names_with_that_accounts_dns(self):
        made = self.create()
        deployed = self.deploy_on('demo', made['id'])
        self.assertEqual(deployed['tunnel'], made['id'])
        self.assertEqual(self.hostnames(made['config']), ['demo.example.com'])
        self.assertEqual(self.hostnames(self.legacy), [])
        (record,) = self.cf.named('demo.example.com')
        self.assertEqual((record['content'], record['proxied']), (made['id'] + '.cfargotunnel.com', True))
        self.assertIn('systemctl restart ' + made['service'], self.env.calls())
        self.assertEqual(self.api('cloudflare.status', {'tunnel': made['id']})['routes'][0]['owner'], 'demo')
        self.assertEqual(self.api('cloudflare.status')['missing'], [])                        # the default tunnel serves no service
        self.assertEqual(self.api('cloudflare.config.get', {'tunnel': 'second'})['path'], made['config'])
        self.deploy_on('typo', 'nope', ok=False)
        self.assertEqual(self.api('services.delete', {'name': 'demo', 'confirm': 'demo', 'delete_files': True, 'delete_backups': False})['warnings'], [])
        self.assertEqual(self.hostnames(made['config']), [])
        self.assertEqual(self.cf.named('demo.example.com'), [])

    def test_a_domain_outside_the_tunnels_account_deploys_with_a_warning(self):
        made = self.create()
        records = self.events('services.deploy', dict(name='demo', domain='demo.other.org', repo_url='https://github.com/o/r.git', runtime='node', tunnel=made['id']))
        self.assertTrue(records[-1]['ok'], records[-1])
        self.assertTrue(any("not in this tunnel's Cloudflare account" in r.get('m', '') for r in records))
        self.assertEqual(self.cf.records, [])

    def test_a_hostname_another_tunnel_routes_is_refused(self):
        made = self.create()
        self.legacy.write_text('tunnel: %s\ningress:\n  - hostname: taken.example.com\n    service: http://localhost:3000\n  - service: http_status:404\n' % LEGACY_TUNNEL)
        refused = self.deploy_on('taken', made['id'], ok=False)
        self.assertEqual(refused['code'], 'conflict')
        self.assertIn('tunnel default', refused['error'])
        self.assertEqual(self.hostnames(made['config']), [])
        checked = self.api('domains.check', {'domain': 'taken.example.com'})
        self.assertEqual((checked['in_cloudflare'], checked['tunnel']), (True, 'default'))

    def test_a_service_can_move_to_another_tunnel_and_its_dns_record_follows(self):
        made = self.create()
        self.deploy_on('demo', made['id'])
        other = self.create('third', made['account']['id'])
        moved = self.api('services.config.set', {'name': 'demo', 'tunnel': other['id']})
        self.assertEqual(moved['tunnel']['name'], 'third')
        self.assertEqual(self.hostnames(other['config']), ['demo.example.com'])
        self.assertEqual(self.hostnames(made['config']), [])
        (record,) = self.cf.named('demo.example.com')
        self.assertEqual(record['content'], other['id'] + '.cfargotunnel.com')
        self.assertFalse(moved['restarted'])                                      # the app itself is not restarted

    def test_a_failed_move_puts_the_route_and_record_back(self):
        made = self.create()
        self.deploy_on('demo', made['id'])
        other = self.create('third', made['account']['id'])
        with mock.patch.dict(os.environ, {'FAIL_ACTION': 'daemon-reload'}):
            self.api('services.config.set', {'name': 'demo', 'tunnel': other['id']}, ok=False)
        self.assertEqual(self.hostnames(made['config']), ['demo.example.com'])
        self.assertEqual(self.hostnames(other['config']), [])
        (record,) = self.cf.named('demo.example.com')
        self.assertEqual(record['content'], made['id'] + '.cfargotunnel.com')
        self.assertEqual(self.api('services.get', {'name': 'demo'})['tunnel']['name'], 'second')

    def test_a_move_ats_cannot_finish_in_dns_keeps_the_old_route_working(self):
        made = self.create()
        self.deploy_on('demo', made['id'])
        far = self.create('far', self.add_account(OTHER_TOKEN)['id'])                 # another Cloudflare account: cannot hold example.com
        moved = self.api('services.config.set', {'name': 'demo', 'tunnel': far['id']})
        self.assertIn(far['id'] + '.cfargotunnel.com', moved['warnings'][0])
        self.assertEqual(self.hostnames(far['config']), ['demo.example.com'])
        self.assertEqual(self.hostnames(made['config']), ['demo.example.com'])        # its DNS record still arrives here
        port = moved['port'] + 700
        self.api('services.config.set', {'name': 'demo', 'port': port})               # both follow a port change
        for path in (made['config'], far['config']):
            self.assertIn('http://localhost:%d' % port, Path(path).read_text())
        self.api('services.delete', {'name': 'demo', 'confirm': 'demo', 'delete_files': True, 'delete_backups': False})
        self.assertEqual(self.hostnames(made['config']) + self.hostnames(far['config']), [])

    def test_settings_that_do_not_touch_routes_never_restart_a_tunnel(self):
        made = self.create()
        self.deploy_on('demo', made['id'])
        before = self.env.calls().count('restart ' + made['service'])
        with mock.patch.dict(os.environ, {'FAIL_ACTION': 'daemon-reload'}):
            self.api('services.config.set', {'name': 'demo', 'workers': 3}, ok=False)
        self.legacy.unlink()                                                           # an unrelated tunnel's file is gone
        self.api('services.config.set', {'name': 'demo', 'workers': 3})
        self.assertEqual(self.env.calls().count('restart ' + made['service']), before)

    def test_a_failed_change_keeps_the_config_files_mode(self):
        made = self.create()
        self.deploy_on('demo', made['id'])
        os.chmod(made['config'], 0o644)
        with mock.patch.dict(os.environ, {'FAIL_ACTION': 'daemon-reload'}):
            self.api('services.config.set', {'name': 'demo', 'domain': 'new.example.com'}, ok=False)
        self.assertEqual(self.hostnames(made['config']), ['demo.example.com'])
        self.assertEqual(os.stat(made['config']).st_mode & 0o777, 0o644)

    def test_a_token_that_cannot_list_accounts_is_still_usable(self):
        self.cf.allow_accounts = False
        self.assertEqual(self.add_account()['account_id'], ACCOUNT)                    # its domains name the account
        self.cf.zone_account = {}
        self.assertIn('account ID', self.api('cloudflare.accounts.add', {'token': OTHER_TOKEN}, ok=False)['error'])
        self.assertEqual(self.add_account(OTHER_TOKEN, account_id=SECOND)['account_id'], SECOND)
        self.assertEqual(self.api('cloudflare.accounts.add', {'token': OTHER_TOKEN, 'account_id': ACCOUNT}, ok=False)['ok'], False)

    def test_the_monitor_is_told_when_the_account_id_is_needed(self):
        # The code has to survive the headless command line, or the Monitor shows an error instead of asking for the ID.
        self.cf.allow_accounts, self.cf.zone_account = False, {}
        asked = self.api('cloudflare.accounts.check', {'token': TOKEN}, ok=False)
        self.assertEqual(asked['code'], 'denied')
        self.assertIn('give the account ID', asked['error'])
        self.cf.refuse_accounts = True                                                 # refused outright, and no domain to go by
        self.assertEqual(self.api('cloudflare.accounts.check', {'token': TOKEN}, ok=False)['code'], 'denied')
        self.cf.allow_read = False                                                     # a token for tunnels only
        self.assertEqual(self.api('cloudflare.accounts.check', {'token': TOKEN}, ok=False)['code'], 'denied')
        self.assertEqual(self.api('cloudflare.accounts.check', {'token': TOKEN, 'account_id': ACCOUNT})['accounts'], [{'id': ACCOUNT, 'name': ''}])
        self.assertEqual(self.add_account(account_id=ACCOUNT)['account_id'], ACCOUNT)
        wrong = self.api('cloudflare.accounts.check', {'token': 'W' * 40}, ok=False)    # a wrong token is an error, not a question
        self.assertEqual(wrong['code'], 'failed')
        self.assertNotIn('account ID', wrong['error'])

    def test_a_token_for_tunnels_only_still_deploys(self):
        self.cf.allow_read = False
        account = self.add_account(account_id=ACCOUNT)
        self.assertIn('will not create DNS records', account['warnings'][0])
        made = self.create(account=account['id'])
        self.deploy_on('demo', made['id'])                                             # as the warning said: no record, but it deploys
        self.assertEqual(self.hostnames(made['config']), ['demo.example.com'])
        self.assertEqual(self.cf.named('demo.example.com'), [])

    def test_a_long_account_name_needs_no_label(self):
        self.cf.accounts[ACCOUNT] = 'A very long account name in Cloudflare that goes on and on for more than sixty'
        self.assertEqual(self.add_account()['label'], self.cf.accounts[ACCOUNT][:60].strip())

    def test_an_existing_tunnel_can_be_given_its_account(self):
        account = self.add_account()['id']
        refused = self.api('tunnels.account', {'id': LEGACY_TUNNEL, 'account': account}, ok=False)
        self.assertIn('not found in Main', refused['error'])                          # it is not in that account
        self.cf.tunnels[LEGACY_TUNNEL] = {'id': LEGACY_TUNNEL, 'name': 'home', 'account': ACCOUNT, 'deleted': False, 'connections': [], 'status': 'healthy'}
        linked = self.api('tunnels.account', {'id': LEGACY_TUNNEL, 'account': account})
        self.assertEqual((linked['account']['label'], linked['cloud']['status'], linked['created_by_ats']), ('Main', 'healthy', False))
        self.deploy_on('demo')                                                         # its records are now made with that account's token
        self.assertEqual(self.cf.named('demo.example.com')[0]['content'], LEGACY_TUNNEL + '.cfargotunnel.com')
        self.assertIsNone(self.api('tunnels.account', {'id': LEGACY_TUNNEL, 'account': None})['account'])
        self.cf.tunnels[LEGACY_TUNNEL]['deleted'] = True
        self.assertIn('deleted there', self.api('tunnels.account', {'id': LEGACY_TUNNEL, 'account': account}, ok=False)['error'])
        made = self.create(account=account)
        self.assertEqual(self.api('tunnels.account', {'id': made['id'], 'account': None}, ok=False)['code'], 'conflict')

    def test_a_deploy_without_any_tunnel_stops_before_doing_any_work(self):
        self.legacy.unlink()
        refused = self.deploy_on('demo', ok=False)
        self.assertEqual(refused['code'], 'conflict')
        self.assertIn('no Cloudflare tunnel yet', refused['error'])
        self.assertNotIn('git clone', (Path(self.env.state) / 'calls.log').read_text() if (Path(self.env.state) / 'calls.log').exists() else '')

    def test_a_service_can_leave_a_tunnel_that_no_longer_works(self):
        made = self.create()
        self.deploy_on('demo', made['id'])
        other = self.create('third', made['account']['id'])
        self.api('tunnels.action', {'id': made['id'], 'action': 'stop'})
        log = Path(self.env.state) / 'calls.log'
        before = len(log.read_text())
        self.api('services.config.set', {'name': 'demo', 'tunnel': other['id']})
        self.assertEqual(self.hostnames(made['config']), [])
        self.assertNotIn('restart ' + made['service'], log.read_text()[before:])       # a stopped tunnel is not started again
        third = self.create('fourth', made['account']['id'])
        Path(other['config']).unlink()                                                 # its file is gone altogether
        moved = self.api('services.config.set', {'name': 'demo', 'tunnel': third['id']})
        self.assertEqual(moved['tunnel']['name'], 'fourth')
        self.assertEqual(self.hostnames(third['config']), ['demo.example.com'])

    def test_a_tunnel_configured_by_name_is_identified_by_its_credentials(self):
        self.legacy.write_text('tunnel: home\ncredentials-file: /etc/cloudflared/%s.json\ningress:\n  - service: http_status:404\n' % LEGACY_TUNNEL)
        self.assertEqual(self.api('tunnels.list')['tunnels'][0]['id'], LEGACY_TUNNEL)
        self.assertEqual(ats_dns.Client(TOKEN, str(self.legacy)).target(), LEGACY_TUNNEL + '.cfargotunnel.com')

    def test_dns_is_checked_with_the_tunnel_that_serves_each_service(self):
        made = self.create()
        self.deploy_on('demo', made['id'])
        far = self.create('far', self.add_account(OTHER_TOKEN)['id'])
        self.deploy_on('shop', far['id'], 'shop.other.org')
        states = {d['name']: d['state'] for d in self.api('cloudflare.dns.check')['domains']}
        self.assertEqual(states, {'demo': 'ok', 'shop': 'ok'})

    def test_sync_restarts_a_tunnel_once_however_many_routes_it_adds(self):
        made = self.create()
        for name in ('one', 'two', 'three'):
            self.deploy_on(name, made['id'])
        config = Path(made['config'])
        config.write_text('tunnel: %s\ningress:\n  - service: http_status:404\n' % made['id'])
        before = self.env.calls().count('systemctl restart ' + made['service'])
        self.assertEqual(sorted(self.api('cloudflare.sync', {'tunnel': made['id']})['added']), ['one.example.com', 'three.example.com', 'two.example.com'])
        self.assertEqual(self.env.calls().count('systemctl restart ' + made['service']), before + 1)
        self.assertEqual(sorted(self.hostnames(made['config'])), ['one.example.com', 'three.example.com', 'two.example.com'])

    # ── deleting ────────────────────────────────────────────────────────────
    def test_a_tunnel_with_services_or_the_default_one_is_not_deleted(self):
        made = self.create()
        self.deploy_on('demo', made['id'])
        refused = self.api('tunnels.delete', {'id': made['id'], 'confirm': 'second'}, ok=False)
        self.assertEqual(refused['code'], 'conflict')
        self.assertIn('demo', refused['error'])
        self.assertEqual(self.api('tunnels.delete', {'id': LEGACY_TUNNEL, 'confirm': 'default'}, ok=False)['code'], 'conflict')
        self.assertEqual(self.api('tunnels.delete', {'id': made['id'], 'confirm': 'wrong'}, ok=False)['code'], 'validation')

    def test_deleting_a_created_tunnel_removes_it_everywhere(self):
        made = self.create()
        self.deploy_on('demo', made['id'])
        self.api('services.delete', {'name': 'demo', 'confirm': 'demo', 'delete_files': True, 'delete_backups': False})
        Path(made['config']).write_text(Path(made['config']).read_text().replace(
            'ingress:\n', 'ingress:\n- hostname: hand.example.com\n  service: http://localhost:4000\n'))
        self.cf.add_record(self.cf.zones['example.com'], 'CNAME', 'hand.example.com', made['id'] + '.cfargotunnel.com', proxied=True)
        self.cf.tunnels[made['id']]['connections'] = [{'colo_name': 'MAA'}]
        deleted = self.api('tunnels.delete', {'id': made['id'], 'confirm': 'second'})
        self.assertEqual(deleted['warnings'], [])
        self.assertTrue(self.cf.tunnels[made['id']]['deleted'])
        self.assertEqual(self.cf.records, [])
        self.assertFalse(Path(made['config']).exists())
        self.assertFalse((self.tunnel_dir / (made['id'] + '.json')).exists())
        self.assertFalse((self.systemd / (made['service'] + '.service')).exists())
        self.assertIn('systemctl disable --now ' + made['service'], self.env.calls())
        self.assertEqual([t['name'] for t in self.api('tunnels.list')['tunnels']], ['default'])

    def test_deleting_a_tunnel_ats_did_not_create_only_forgets_it(self):
        made = self.create(default=True)
        self.assertTrue(made['default'])
        result = self.api('tunnels.delete', {'id': LEGACY_TUNNEL, 'confirm': 'default'})
        self.assertIn('only removed from this list', result['warnings'][0])
        self.assertTrue(self.legacy.exists())
        self.assertNotIn('disable --now cloudflared ', self.env.calls() + ' ')
        adopted = self.api('tunnels.adopt', {'config': str(self.legacy), 'service': 'cloudflared.service', 'name': 'home'})
        self.assertEqual((adopted['id'], adopted['service'], adopted['created_by_ats']), (LEGACY_TUNNEL, 'cloudflared', False))
        self.assertEqual(self.api('tunnels.adopt', {'config': str(self.legacy), 'service': 'cloudflared'}, ok=False)['code'], 'conflict')
        self.api('tunnels.adopt', {'config': str(Path(self.env.root) / 'nothing.yml'), 'service': 'cloudflared'}, ok=False)

    # ── interactive first run ───────────────────────────────────────────────
    def test_the_command_line_offers_to_install_cloudflared_and_asks_for_a_missing_account_id(self):
        import ats_manage_runtime
        import ats_tunnels
        installed = []
        with mock.patch.object(ats_tunnels, 'cloudflared_binary', lambda: '/x' if installed else None), \
                mock.patch.object(ats_manage_runtime, 'install_dependency', lambda a, args: installed.append(args['name'])):
            self.assertFalse(ats_tunnels.ensure_cloudflared(self.a, lambda q: 'n', lambda *a: None))
            self.assertTrue(ats_tunnels.ensure_cloudflared(self.a, lambda q: '', lambda *a: None))
        self.assertEqual(installed, ['cloudflared'])
        self.cf.allow_accounts, self.cf.zone_account = False, {}
        with mock.patch('getpass.getpass', lambda q: TOKEN), mock.patch.object(ats_dns, 'API', self.cf.url):
            self.assertEqual(ats_tunnels.ask_token(lambda q: ACCOUNT, lambda *a: None), (TOKEN, [{'id': ACCOUNT, 'name': ''}]))

    def test_the_interactive_first_run_asks_once_when_there_is_no_tunnel(self):
        import ats_tunnels
        said = []
        self.assertIsNone(ats_tunnels.first_run_prompt(self.a, ask=lambda q: self.fail('asked'), say=said.append))   # a tunnel exists
        self.legacy.unlink()
        self.assertIsNone(ats_tunnels.first_run_prompt(self.a, ask=lambda q: '3', say=said.append))
        self.assertTrue(yaml.safe_load(self.config.read_text())['tunnel_setup_later'])
        self.assertIsNone(ats_tunnels.first_run_prompt(self.a, ask=lambda q: self.fail('asked again'), say=said.append))
        cfg = yaml.safe_load(self.config.read_text())
        cfg.pop('tunnel_setup_later')
        self.config.write_text(yaml.safe_dump(cfg))
        self.legacy.write_text('tunnel: %s\ningress:\n  - service: http_status:404\n' % LEGACY_TUNNEL)
        moved = Path(self.env.root) / 'elsewhere.yml'
        self.legacy.rename(moved)
        answers = iter(['2', str(moved), 'cloudflared'])
        made = ats_tunnels.first_run_prompt(self.a, ask=lambda q: next(answers), say=said.append)
        self.assertEqual((made['name'], made['config']), ('default', str(moved)))


if __name__ == '__main__':
    unittest.main()
