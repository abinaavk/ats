"""Load balancing (ats_balance.py): the decision rules, the code scan, and two disposable servers sharing one tunnel through the
real headless CLI, tests/fake_cloudflare.py and small HTTP apps on 127.0.0.1. No real server, tunnel or Cloudflare is touched."""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')
import http.server
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
import ats_balance as balance  # noqa: E402
import test_tunnels as tunnels  # noqa: E402

A, B, C = 'a' * 40, 'b' * 40, 'c' * 40


class DecideTests(unittest.TestCase):
    def run_checks(self, outcomes, peers=1, start=None, step=5):
        rec, now = dict(balance.fresh('t', 'owner', True), **(start or {})), 1_000_000.0
        history = []
        for outcome in outcomes:
            now += step
            if peers is not None:
                rec['peers'] = {'healthy': peers, 'at': now}
            rec = balance.decide(rec, outcome, now)
            history.append((rec['held'], rec['reason']))
        return rec, history

    def test_a_copy_whose_app_is_down_leaves_after_two_checks_even_when_nothing_is_known_about_the_others(self):
        rec, history = self.run_checks(['ok', 'hard', 'hard'], peers=None)
        self.assertEqual(history, [(False, ''), (False, ''), (True, 'down')])

    def test_one_failed_check_changes_nothing(self):
        self.assertFalse(self.run_checks(['ok', 'hard', 'ok', 'soft', 'soft', 'soft', 'ok'])[0]['held'])

    def test_a_slow_copy_leaves_only_while_another_one_is_healthy(self):
        self.assertTrue(self.run_checks(['soft'] * 4, peers=1)[0]['held'])
        self.assertFalse(self.run_checks(['soft'] * 20, peers=0)[0]['held'])
        self.assertFalse(self.run_checks(['soft'] * 20, peers=None)[0]['held'])

    def test_a_slow_copy_returns_when_the_others_fail_too(self):
        rec, _ = self.run_checks(['soft'] * 4, peers=1)
        rec['peers'] = {'healthy': 0, 'at': 2_000_000.0}
        self.assertFalse(balance.decide(rec, 'soft', 2_000_000.0)['held'])

    def test_word_about_the_others_goes_stale(self):
        rec = dict(balance.fresh('t', 'owner', True), peers={'healthy': 1, 'at': 1000.0}, soft=10)
        self.assertFalse(balance.decide(rec, 'soft', 1000.0 + balance.PEERS_FRESH + 1)['held'])

    def test_it_returns_after_two_good_checks_and_a_flapping_copy_waits_longer(self):
        _, history = self.run_checks(['hard', 'hard', 'ok', 'ok'])
        self.assertEqual([h for h, _ in history], [False, True, True, False])
        _, history = self.run_checks((['hard'] * 2 + ['ok'] * 2) * 2)
        self.assertTrue(history[-1][0])                                  # the second time two are not enough
        self.assertFalse(self.run_checks(['hard'] * 2 + ['ok'] * 2 + ['hard'] * 2 + ['ok'] * 4)[0]['held'])

    def test_a_paused_or_unopened_copy_never_returns_by_itself(self):
        self.assertTrue(self.run_checks(['ok'] * 50, start={'paused': True, 'held': True})[0]['held'])
        self.assertTrue(self.run_checks(['ok'] * 50, start={'open': False, 'held': True})[0]['held'])

    def test_the_checks_leave_a_copy_alone_while_it_is_updated(self):
        rec, _ = self.run_checks(['ok'] * 5, start={'held': True, 'reason': 'updating', 'busy': 1_000_020.0})
        self.assertFalse(rec['held'])                                    # and take over again once the time is up
        rec, history = self.run_checks(['ok'] * 3, start={'held': True, 'reason': 'updating', 'busy': 1_000_020.0})
        self.assertEqual({h for h, _ in history}, {True})


class ScanTests(unittest.TestCase):
    def tree(self, files):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(__import__('shutil').rmtree, root)
        for name, text in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        return str(root)

    def kinds(self, files, **kw):
        found = balance.scan(self.tree(files), **kw)
        return found['verdict'], {r['kind'] for r in found['reasons']}

    def test_a_site_that_keeps_nothing_is_ready(self):
        self.assertEqual(self.kinds({'app.py': "from flask import Flask\napp = Flask(__name__)\n"}), ('ready', set()))

    def test_sqlite_and_uploads_are_data_and_say_where(self):
        found = balance.scan(self.tree({'app.py': "x=1\n", 'store/db.py': "import sqlite3\ndb = sqlite3.connect(path)\n",
                                        'up.js': "fs.writeFileSync(p, d)\n"}))
        self.assertEqual(found['verdict'], 'data')
        self.assertEqual([r['source'] for r in found['reasons']], ['store/db.py:2', 'up.js:1'])

    def test_tests_tools_and_installers_do_not_count(self):
        self.assertEqual(self.kinds({'app.py': 'x=1\n', 'tests/test_a.py': 'sqlite3.connect(x)', 'scripts/x.py': 'sqlite3.connect(x)',
                                     'install.sh': 'sqlite3 x.db', 'vite.config.js': 'writeFileSync(a,b)'})[0], 'ready')

    def test_a_database_on_another_host_named_in_the_settings_is_not_local(self):
        files = {'app.py': "uri = os.environ.get('DATABASE_URL', 'sqlite:///x.db')\n"}
        self.assertEqual(self.kinds(files)[0], 'data')
        self.assertEqual(self.kinds(files, env={'DATABASE_URL': 'postgres://u:p@db.example.com/x'})[0], 'ready')
        self.assertEqual(self.kinds(files, env={'DATABASE_URL': 'postgres://u:p@localhost/x'})[0], 'data')

    def test_live_connections_background_jobs_and_random_keys_need_care(self):
        self.assertEqual(self.kinds({'app.py': "app.secret_key = os.urandom(24)\nsio = SocketIO(app)\nthreading.Thread(target=poll_loop).start()\n"}),
                         ('care', {'live', 'key', 'jobs'}))

    def test_files_in_the_database_folder_are_data_whatever_the_code_says(self):
        folder = self.tree({'notes.db': 'x' * 5000})
        self.assertEqual(self.kinds({'app.py': 'x=1\n'}, database=folder), ('data', {'folder'}))

    def test_code_it_cannot_read_is_never_called_ready(self):
        self.assertEqual(self.kinds({'main.go': 'package main', 'Dockerfile': 'FROM scratch'}), ('care', {'unread'}))


GIT = '''#!/usr/bin/env python3
import os,sys
from pathlib import Path
args=sys.argv[1:];state=Path(os.environ['FAKE_STATE'])
with open(state/'calls.log','a') as f:f.write('git '+' '.join(args)+'\\n')
remote=Path(os.environ['FAKE_REMOTE']);head=Path('.fake-head')
if args[0]=='clone':
 p=Path(args[-1]);p.mkdir(exist_ok=True);(p/'package.json').write_text('{}');(p/'app.js').write_text('x');(p/'.fake-head').write_text(remote.read_text())
elif args[0]=='rev-parse':print(head.read_text())
elif args[0]=='pull':head.write_text(remote.read_text());print('Updating')
elif args[0]=='checkout' and '--detach' in args:head.write_text(args[args.index('--detach')+1])
elif args[0]=='branch':print('main')
elif args[0]=='rev-list':print('0 0')
'''
SYSTEMCTL = '''#!/bin/sh
echo "systemctl $*" >> "$FAKE_STATE/calls.log"
if [ "$FAIL_ACTION" = "$1" ] && [ "$2" = demo ]; then echo "injected failure" >&2; exit 1; fi
unit="$2"; [ "$2" = "--now" ] && unit="$3"
case "$1" in
stop) echo inactive > "$FAKE_STATE/active_$2";;
start|restart) if [ -n "$FAKE_TUNNEL_DEAD" ]; then echo failed; else echo active; fi > "$FAKE_STATE/active_$2";;
enable) [ "$2" = "--now" ] && echo active > "$FAKE_STATE/active_$unit";;
disable) [ "$2" = "--now" ] && echo inactive > "$FAKE_STATE/active_$unit";;
is-active) s=inactive; [ -f "$FAKE_STATE/active_$2" ] && s=$(cat "$FAKE_STATE/active_$2"); echo $s; [ $s = active ]; exit $?;;
show) echo 0;;
esac
exit 0
'''


class Site:
    """The app on one server: answers with `status`, or refuses connections while stopped."""
    def __init__(self):
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            self.port = sock.getsockname()[1]
        self.status, self.server = 200, None

    def start(self):
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(outer.status)
                self.end_headers()

            def log_message(self, *a):
                pass
        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', self.port), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self):
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.server = None


class Host(tunnels.TunnelTests):
    """One disposable ATS server with its own environment, so a test can run two of them."""
    def boot(self, case, remote):
        self.setUp()
        case.addCleanup(self.env.close)       # tearDown below only steps out of this host; this gives the process its own PATH back
        case.addCleanup(self.doCleanups)
        self.fake('git', GIT)
        self.fake('systemctl', SYSTEMCTL)
        self.site = Site()
        case.addCleanup(self.site.stop)
        self.environ = dict(os.environ, FAKE_REMOTE=str(remote))
        self.tearDown()                       # os.environ is this host's only while one of its commands runs
        return self

    def tearDown(self):
        self.envvar.stop()

    def there(self):
        return mock.patch.dict(os.environ, self.environ, clear=True)

    def api(self, op, args=None, ok=True):
        with self.there():
            return super().api(op, args, ok)

    def deploy_demo(self, **extra):
        return self.deploy_as('demo', 'demo.example.com', **extra)

    def deploy_as(self, name, domain, **extra):
        self.site.stop()
        made = self.api('services.deploy', dict(name=name, domain=domain, repo_url='https://github.com/o/r.git', runtime='node', port=self.site.port, **extra))
        self.site.start()
        return made

    def tick(self, times=1, between=''):
        """`between`: what another process does after a check has decided and before it acts."""
        fixture = Path(self.env.root) / 'fixture.py'
        code = ('import sys,json,importlib.util\nsys.path.insert(0,%r)\nspec=importlib.util.spec_from_file_location("ats_t",%r)\n'
                'm=importlib.util.module_from_spec(spec);sys.modules["ats_t"]=m;spec.loader.exec_module(m)\nimport ats_balance\n'
                'act=ats_balance.apply\ndef late(*args):\n ats_balance.apply=act;%s;return act(*args)\nats_balance.apply=late\n'
                'out=[x for _ in range(%d) for x in ats_balance.tick(m)]\nsys.stderr.write("\\nMOVED"+json.dumps(out))' % (str(HERE.parent), str(fixture), between or 'pass', times))
        with self.there():
            r = subprocess.run([sys.executable, '-c', code], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        return [tuple(x) for x in json.loads(r.stderr.rsplit('MOVED', 1)[1])]

    def running(self, unit):
        path = Path(self.environ['FAKE_STATE']) / ('active_' + unit)
        return path.exists() and path.read_text().strip() == 'active'

    def copy(self):
        return self.api('balance.status')['copies'][0]


for _name in [n for n in dir(tunnels.TunnelTests) if n.startswith('test_')]:
    setattr(Host, _name, None)                # only its fixtures are wanted here


class TwoServerTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.remote = Path(folder.name) / 'head'
        self.remote.write_text(A)
        self.main = Host().boot(self, self.remote)
        self.other = Host().boot(self, self.remote)
        self.cf = self.main.cf
        self.main.api('cloudflare.accounts.add', {'token': tunnels.TOKEN})

    def balanced(self):
        self.main.deploy_demo()
        started = self.main.api('balance.start', {'name': 'demo'})
        given = self.main.api('balance.credentials', {'name': 'demo'})
        self.other.api('balance.join', {k: given[k] for k in ('name', 'domain', 'tunnel', 'credentials')})
        self.other.deploy_demo(tunnel=given['tunnel'])
        self.other.api('balance.open', {'name': 'demo'})
        return started, given

    def test_a_site_moves_to_its_own_tunnel_and_a_second_server_serves_it_too(self):
        started, given = self.balanced()
        self.assertTrue(started['created'] and started['in_rotation'])
        (record,) = self.cf.named('demo.example.com')
        self.assertEqual(record['content'], started['tunnel'] + '.cfargotunnel.com')
        self.assertEqual(self.main.hostnames(self.main.legacy), [])                     # it left the server's ordinary tunnel
        for host in (self.main, self.other):
            copy = host.copy()
            self.assertEqual((copy['in_rotation'], copy['healthy'], copy['commit'], copy['tunnel']), (True, True, A, started['tunnel']))
            config = yaml.safe_load(next(host.tunnel_dir.glob('ats-*.yml')).read_text())
            self.assertEqual(config['ingress'][0], {'hostname': 'demo.example.com', 'service': 'http://localhost:%d' % host.site.port})
            self.assertTrue(host.running(copy['unit']))
        self.assertEqual(self.main.copy()['env'], self.other.copy()['env'])
        self.assertEqual(self.main.api('balance.start', {'name': 'demo'})['created'], False)      # again changes nothing

    def test_a_site_that_gets_a_tunnel_of_its_own_again_leaves_no_empty_one_behind(self):
        # Moving a site there and back, or making a live copy after a move, left one more cloudflared running on the server each time.
        self.main.deploy_demo()
        tunnels_here = lambda: {t['id'] for t in self.main.api('tunnels.list')['tunnels']}
        before = tunnels_here()
        first = self.main.api('balance.start', {'name': 'demo'})['tunnel']
        self.main.api('balance.stop', {'name': 'demo'})
        second = self.main.api('balance.start', {'name': 'demo'})['tunnel']
        self.assertEqual(tunnels_here() - before, {second})
        self.assertNotIn(first, [t['id'] for t in self.cf.tunnels.values() if not t['deleted']])
        self.assertEqual(self.cf.named('demo.example.com')[0]['content'], second + '.cfargotunnel.com')
        # One that serves something else too stays.
        self.main.api('balance.stop', {'name': 'demo'})
        path = next(self.main.tunnel_dir.glob('ats-%s*.yml' % second[:8]))
        config = yaml.safe_load(path.read_text())
        config['ingress'].insert(0, {'hostname': 'other.example.com', 'service': 'http://localhost:9'})
        path.write_text(yaml.safe_dump(config))
        third = self.main.api('balance.start', {'name': 'demo'})['tunnel']
        self.assertEqual(tunnels_here() - before, {second, third})

    def test_credentials_stay_in_one_private_file_per_server_and_out_of_every_answer_and_log(self):
        _, given = self.balanced()
        secret = given['credentials']['TunnelSecret']
        for host in (self.main, self.other):
            keepers = [p for p in Path(host.env.root).rglob('*') if p.is_file() and secret.encode() in p.read_bytes()]
            self.assertEqual([p.name for p in keepers], [given['tunnel'] + '.json'])
            self.assertEqual(keepers[0].stat().st_mode & 0o777, 0o600)
            self.assertNotIn(secret, json.dumps([host.api('balance.status'), host.api('tunnels.list'), host.api('services.get', {'name': 'demo'})]))
        self.assertNotIn('token', json.dumps(self.other.api('tunnels.list')['tunnels']).lower())

    def test_a_copy_whose_app_dies_leaves_and_comes_back_while_the_other_keeps_serving(self):
        self.balanced()
        unit = self.other.copy()['unit']
        self.other.site.stop()
        self.assertEqual(self.other.tick(), [])
        self.assertEqual(self.other.tick(), [('demo', 'out', 'down')])
        self.assertFalse(self.other.running(unit))
        copy = self.other.copy()
        self.assertEqual((copy['in_rotation'], copy['healthy'], copy['reason']), (False, False, balance.WHY['down']))
        self.assertEqual(self.main.tick(3), [])
        self.assertTrue(self.main.copy()['in_rotation'])
        self.other.site.start()
        self.assertEqual(self.other.tick(2), [('demo', 'in', '')])
        self.assertTrue(self.other.running(unit))
        self.assertIn('systemctl enable ' + unit, (Path(self.other.environ['FAKE_STATE']) / 'calls.log').read_text())

    def test_errors_take_a_copy_out_only_when_the_monitor_says_another_is_healthy(self):
        self.balanced()
        self.other.site.status = 503
        self.assertEqual(self.other.tick(5), [])
        self.other.api('balance.status', {'peers': {'demo': 1}})
        self.assertEqual(self.other.tick(), [('demo', 'out', 'slow')])
        self.other.api('balance.status', {'peers': {'demo': 0}})
        self.assertEqual(self.other.tick(), [('demo', 'in', '')])

    def test_taking_a_server_out_by_hand_lasts_until_it_is_put_back(self):
        self.balanced()
        unit = self.other.copy()['unit']
        self.assertFalse(self.other.api('balance.pause', {'name': 'demo'})['in_rotation'])
        self.assertEqual(self.other.tick(5), [])
        self.other.api('services.config.set', {'name': 'demo', 'port': self.other.site.port})
        self.other.api('cloudflare.restart', {'tunnel': self.other.copy()['tunnel']})
        self.assertFalse(self.other.running(unit))                                # nothing else starts its connector meanwhile
        self.assertTrue(self.other.api('balance.resume', {'name': 'demo'})['in_rotation'])
        self.assertTrue(self.other.running(unit))

    def test_a_check_from_before_never_undoes_what_was_just_decided(self):
        self.balanced()
        unit = self.other.copy()['unit']
        self.other.api('balance.pause', {'name': 'demo'})
        self.other.tick(between='ats_balance.pause(m, {"name": "demo"}, False)')
        self.assertTrue(self.other.copy()['in_rotation'])
        self.assertTrue(self.other.running(unit))                                 # it saw the pause, and was late
        self.other.tick(between='ats_balance.pause(m, {"name": "demo"})')
        self.assertFalse(self.other.copy()['in_rotation'])
        self.assertFalse(self.other.running(unit))

    def test_an_update_steps_aside_first_when_the_other_copy_is_healthy(self):
        self.balanced()
        unit, log = self.main.copy()['unit'], Path(self.main.environ['FAKE_STATE']) / 'calls.log'
        self.main.api('balance.status', {'peers': {'demo': 1}})
        self.remote.write_text(B)
        start = len(log.read_text())
        self.main.api('services.action', {'name': 'demo', 'action': 'update'})
        calls = log.read_text()[start:]
        self.assertLess(calls.index('systemctl stop ' + unit), calls.index('systemctl restart demo'))
        self.assertLess(calls.index('systemctl restart demo'), calls.index('systemctl start ' + unit))
        self.assertTrue(self.main.copy()['in_rotation'])
        self.main.api('balance.status', {'peers': {'demo': 0}})
        start = len(log.read_text())
        self.main.api('services.action', {'name': 'demo', 'action': 'restart'})
        self.assertNotIn('systemctl stop ' + unit, log.read_text()[start:])        # alone, it stays while it restarts

    def test_a_copy_follows_the_main_server_to_an_exact_commit_forwards_and_back(self):
        self.balanced()
        self.assertFalse(self.other.api('balance.sync', {'name': 'demo', 'commit': A})['updated'])
        for commit in (B, A):
            self.assertTrue(self.other.api('balance.sync', {'name': 'demo', 'commit': commit})['updated'])
            self.assertEqual(self.other.copy()['commit'], commit)
            self.assertTrue(self.other.copy()['in_rotation'])
        self.assertEqual(self.other.api('balance.sync', {'name': 'demo', 'commit': 'main; rm'}, ok=False)['code'], 'validation')

    def test_removing_a_server_changes_the_secret_and_leaves_nothing_behind(self):
        started, given = self.balanced()
        self.assertEqual(self.other.api('balance.leave', {'name': 'demo'}, ok=False)['code'], 'conflict')      # its copy goes first
        before = [r for r in self.cf.records]
        self.other.api('balance.pause', {'name': 'demo'})
        self.other.api('services.delete', {'name': 'demo', 'confirm': 'demo'})
        self.assertTrue(self.other.api('balance.leave', {'name': 'demo'})['left'])
        self.assertEqual(self.cf.records, before)                                 # the main server's DNS record is untouched
        self.assertEqual(self.other.api('balance.status')['copies'], [])
        self.assertEqual([p.name for p in Path(self.other.env.root).rglob('*') if p.is_file() and given['tunnel'][:8] in p.name and not p.name.startswith('active_')], [])
        self.main.api('balance.rekey', {'name': 'demo'})
        fresh = self.main.api('balance.credentials', {'name': 'demo'})['credentials']['TunnelSecret']
        self.assertNotEqual(fresh, given['credentials']['TunnelSecret'])
        self.assertEqual(self.cf.tunnels[started['tunnel']]['secret'], fresh)
        self.assertEqual(self.main.api('balance.stop', {'name': 'demo'}), {'name': 'demo', 'stopped': True})
        listed = {t['id']: t for t in self.main.api('tunnels.list')['tunnels']}[started['tunnel']]
        self.assertEqual((listed['shared'], listed['active'], listed['services']), (False, True, ['demo']))
        self.main.api('services.config.set', {'name': 'demo', 'domain': 'new.example.com'})             # ordinary again

    def test_a_failed_new_secret_keeps_the_old_one(self):
        started, given = self.balanced()
        self.cf.fail['PATCH'] = 500
        self.main.api('balance.rekey', {'name': 'demo'}, ok=False)
        self.assertEqual(self.main.api('balance.credentials', {'name': 'demo'})['credentials'], given['credentials'])
        self.assertEqual(list(self.main.tunnel_dir.glob('*.new')), [])

    def test_new_credentials_replace_the_old_ones_on_a_copy(self):
        _, given = self.balanced()
        fresh = dict(given['credentials'], TunnelSecret='A' * 43 + '=')
        self.assertFalse(self.other.api('balance.join', dict(name='demo', domain='demo.example.com', tunnel=given['tunnel'], credentials=fresh))['joined'])
        self.assertIn('A' * 43, (self.other.tunnel_dir / (given['tunnel'] + '.json')).read_text())
        bad = dict(given['credentials'], TunnelSecret='x\ny')
        self.assertEqual(self.other.api('balance.join', dict(name='demo', domain='demo.example.com', tunnel=given['tunnel'], credentials=bad), ok=False)['code'], 'validation')

    def test_a_balanced_site_is_protected_from_ordinary_changes(self):
        started, _ = self.balanced()
        for op, args in (('services.config.set', {'name': 'demo', 'domain': 'x.example.com'}), ('services.config.set', {'name': 'demo', 'tunnel': tunnels.LEGACY_TUNNEL}),
                         ('services.delete', {'name': 'demo', 'confirm': 'demo'}), ('tunnels.default', {'id': started['tunnel']}),
                         ('tunnels.action', {'id': started['tunnel'], 'action': 'stop'})):
            self.assertIn('load', self.main.api(op, args, ok=False)['error'].lower(), op)
        self.assertEqual(self.main.api('tunnels.list')['default'], tunnels.LEGACY_TUNNEL)
        refused = self.main.api('services.deploy', dict(name='two', domain='two.example.com', repo_url='https://github.com/o/r.git', runtime='node', tunnel=started['tunnel']), ok=False)
        self.assertIn('one load-balanced site only', refused['error'])

    def test_nothing_changes_when_the_domain_is_not_in_an_account_here_or_the_move_fails(self):
        self.main.deploy_as('far', 'far.other.org')
        self.assertIn('No Cloudflare account', self.main.api('balance.check', {'name': 'far'})['problems'][0])
        self.assertEqual(self.main.api('balance.start', {'name': 'far'}, ok=False)['code'], 'conflict')
        self.assertEqual(self.cf.tunnels, {})
        self.main.site.stop()
        self.main.site = Site()
        self.addCleanup(self.main.site.stop)
        self.main.deploy_demo()
        self.cf.records.clear()
        self.cf.add_record(self.cf.zones['example.com'], 'A', 'demo.example.com', '203.0.113.9')          # someone's own record
        self.main.api('balance.start', {'name': 'demo'}, ok=False)
        self.assertTrue(all(t['deleted'] for t in self.cf.tunnels.values()))
        self.assertEqual(self.main.api('balance.status')['copies'], [])
        self.assertIn('demo.example.com', self.main.hostnames(self.main.legacy))                         # still served as before

    def test_a_server_that_already_uses_the_name_or_the_address_is_refused(self):
        self.main.deploy_demo()
        self.other.deploy_as('demo', 'mine.example.com')
        self.assertIn('already has a service named demo', self.other.api('balance.check', {'name': 'demo', 'domain': 'demo.example.com', 'role': 'member'})['problems'][0])

    def test_a_copy_that_cannot_be_deployed_never_touches_the_main_servers_dns_record(self):
        self.main.deploy_demo()
        self.main.api('balance.start', {'name': 'demo'})
        given = self.main.api('balance.credentials', {'name': 'demo'})
        self.other.api('balance.join', {k: given[k] for k in ('name', 'domain', 'tunnel', 'credentials')})
        before = [dict(r) for r in self.cf.records]
        self.other.environ['FAIL_ACTION'] = 'start'
        self.other.api('services.deploy', dict(name='demo', domain='demo.example.com', repo_url='https://github.com/o/r.git', runtime='node', tunnel=given['tunnel']), ok=False)
        del self.other.environ['FAIL_ACTION']
        self.assertEqual(self.cf.records, before)
        self.assertFalse(self.other.running(self.other.copy()['unit']))
        self.other.deploy_demo(tunnel=given['tunnel'])                             # and it can simply be tried again
        self.assertTrue(self.other.api('balance.open', {'name': 'demo'})['in_rotation'])

    def test_a_copy_that_was_never_opened_serves_nobody(self):
        self.main.deploy_demo()
        self.main.api('balance.start', {'name': 'demo'})
        given = self.main.api('balance.credentials', {'name': 'demo'})
        self.other.api('balance.join', {k: given[k] for k in ('name', 'domain', 'tunnel', 'credentials')})
        self.assertIn('not found', self.other.api('balance.open', {'name': 'demo'}, ok=False)['error'].lower())
        self.other.deploy_demo(tunnel=given['tunnel'])
        self.assertEqual(self.other.tick(5), [])
        self.assertFalse(self.other.running(self.other.copy()['unit']))
        self.other.site.status = 500
        self.assertIn('not healthy', self.other.api('balance.open', {'name': 'demo'}, ok=False)['error'])


if __name__ == '__main__':
    unittest.main()
