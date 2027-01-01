"""ats_steady: a second cloudflared serves the tunnel while the normal one restarts. systemd is played here; tests/rehearsal/steady has the real thing."""
import contextlib
import http.server
import json
import os
import subprocess
import threading
import unittest
from unittest import mock

import ats_steady as steady

EXEC = '{ path=/usr/bin/cloudflared ; argv[]=/usr/bin/cloudflared --no-autoupdate --config /etc/t.yml tunnel run ; ignore_errors=no ; start_time=[n/a] ; pid=0 }'


class Steady(unittest.TestCase):
    def setUp(self):
        self.calls, self.start, self.valid, self.state = [], 0, 0, 'active'
        self.properties = {'ActiveState': lambda: self.state, 'ExecStart': lambda: EXEC, 'User': lambda: 'gaia', 'Environment': lambda: 'A=1 "B=two words"',
                           'EnvironmentFiles': lambda: '/etc/x (ignore_errors=yes)', 'TimeoutStopUSec': lambda: '1min 30s'}

        def run(argv, timeout=60):
            self.calls.append(argv)
            out, code = '', 0
            if argv[:2] == ['systemctl', 'show']:
                out = ''.join(f"{n}={self.properties.get(n, lambda: '')()}\n" for n in (a.partition('=')[2] for a in argv[2:-1]))
            elif argv[0] == 'systemd-run':
                code = self.start
            elif 'validate' in argv:
                code = self.valid
            return subprocess.CompletedProcess(argv, code, out, 'bad ingress' if code and 'validate' in argv else '')
        for name, value in (('_run', run), ('tools', lambda: ('systemctl', 'systemd-run')), ('SETTLE', 0), ('wait_connected', lambda *a: True), ('connections', lambda u: 4)):
            patch = mock.patch.object(steady, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def names(self):
        return [' '.join(c[:2]) if c[0] == 'systemctl' else c[0] for c in self.calls if c[:2] != ['systemctl', 'show']]

    def plain(self):
        self.calls.append(['plain'])

    def test_the_second_one_connects_before_and_ends_after_the_restart(self):
        steady.restart('cloudflared', self.plain)
        self.assertEqual(self.names(), ['systemd-run', 'plain', 'systemctl stop'])
        start = next(c for c in self.calls if c[0] == 'systemd-run')
        self.assertEqual(start[start.index('--') + 1:], ['/usr/bin/cloudflared', '--metrics', '127.0.0.1:0', '--no-autoupdate', '--config', '/etc/t.yml', 'tunnel', 'run'])
        for wanted in ('Type=notify', 'User=gaia', 'EnvironmentFile=-/etc/x', '--setenv=A=1', '--setenv=B=two words', f'RuntimeMaxSec={steady.LONGEST}'):
            self.assertIn(wanted, start)
        self.assertEqual(self.calls[-1], ['systemctl', 'stop', '--no-block', 'cloudflared-relief-*'])

    def test_a_file_cloudflared_refuses_never_reaches_the_running_tunnel(self):
        self.start = self.valid = 1
        with self.assertRaisesRegex(steady.Refused, 'bad ingress'):
            steady.restart('cloudflared', self.plain)
        self.assertNotIn('plain', self.names())

    def test_without_a_second_one_it_is_restarted_the_plain_way_and_says_so(self):
        self.start, said = 1, []
        steady.restart('cloudflared', self.plain, said.append)
        self.assertIn('plain', self.names())
        self.assertIn('can miss a visit', said[0])

    def test_a_tunnel_that_is_down_another_program_and_a_host_without_systemd(self):
        for change in ({'state': 'inactive'}, {'exec': EXEC.replace('cloudflared', 'docker')}, {'tools': None}):
            with self.subTest(change=change), contextlib.ExitStack() as stack:
                self.calls.clear()
                self.state = change.get('state', 'active')
                if 'exec' in change:
                    stack.enter_context(mock.patch.dict(self.properties, ExecStart=lambda: change['exec']))
                if 'tools' in change:
                    stack.enter_context(mock.patch.object(steady, 'tools', lambda: None))
                steady.restart('cloudflared', self.plain)
                self.assertEqual(self.names(), ['plain'])

    def test_when_the_normal_one_does_not_come_back_the_second_one_goes_on(self):
        def fails():
            raise RuntimeError('did not become active')
        with self.assertRaisesRegex(RuntimeError, 'active'):
            steady.restart('cloudflared', fails)
        self.assertNotIn('systemctl stop', self.names())

    def test_a_refused_file_is_put_back_without_another_restart(self):
        import harness
        env = harness.load_app()
        self.addCleanup(env.close)
        before = open(env.cf_config).read()
        manager, tried = env.app.CloudflareManager(env.cf_config), []

        def refuse(**kwargs):
            tried.append(open(env.cf_config).read())
            raise steady.Refused('no')
        with mock.patch.object(env.app, 'restart_cloudflared_resilient', refuse), self.assertRaises(steady.Refused):
            manager._change(lambda ingress: ingress.insert(0, {'hostname': 'new.example.com', 'service': 'http://localhost:1'}) or True)
        self.assertEqual((len(tried), open(env.cf_config).read()), (1, before))
        self.assertIn('new.example.com', tried[0])

    def test_two_processes_never_share_a_metrics_port_or_pid_file(self):
        argv = ['/b/cloudflared', '--metrics', 'localhost:1', '--pidfile=/run/x', 'tunnel', '--metrics=localhost:2', 'run', '--token', 't']
        self.assertEqual(steady.second(argv), ['/b/cloudflared', '--metrics', '127.0.0.1:0', 'tunnel', 'run', '--token', 't'])


class Asking(unittest.TestCase):
    def test_it_asks_the_process_itself_how_many_connections_it_has(self):
        count = [0]

        class Ready(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a): pass

            def do_GET(self):
                raw = json.dumps({'status': 200 if count[0] else 503, 'readyConnections': count[0]}).encode()
                self.send_response(200 if count[0] else 503)
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Ready)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        with mock.patch.object(steady, 'shown', lambda unit, *names: {'MainPID': [str(os.getpid())]}):
            self.assertIn(server.server_port, steady._listening(os.getpid()))
            self.assertEqual(steady.connections('x'), 0)
            self.assertFalse(steady.wait_connected('x', 1, 0))
            count[0] = 3
            self.assertEqual(steady.connections('x'), 3)
            self.assertTrue(steady.wait_connected('x', 4, 0))          # not all four, but it serves
        with mock.patch.object(steady, 'shown', lambda unit, *names: {'MainPID': ['0']}):
            self.assertIsNone(steady.wait_connected('x', 1, 0))


if __name__ == '__main__':
    unittest.main()
