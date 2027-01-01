"""The "Back soon" page (ats_soon.py): who is down, what is answered, and the kernel's rules where this machine has nftables."""
import http.client
import http.server
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

import ats_soon


def free():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def site(port):
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header('Content-Length', '4')
            self.end_headers()
            self.wfile.write(b'mine')
    server = http.server.ThreadingHTTPServer(('127.0.0.1', port), H)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def ask(port, method='GET', accept='text/html,*/*', body=None, source=None, host='127.0.0.1'):
    c = http.client.HTTPConnection(host, port, timeout=5, source_address=source and (source, 0))
    try:
        c.request(method, '/x', body=body, headers={'Accept': accept})
        r = c.getresponse()
        return r.status, r.headers, r.read()
    finally:
        c.close()


class Listener(socket.socket):
    over = False

    def accept(self):
        try:
            return super().accept()
        finally:
            if self.over:
                raise SystemExit                     # ends its thread


class PageTests(unittest.TestCase):
    def setUp(self):
        self.listener = Listener()
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen()
        self.port = self.listener.getsockname()[1]
        self.page = threading.Thread(target=ats_soon.serve, args=(self.listener, 20), daemon=True)
        self.page.start()
        self.addCleanup(self.end)

    def end(self):
        """The thread is gone before the number of its socket is free again. On a busy machine it once answered for a site of a later test."""
        self.listener.over = True
        self.listener.shutdown(socket.SHUT_RDWR)
        self.page.join(10)
        self.listener.close()

    def test_people_get_a_page_and_programs_get_json_and_both_are_told_that_it_is_down(self):
        for accept, kind in (('text/html,application/xhtml+xml', 'text/html'), ('application/json', 'application/json'), ('*/*', 'application/json')):
            status, headers, body = ask(self.port, accept=accept)
            self.assertEqual((status, headers['Cache-Control'], headers['Retry-After'], headers[ats_soon.MARK], headers['Connection']), (503, 'no-store', '10', '1', 'close'))
            self.assertTrue(headers['Content-Type'].startswith(kind))
            self.assertIn(b'Back soon' if kind == 'text/html' else b'back_soon', body)
        self.assertEqual(ask(self.port, 'HEAD')[::2], (503, b''))

    def test_an_upload_gets_its_answer_too(self):
        self.assertEqual(ask(self.port, 'POST', body=b'x' * 700000)[0], 503)

    def test_slow_and_empty_visitors_do_not_keep_others_out(self):
        idle = [socket.create_connection(('127.0.0.1', self.port)) for _ in range(15)]
        self.addCleanup(lambda: [s.close() for s in idle])
        self.assertEqual(ask(self.port)[0], 503)


class WatchTests(unittest.TestCase):
    def setUp(self):
        self.now, self.up, self.reach, self.asked = 100.0, {1, 2}, {1, 2}, []
        self.watch = ats_soon.Watch(lambda: set(self.up), self.probe, lambda: self.now)

    def probe(self, port, behind=False):
        self.asked.append((port, behind))
        return port in self.reach

    def look(self, after=.2, **ports):
        self.now += after
        return self.watch.look({1: 'app', 2: 'container'})

    def test_an_app_that_stops_and_comes_back(self):
        self.assertEqual(self.look(), set())
        self.asked.clear()
        for _ in range(20):
            self.assertEqual(self.look(), set())
        self.assertEqual(self.asked, [])                             # a site that is up is left in peace
        self.up, self.reach = {2}, {2}
        self.assertEqual(self.look(), {1})
        self.up, self.reach = {1, 2}, {1, 2}
        self.assertEqual(self.look(.6), set())

    def test_a_port_without_a_listener_that_still_answers_is_not_down(self):
        self.up = set()
        for _ in range(30):
            self.assertEqual(self.look(), set())

    def test_a_container_whose_app_does_not_listen_yet(self):
        self.look()
        self.up, self.reach = {1}, {1}
        self.assertEqual(self.look(), {2})
        self.up = {1, 2}                                              # Docker holds the port, nobody is behind it
        for _ in range(5):
            self.assertEqual(self.look(.6), {2})
        self.reach = {1, 2}
        self.assertEqual(self.look(.6), set())
        self.reach = {1}                                              # the app inside is gone and the container stays
        self.assertEqual(self.look(16), {2})

    def test_a_site_that_is_gone_from_the_list_is_forgotten(self):
        self.up, self.reach = set(), set()
        self.assertEqual(self.look(), {1, 2})
        self.assertEqual(self.watch.look({}), set())
        self.assertEqual((self.watch.good, self.watch.asked), ({}, {}))

    def test_the_kernels_list(self):
        port = free()
        self.assertNotIn(port, ats_soon.listening())
        with socket.create_server(('127.0.0.1', port)):
            self.assertIn(port, ats_soon.listening())
            self.assertTrue(ats_soon.there(port))
        self.assertFalse(ats_soon.there(port))

    def test_docker_hangs_up_when_nobody_is_behind_the_port(self):
        with socket.create_server(('127.0.0.1', 0)) as s:
            threading.Thread(target=lambda: s.accept()[0].close(), daemon=True).start()
            self.assertFalse(ats_soon.there(s.getsockname()[1], True))


class RulesTests(unittest.TestCase):
    def test_the_table_exists_only_while_something_is_down(self):
        said = []
        rules = ats_soon.Rules(7990, said.append)
        rules.set(set(), 0)
        self.assertEqual(said, [])
        rules.set({8001}, 0)
        rules.set({8001}, 1)
        self.assertEqual(len(said), 1)
        self.assertIn('elements = { 8001 timeout 20s }', said[0])
        rules.set({8001}, 8)                                         # before the entries end by themselves
        rules.set({8001, 8002}, 8.2)
        self.assertEqual(len(said), 3)
        rules.set(set(), 9)                                          # empty at once, and gone when nobody is being given the page any more
        self.assertIn('redirect', said[3])
        self.assertNotIn('elements', said[3])
        rules.set(set(), 10)
        self.assertEqual(len(said), 4)
        rules.set({8001}, 11)
        rules.set(set(), 12)
        rules.set(set(), 12 + ats_soon.STAY)
        self.assertEqual((len(said), said[6]), (7, 'add table ip ats_soon\ndelete table ip ats_soon\n'))
        rules.set(set(), 40)
        self.assertEqual(len(said), 7)


def _nft():
    return sys.platform.startswith('linux') and os.geteuid() == 0 and ats_soon.problem() is None and subprocess.run(['nft', 'list', 'ruleset'], capture_output=True).returncode == 0


@unittest.skipUnless(_nft(), 'needs root and nftables')
class RealTests(unittest.TestCase):
    """The program itself, with the rules of this machine's kernel."""
    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.folder, True)
        self.port, self.other = free(), free()
        self.ports({self.port: 'app'})
        self.program = subprocess.Popen([sys.executable, '-sEB', ats_soon.__file__, self.folder, self.folder])
        self.addCleanup(subprocess.run, ['nft', 'delete', 'table', 'ip', 'ats_soon'], capture_output=True)
        self.addCleanup(self.program.wait)
        self.addCleanup(self.program.kill)

    def ports(self, value):
        with open(self.folder + '/new', 'w') as f:
            json.dump({'ports': value}, f)
        os.replace(self.folder + '/new', self.folder + '/ports.json')

    def until(self, check, seconds=10):
        end = time.monotonic() + seconds
        while True:
            try:
                value = check()
            except OSError:
                value = None
            if value:
                return value
            self.assertLess(time.monotonic(), end)
            time.sleep(.02)

    def status(self, **k):
        try:
            return ask(self.port, **k)[0]
        except OSError:
            return None

    def test_a_site_goes_and_comes_back_and_checks_see_the_truth(self):
        self.until(lambda: self.status() == 503)
        self.assertEqual(self.status(host='localhost'), 503)         # the way cloudflared asks
        with self.assertRaises(ConnectionRefusedError):
            ask(self.port, source=ats_soon.SOURCE)
        with self.assertRaises(ConnectionRefusedError):              # a port that is none of ATS's sites
            ask(self.other)
        seen = {}
        for n in range(3):
            server = site(self.port)
            began = time.monotonic()
            self.until(lambda: self.status() == 200)
            seen.setdefault('back', []).append(time.monotonic() - began)
            self.assertNotIn(b'elements', subprocess.run(['nft', 'list', 'table', 'ip', 'ats_soon'], capture_output=True).stdout)
            for _ in range(50):
                self.assertEqual(self.status(), 200)
            server.shutdown()
            server.server_close()
            began = time.monotonic()
            self.until(lambda: self.status() == 503)
            seen.setdefault('gone', []).append(time.monotonic() - began)
        self.assertLess(max(seen['back'] + seen['gone']), 3)
        print('\n  the page steps in after', ', '.join(f'{x:.2f}' for x in seen['gone']), 's and steps aside after', ', '.join(f'{x:.2f}' for x in seen['back']), 's')
        self.ports({})                                               # the site was deleted
        self.until(lambda: self.status() is None)
        self.until(lambda: b'ats_soon' not in subprocess.run(['nft', 'list', 'tables'], capture_output=True).stdout, ats_soon.STAY + 5)

    def test_the_rules_end_by_themselves_when_the_program_dies(self):
        self.until(lambda: self.status() == 503)
        self.program.send_signal(signal.SIGKILL)
        self.program.wait()
        server = site(self.port)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.until(lambda: self.status() == 200, ats_soon.LAST + 5)

    def test_rules_that_somebody_else_cleared_come_back(self):
        self.until(lambda: self.status() == 503)
        subprocess.run(['nft', 'delete', 'table', 'ip', 'ats_soon'], check=True)
        self.until(lambda: self.status() == 503, ats_soon.AGAIN + 3)


class InstallTests(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.home, True)
        os.makedirs(self.home + '/units')
        self.rows, self.ran, self.active = [dict(name='shop', port=8001, runtime='python', domain='shop.example.com'), dict(name='box', port=8002, runtime='compose', domain='box.example.com'),
                                            dict(name='job', port=8003, runtime='python', domain='')], [], False

        def root(argv):
            self.ran.append(argv[1:] if argv[0] == 'systemctl' else argv)
            if 'restart' in argv:
                self.active = True

        class Refused(Exception):
            def __init__(self, text, code):
                super().__init__(text)
        self.a = types.SimpleNamespace(ATS_HOME=self.home, db=types.SimpleNamespace(query=lambda *_, fetch_all=False: [dict(r) for r in self.rows] if fetch_all else None), run_root=root, check_systemd_active=lambda n: self.active,
                                       _unit_path=lambda n: f'{self.home}/units/{n}.service', ServiceOpError=Refused)
        for change in (mock.patch.dict(os.environ, {f'ATS_SOON_{k}': f'{self.home}/{k}' for k in ('DIR', 'RUN', 'LIB')}), mock.patch.object(ats_soon, 'problem', lambda: None), mock.patch.object(ats_soon, 'USER', 'root')):
            change.start()
            self.addCleanup(change.stop)

    def ports(self):
        with open(self.home + '/DIR/ports.json') as f:
            return json.load(f)['ports']

    def test_it_is_set_up_once_follows_the_sites_and_can_be_turned_off(self):
        self.assertTrue(ats_soon.round_(self.a))
        self.assertEqual(self.ports(), {'8001': 'app', '8002': 'container'})
        self.assertEqual(self.ran, [['daemon-reload'], ['enable', 'ats-soon'], ['restart', 'ats-soon']])
        self.ran.clear()
        self.rows.pop(0)
        ats_soon.round_(self.a)
        self.assertEqual((self.ports(), self.ran), ({'8002': 'container'}, []))
        os.makedirs(self.home + '/RUN')
        with open(self.home + '/RUN/state.json', 'w') as f:
            json.dump({'page': 7990, 'down': [8002], 'problem': None}, f)
        self.assertEqual(ats_soon.get(self.a), {'on': True, 'problem': None, 'install': None, 'down': ['box'], 'sites': 1})
        self.assertFalse(ats_soon.set_(self.a, {'on': False})['on'])
        self.assertIn(['disable', '--now', 'ats-soon'], self.ran)
        self.assertFalse(os.path.exists(self.home + '/units/ats-soon.service'))
        self.ran.clear()
        self.assertFalse(ats_soon.round_(self.a))
        self.assertEqual(self.ran, [])
        with self.assertRaises(self.a.ServiceOpError):
            ats_soon.set_(self.a, {'on': 'yes'})

    def test_a_server_without_sites_gets_nothing_and_a_waiting_copy_is_none(self):
        import ats_copies
        with mock.patch.object(ats_copies, 'read', lambda a: {'x': {'role': 'secondary', 'names': ['shop', 'box']}}):
            self.assertFalse(ats_soon.round_(self.a))
        self.assertEqual(self.ran, [])


if __name__ == '__main__':
    unittest.main()
