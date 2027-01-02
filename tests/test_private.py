"""Private sites (ats_gate.py): the sign-in itself with real connections, and ATS putting it in front of a site and taking it away again."""
import asyncio
import concurrent.futures
import contextlib
import http.client
import http.server
import json
import os
from pathlib import Path
import pwd
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.parse

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tests')]
import ats_gate  # noqa: E402
import test_manage_integration as base  # noqa: E402
import yaml  # noqa: E402

WORD = 'correct horse'


class Site(http.server.BaseHTTPRequestHandler):
    """A site that says what reached it."""
    protocol_version = 'HTTP/1.1'

    def log_message(self, *a):
        pass

    def answer(self):
        size = int(self.headers.get('Content-Length') or 0)
        body = self.rfile.read(size) if size else b''
        if self.headers.get('Transfer-Encoding') == 'chunked':
            while True:
                n = int(self.rfile.readline(), 16)
                body += self.rfile.read(n)
                self.rfile.readline()
                if not n:
                    break
        self.server.seen.append((self.command, self.path, dict(self.headers.items()), body))
        text = json.dumps({'path': self.path, 'body': body.decode('latin-1')}).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(text)))
        self.send_header('Cache-Control', 'public, max-age=86400')
        self.send_header('CDN-Cache-Control', 'max-age=86400')
        self.send_header('Set-Cookie', 'a=1')
        self.send_header('Set-Cookie', 'b=2')
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(text)
    do_GET = do_HEAD = do_POST = do_PUT = answer


def site():
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Site)
    server.seen = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class GateTests(unittest.TestCase):
    HOST = 'photos.example.com'

    def setUp(self):
        self.home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.home, True)
        self.site = site()
        self.addCleanup(self.site.server_close)
        self.addCleanup(self.site.shutdown)
        self.conf = {'port': self.site.server_address[1], 'key': '11' * 32, 'people': {'Asha': ats_gate.hashed(WORD)}, 'open': ['/api/webhook', '/public/']}
        self.write()
        self.loop, started = asyncio.new_event_loop(), threading.Event()

        async def main():
            self.gate = ats_gate.Gate(ats_gate.Sites(self.home + '/sites.json'))
            self.server = await asyncio.start_server(self.gate.visit, '127.0.0.1', 0, limit=ats_gate.HEAD)
            self.port = self.server.sockets[0].getsockname()[1]
            started.set()
        self.loop.create_task(main())
        thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        thread.start()
        started.wait(5)

        def end():
            async def stop():
                self.server.close()
                for task in asyncio.all_tasks():
                    if task is not asyncio.current_task():
                        task.cancel()
                await asyncio.sleep(.05)
            asyncio.run_coroutine_threadsafe(stop(), self.loop).result(5)
            self.loop.call_soon_threadsafe(self.loop.stop)
            thread.join(5)
            self.loop.close()
        self.addCleanup(end)

    def write(self, **change):
        self.conf.update(change)
        with open(self.home + '/new', 'w') as f:
            json.dump({'sites': {self.HOST: self.conf}}, f)
        os.replace(self.home + '/new', self.home + '/sites.json')

    def ask(self, path='/', method='GET', body=None, cookie=None, host=HOST, **headers):
        c = http.client.HTTPConnection('127.0.0.1', self.port, timeout=10)
        try:
            heads = {'Host': host, 'Accept': 'text/html', **{k.replace('_', '-'): v for k, v in headers.items()}, **({'Cookie': cookie} if cookie else {})}
            c.request(method, path, body=body, headers=heads)
            r = c.getresponse()
            return r.status, r.headers, r.read()
        finally:
            c.close()

    def sign_in(self, name='Asha', word=WORD, where='/', **more):
        form = urllib.parse.urlencode({'name': name, 'password': word, 'next': where, 'stay': '1', **more.pop('form', {})})
        return self.ask('/.ats-gate/in', 'POST', form, **{'Content-Type': 'application/x-www-form-urlencoded', 'Origin': 'https://' + self.HOST, 'CF-Connecting-IP': '203.0.113.5', **more})

    def cookie(self, **more):
        status, headers, _ = self.sign_in(**more)
        self.assertEqual(status, 303)
        return headers['Set-Cookie'].split(';')[0]

    def raw(self, data, seconds=3):
        with socket.create_connection(('127.0.0.1', self.port), timeout=seconds) as s:
            s.sendall(data)
            out = b''
            with contextlib.suppress(OSError):
                while more := s.recv(65536):
                    out += more
            return out

    # ── who gets in ─────────────────────────────────────────────────────────
    def test_nobody_reaches_the_site_without_signing_in(self):
        for path in ('/', '/index.html', '/api', '/api/webhooks', '/public', '/favicon.ico', '/.well-known/x'):
            for method in ('GET', 'HEAD', 'POST', 'PUT'):
                status, headers, body = self.ask(path, method, b'x' if method in ('POST', 'PUT') else None)
                self.assertEqual((status, headers['Cache-Control']), (401, 'no-store'), (method, path))
        self.assertIn(b'<form', self.ask('/')[2])
        status, headers, body = self.ask('/data', Accept='application/json')
        self.assertEqual((status, json.loads(body)['code']), (401, 'sign_in_needed'))
        for bad in ('__Host-ats-gate=', '__Host-ats-gate=x.y.z', f"__Host-ats-gate=QXNoYQ.{int(time.time()) + 99}.{'0' * 64}", '__Host-ats-gate=QXNoYQ.99999999999999.x', '__Host-ats-gate=\xff.1.2'):
            self.assertEqual(self.ask('/', cookie=bad)[0], 401, bad)
        self.assertEqual(self.ask('/', host='other.example.com')[0], 404)
        self.assertEqual(self.site.seen, [])

    def test_a_person_signs_in_and_the_site_sees_their_requests_without_the_sign_in(self):
        status, headers, _ = self.sign_in(where='/album?x=1&y=2')
        self.assertEqual((status, headers['Location']), (303, '/album?x=1&y=2'))
        given = headers['Set-Cookie']
        for part in ('__Host-ats-gate=', 'Secure', 'HttpOnly', 'SameSite=Lax', 'Path=/', 'Max-Age=2592000'):
            self.assertIn(part, given)
        cookie = given.split(';')[0]
        status, headers, body = self.ask('/album?x=1', cookie='theme=dark; ' + cookie + '; cart=7', X_Mine='yes')
        self.assertEqual((status, json.loads(body)['path'], headers.get_all('Set-Cookie')), (200, '/album?x=1', ['a=1', 'b=2']))
        method, path, seen, _ = self.site.seen[-1]
        self.assertEqual((seen['Cookie'], seen['X-Mine'], seen['Host']), ('theme=dark; cart=7', 'yes', self.HOST))
        self.assertNotIn('ats-gate', json.dumps(seen))
        # Cloudflare is told not to keep it, whatever the site says, and the browser still hears what the site said.
        self.assertEqual((headers.get_all('CDN-Cache-Control'), headers['Cloudflare-CDN-Cache-Control'], headers['Cache-Control']), (['no-store'], 'no-store', 'public, max-age=86400'))
        self.assertEqual(json.loads(self.ask('/up', 'POST', b'x' * 300000, cookie=cookie)[2])['body'], 'x' * 300000)
        self.assertEqual(json.loads(self.ask('/up', 'POST', iter([b'ab', b'cd']), cookie=cookie)[2])['body'], 'abcd')
        self.assertEqual(self.ask('/x', 'HEAD', cookie=cookie)[0], 200)
        self.assertNotIn('Max-Age', self.sign_in(form={'stay': ''})[1]['Set-Cookie'])

    def test_a_wrong_name_or_password_is_refused_the_same_way_and_too_many_are_stopped(self):
        pages = {self.sign_in(name, word)[::2] for name, word in (('Asha', 'wrong'), ('asha', ''), )}
        self.assertEqual({s for s, _ in pages}, {401})
        self.assertIn(b'The name or the password is not right.', self.sign_in('Nobody', WORD)[2])
        self.assertIn(b'&lt;script&gt;', self.sign_in('<script>', 'x')[2])
        for _ in range(6):
            self.sign_in(word='wrong')
        self.assertEqual(self.sign_in()[0], 429)                                          # even the right one, for a while
        self.assertEqual(self.sign_in(**{'CF-Connecting-IP': '203.0.113.6'})[0], 303)     # somebody else is not in the way
        self.assertEqual(self.sign_in(' ASHA ', **{'CF-Connecting-IP': '203.0.113.6'})[0], 303)

    def test_tries_sent_all_at_once_are_stopped_like_tries_one_after_another(self):
        with concurrent.futures.ThreadPoolExecutor(30) as pool:
            codes = list(pool.map(lambda n: self.sign_in(word='wrong %d' % n)[0], range(30)))
        self.assertEqual(codes.count(401), ats_gate.TRIES, codes)              # the rest never had their password checked
        self.assertEqual(codes.count(429), 30 - ats_gate.TRIES, codes)

    def test_the_right_password_does_not_count_as_a_try(self):
        for _ in range(ats_gate.TRIES + 5):
            self.assertEqual(self.sign_in()[0], 303)

    def test_one_home_with_many_ipv6_addresses_is_one_address(self):
        now = [0]
        tries = ats_gate.Tries(lambda: now[0])
        for n in range(ats_gate.TRIES):
            tries.wrong('x', f'2001:db8:1:2::{n}')
        self.assertTrue(tries.many('x', '2001:db8:1:2:ffff::9'))
        self.assertFalse(tries.many('x', '2001:db8:1:3::9'))
        self.assertFalse(tries.many('y', '2001:db8:1:2::1'))
        now[0] = ats_gate.WINDOW + 1
        self.assertFalse(tries.many('x', '2001:db8:1:2::1'))

    def test_a_new_password_or_a_removed_person_ends_their_sign_ins_and_nobody_elses(self):
        self.write(people={'Asha': ats_gate.hashed(WORD), 'Ben': ats_gate.hashed('another word')})
        asha, ben = self.cookie(), self.cookie(name='ben', word='another word')
        self.assertEqual([self.ask('/', cookie=c)[0] for c in (asha, ben)], [200, 200])
        self.write(people={'Asha': ats_gate.hashed('new password'), 'Ben': self.conf['people']['Ben']})
        self.assertEqual([self.ask('/', cookie=c)[0] for c in (asha, ben)], [401, 200])
        self.write(people={'Asha': self.conf['people']['Asha']})
        self.assertEqual(self.ask('/', cookie=ben)[0], 401)
        self.assertIn('Max-Age=0', self.ask('/.ats-gate/out', 'POST', b'', Origin='https://' + self.HOST)[1]['Set-Cookie'])

    def test_only_this_site_can_sign_somebody_out(self):
        status, headers, body = self.ask('/.ats-gate/out')               # a link, or a picture on another site
        self.assertEqual((status, headers.get('Set-Cookie')), (200, None))
        self.assertIn(b'action="/.ats-gate/out"', body)
        for heads in ({'Origin': 'https://evil.example'}, {'Sec-Fetch-Site': 'cross-site'}):
            self.assertEqual(self.ask('/.ats-gate/out', 'POST', b'', **heads)[0], 403, heads)
        status, headers, _ = self.ask('/.ats-gate/out', 'POST', b'', Sec_Fetch_Site='same-origin')
        self.assertEqual((status, headers['Location']), (303, '/'))
        self.assertIn('Max-Age=0', headers['Set-Cookie'])

    def test_a_sign_in_ends_by_itself_and_counts_for_one_site(self):
        now = time.time()
        made = ats_gate.ticket(self.conf, self.HOST, 'Asha', int(now) + 10)
        self.assertEqual(ats_gate.signed_in(self.conf, self.HOST, made, now), 'Asha')
        self.assertIsNone(ats_gate.signed_in(self.conf, self.HOST, made, now + 11))
        self.assertIsNone(ats_gate.signed_in(self.conf, 'other.example.com', made, now))
        longer = made.split('.')
        longer[1] = str(int(now) + 9999)
        self.assertIsNone(ats_gate.signed_in(self.conf, self.HOST, '.'.join(longer), now))

    def test_the_sign_in_cannot_be_sent_from_another_site_nor_lead_to_one(self):
        for heads in ({'Origin': 'https://evil.example'}, {'Origin': 'null'}, {'Sec-Fetch-Site': 'cross-site'}):
            self.assertEqual(self.sign_in(**heads)[0], 403, heads)
        for where in ('https://evil.example/', '//evil.example', '/\\evil.example', '/a\\b', '/a\r\nX: 1', '/.ats-gate/out', ''):
            self.assertEqual(self.sign_in(where=where)[1]['Location'], '/', where)
        self.assertIn(b'name="next" value="/a?b=1&amp;c=%22"', self.ask('/a?b=1&c=%22')[2])

    # ── what was left open ──────────────────────────────────────────────────
    def test_what_was_left_open_is_open_and_nothing_else_however_it_is_written(self):
        for path in ('/api/webhook', '/api/webhook?x=/../', '/api/webhook/github', '/public/a.png'):
            self.assertEqual(self.ask(path, 'POST', b'{}')[0], 200, path)
        self.assertEqual(self.ask('/public/a.png')[1]['CDN-Cache-Control'], 'max-age=86400')      # open to all: stored as the site likes
        for path in ('/api/webhooks', '/api/webhook/../secret', '/api/webhook/%2e%2e/secret', '/api/webhook/..%2fsecret', '/api/webhook/..;/secret', '/api/webhook//../secret', '/api/webhook/..%5csecret', '/api/webhook%00',
                     '/api/webhook/%252e%252e/secret', '/public/..', '/API/webhook', '//public/x', '/api/webhook/.'):
            self.assertEqual(self.ask(path)[0], 401, path)

    # ── requests made to confuse ────────────────────────────────────────────
    def test_requests_two_programs_could_read_differently_are_refused(self):
        cookie = self.cookie()
        count = len(self.site.seen)
        top = f'POST / HTTP/1.1\r\nHost: {self.HOST}\r\nCookie: {cookie}\r\n'.encode()
        for bad in (b'Content-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n', b'Content-Length: 3\r\nContent-Length: 4\r\n\r\nabcd', b'Transfer-Encoding: xchunked\r\n\r\n', b'Transfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n',
                    b'Content-Length: +3\r\n\r\nabc', b'Content-Length : 3\r\n\r\nabc', b'X: a\nY: b\r\n\r\n', b' folded: 1\r\n\r\n', b'Host: other.example.com\r\n\r\n', b'X: \0\r\n\r\n'):
            self.assertTrue(self.raw(top + bad).startswith(b'HTTP/1.1 400'), bad)
        self.assertTrue(self.raw(b'GET http://other/ HTTP/1.1\r\nHost: ' + self.HOST.encode() + b'\r\n\r\n').startswith(b'HTTP/1.1 400'))
        self.assertTrue(self.raw(b'GET / HTTP/1.1\r\nHost: ' + self.HOST.encode() + b'\r\nX: ' + b'a' * 70000 + b'\r\n\r\n').startswith(b'HTTP/1.1 431'))
        self.assertEqual(len(self.site.seen), count)

    def test_nothing_can_be_slipped_in_behind_an_open_request(self):
        hidden = f'GET /secret HTTP/1.1\r\nHost: {self.HOST}\r\n\r\n'.encode()
        out = self.raw(f'POST /api/webhook HTTP/1.1\r\nHost: {self.HOST}\r\nContent-Length: 2\r\n\r\nab'.encode() + hidden)
        self.assertEqual(out.count(b'HTTP/1.1 '), 1)
        out = self.raw(f'POST /api/webhook HTTP/1.1\r\nHost: {self.HOST}\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n0\r\n\r\n'.encode() + hidden)
        self.assertEqual(out.count(b'HTTP/1.1 '), 1)
        # An upgrade the site does not take, and one to another protocol, are ordinary requests.
        for upgrade in ('websocket', 'h2c'):
            self.assertEqual(self.raw(f'GET /api/webhook HTTP/1.1\r\nHost: {self.HOST}\r\nConnection: Upgrade\r\nUpgrade: {upgrade}\r\n\r\n'.encode() + hidden).count(b'HTTP/1.1 '), 1)
        self.assertEqual({path for _, path, _, _ in self.site.seen}, {'/api/webhook'})
        self.assertNotIn('Upgrade', self.site.seen[-1][2])

    # ── long connections ────────────────────────────────────────────────────
    def other(self, act):
        """A site written for one test."""
        listener = socket.create_server(('127.0.0.1', 0))
        self.addCleanup(listener.close)

        def run():
            with contextlib.suppress(OSError):
                c, _ = listener.accept()
                with c:
                    c.settimeout(5)
                    data = b''
                    while b'\r\n\r\n' not in data:
                        data += c.recv(65536)
                    act(c, data)
        threading.Thread(target=run, daemon=True).start()
        self.write(port=listener.getsockname()[1])

    def test_a_websocket_works_both_ways_once_signed_in(self):
        cookie = self.cookie()

        def act(c, data):
            c.sendall(b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nhello')
            c.sendall(c.recv(100).upper())
        self.other(act)
        top = f'GET /live HTTP/1.1\r\nHost: {self.HOST}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n'
        self.assertTrue(self.raw((top + '\r\n').encode()).startswith(b'HTTP/1.1 401'))
        with socket.create_connection(('127.0.0.1', self.port), timeout=5) as s:
            s.sendall((top + f'Cookie: {cookie}\r\n\r\n').encode())
            got = b''
            while b'hello' not in got:
                got += s.recv(1000)
            self.assertTrue(got.startswith(b'HTTP/1.1 101'))
            s.sendall(b'ping')
            self.assertEqual(s.recv(100), b'PING')

    def test_news_reach_the_browser_as_they_come_and_the_site_hears_when_it_leaves(self):
        cookie, gone, left = self.cookie(), threading.Event(), threading.Event()

        def act(c, data):
            c.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: 1\n\n')
            left.wait(5)
            if c.recv(10) == b'':
                gone.set()
        self.other(act)
        with socket.create_connection(('127.0.0.1', self.port), timeout=5) as s:
            s.sendall(f'GET /news HTTP/1.1\r\nHost: {self.HOST}\r\nCookie: {cookie}\r\n\r\n'.encode())
            got = b''
            while b'data: 1' not in got:
                got += s.recv(1000)
        left.set()
        self.assertTrue(gone.wait(5))

    def test_an_upload_the_site_refuses_early_still_gets_its_answer(self):
        cookie = self.cookie()
        self.other(lambda c, data: (c.sendall(b'HTTP/1.1 413 Too Large\r\nContent-Length: 3\r\n\r\nbig'), c.shutdown(socket.SHUT_WR), [None for _ in iter(lambda: c.recv(65536), b'')]))
        self.assertEqual(self.ask('/up', 'POST', b'x' * 3000000, cookie=cookie)[::2], (413, b'big'))

    def test_a_site_that_is_down_or_talks_nonsense_gives_a_plain_error(self):
        cookie = self.cookie()
        self.other(lambda c, data: c.sendall(b'SSH-2.0-x\r\n\r\n'))
        self.assertEqual(self.ask('/', cookie=cookie)[0], 502)
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0))
            self.write(port=s.getsockname()[1])
            self.assertEqual(self.ask('/', cookie=cookie)[0], 502)
        self.assertEqual(self.ask('/')[0], 401)

    def test_many_at_once_and_settings_that_break_do_not_open_anything(self):
        cookie = self.cookie()
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(20) as pool:
            self.assertEqual(set(pool.map(lambda n: self.ask(f'/{n}', cookie=cookie if n % 2 else None)[0] - (200 if n % 2 else 401), range(200))), {0})
        with open(self.home + '/sites.json', 'w') as f:
            f.write('{broken')
        self.assertEqual([self.ask('/')[0], self.ask('/', cookie=cookie)[0]], [401, 200])


class SettingsTests(unittest.TestCase):
    def test_who_may_sign_in_is_kept_as_hashes_and_people_keep_their_password(self):
        text = ats_gate.prepared({'people': [{'name': ' Asha  K ', 'password': WORD}], 'open': ['/hook', '/hook']})
        self.assertNotIn(WORD, text)
        kept = json.loads(text)
        self.assertEqual((list(kept['people']), kept['open'], kept['on']), (['Asha K'], ['/hook'], True))
        self.assertTrue(ats_gate.fits(WORD, kept['people']['Asha K']))
        more = json.loads(ats_gate.prepared({'people': [{'name': 'asha k'}, {'name': 'Ben', 'password': 'another word'}]}, text))
        self.assertEqual((more['people']['asha k'], more['key'], more['open'], more['since']), (kept['people']['Asha K'], kept['key'], ['/hook'], kept['since']))
        self.assertEqual(json.loads(ats_gate.prepared(text)), kept)                       # as another server sends it
        for bad in ({'people': []}, {'people': [{'name': 'Asha'}]}, {'people': [{'name': 'A', 'password': 'short'}]}, {'people': [{'name': 'A', 'password': WORD}, {'name': 'a', 'password': WORD}]}, {'people': [{'name': '', 'password': WORD}]},
                    {'people': [{'name': 'A\n', 'password': WORD, 'x': 1}]}, {'people': [{'name': 'A', 'password': WORD}], 'open': ['/']}, {'people': [{'name': 'A', 'password': WORD}], 'open': ['/a/../b']}, {'people': [{'name': 'A', 'password': WORD}], 'open': ['a']},
                    {'people': [{'name': 'A', 'password': WORD}], 'open': ['/.ats-gate/']}, '{', {'key': 'x', 'people': {}}, {'key': '1' * 64, 'people': {'A': 'plain'}}, []):
            with self.assertRaises(ValueError, msg=bad):
                ats_gate.prepared(bad)
        self.assertIsNone(ats_gate.prepared(None))

    def test_a_broken_setting_is_closed_and_not_open(self):
        for text in ('{', '[]', '{"on": true}'):
            self.assertEqual(ats_gate.known({'private': text})['people'], {})
        self.assertIsNone(ats_gate.known({'private': None}))
        self.assertIsNone(ats_gate.known({}))


SYSTEMCTL = '''#!/usr/bin/env python3
import os, shlex, signal, subprocess, sys
state, units = os.environ['FAKE_STATE'], os.environ['FAKE_UNITS']
args = [a for a in sys.argv[1:] if not a.startswith('--')]
open(state + '/calls.log', 'a').write('systemctl ' + ' '.join(args) + '\\n')
verb, name = args[0], args[1] if len(args) > 1 else ''
active, pid = state + '/active_' + name, state + '/pid_' + name
def end():
    if os.path.exists(pid):
        try: os.kill(int(open(pid).read()), signal.SIGTERM)
        except ProcessLookupError: pass
        os.unlink(pid)
if verb in ('stop', 'disable') and (verb == 'stop' or '--now' in sys.argv): end(); open(active, 'w').write('inactive')
if verb in ('start', 'restart'):
    if name == 'ats-gate' and not os.environ.get('FAIL_GATE'):
        end()
        line = next(l for l in open(units + '/ats-gate.service') if l.startswith('ExecStart='))[10:]
        p = subprocess.Popen([sys.executable] + shlex.split(line)[1:], stdin=subprocess.DEVNULL, stdout=open(state + '/gate.log', 'a'), stderr=subprocess.STDOUT, start_new_session=True)
        open(pid, 'w').write(str(p.pid))
    open(active, 'w').write('active')
if verb == 'is-active': print(open(active).read() if os.path.exists(active) else 'inactive')
if verb == 'show': print(0)
if verb == 'status': print('Active: active (running)')
'''


class RouteTests(base.HostAPI):
    """ATS with its real command line, a tunnel file, and the gate as a program of its own."""
    def setUp(self):
        super().setUp()
        root = Path(self.env.root)
        self.fake('systemctl', SYSTEMCTL)
        me = pwd.getpwuid(os.getuid()).pw_name
        fixture = root / 'fixture.py'
        with socket.create_server(('127.0.0.1', 0)) as s:                   # other tests may run beside this one
            first = min(s.getsockname()[1], 65000)
        fixture.write_text(fixture.read_text() + f'import ats_gate\nats_gate.USER={me!r}\nats_gate.FIRST_PORT={first}\n'
                           "if os.environ.get('FAIL_TUNNEL'):\n def restart_cloudflared_resilient(**k): raise RuntimeError('the tunnel did not start')\n")
        for change in (mock.patch.dict(os.environ, {'FAKE_UNITS': str(self.systemd), 'ATS_GATE_DIR': str(root / 'gate'), 'ATS_GATE_LIB': str(root / 'gate-lib')}), mock.patch.object(ats_gate, 'USER', me), mock.patch.object(ats_gate, 'FIRST_PORT', first)):
            change.start()
            self.addCleanup(change.stop)

    def tearDown(self):
        pid = Path(self.env.state) / 'pid_ats-gate'
        if pid.exists():
            with contextlib.suppress(ProcessLookupError):
                os.kill(int(pid.read_text()), signal.SIGTERM)
            pid.unlink()
        super().tearDown()

    def route(self, name='demo.example.com'):
        return next((r['service'] for r in yaml.safe_load(Path(self.env.cf_config).read_text())['ingress'] if r.get('hostname') == name), None)

    def gate(self):
        with open(os.path.join(self.a.ATS_HOME, 'gate.json')) as f:
            return f"http://localhost:{json.load(f)['port']}"

    def turn(self, on, ok=True, **more):
        return self.api('private.set', dict({'name': 'demo', 'on': on}, **more), ok)

    PEOPLE = [{'name': 'Asha', 'password': WORD}]

    def visit(self, host='demo.example.com', path='/'):
        c = http.client.HTTPConnection('127.0.0.1', int(self.gate().rsplit(':', 1)[1]), timeout=5)
        try:
            c.request('GET', path, headers={'Host': host})
            return c.getresponse().status
        finally:
            c.close()

    def test_a_site_becomes_private_and_public_again(self):
        self.deploy()
        direct = self.route()
        before = self.api('private.get', {'name': 'demo'})
        self.assertEqual((before['on'], before['can'], before['people']), (False, True, []))
        self.assertIn('people', self.turn(True, ok=False)['error'].lower())
        self.assertEqual(self.route(), direct)
        now = self.turn(True, people=self.PEOPLE, open=['/hook'])
        self.assertEqual((now['on'], now['people'], now['open'], now['problem'], now['other_ways']), (True, ['Asha'], ['/hook'], None, []))
        self.assertEqual(self.route(), self.gate())
        self.assertEqual((self.visit(), self.visit(path='/hook')), (401, 502))             # the fake site listens nowhere
        d = self.api('services.get', {'name': 'demo'})
        self.assertEqual((d['private'], d['cloudflare']['correct']), (True, True))
        for said in (d, now, self.api('services.list'), self.api('log.list')):
            for secret in (WORD, 'scrypt', '"key"'):
                self.assertNotIn(secret, json.dumps(said))
        self.assertEqual(oct(os.stat(os.path.join(self.env.root, 'gate', 'sites.json')).st_mode & 0o777), '0o640')
        restarts = self.env.calls().count('cloudflared')
        later = self.turn(True, people=[{'name': 'Asha'}, {'name': 'Ben', 'password': 'another word'}])
        self.assertEqual((later['people'], later['open'], self.env.calls().count('cloudflared')), (['Asha', 'Ben'], ['/hook'], restarts))      # no restart of the tunnel for that
        self.assertEqual([r['ok'] for r in self.api('cloudflare.status')['routes'] if r.get('hostname')], [True])
        self.assertEqual(self.api('cloudflare.sync')['fixed'], [])
        off = self.turn(False)
        self.assertEqual((off['on'], off['people'], self.route()), (False, ['Asha', 'Ben'], direct))
        self.assertEqual(self.visit(), 401)                                                 # who still comes the old way for a moment
        self.assertTrue(self.turn(True)['on'])                                              # the same people again
        self.assertEqual(self.route(), self.gate())

    def test_every_change_to_the_service_keeps_the_sign_in_in_front_of_it(self):
        self.deploy()
        self.turn(True, people=self.PEOPLE)
        port = self.api('ports.suggest')['port']
        self.api('services.config.set', {'name': 'demo', 'port': port})
        self.assertEqual(self.route(), self.gate())
        port = self.api('ports.suggest')['port']
        self.api('services.config.set', {'name': 'demo', 'domain': 'new.example.com', 'port': port})
        self.assertEqual((self.route(), self.route('new.example.com')), (None, self.gate()))
        ats_gate.sync(self.a)
        self.assertEqual((self.visit('new.example.com'), self.visit()), (401, 404))
        self.assertNotIn('"coming": true', Path(self.a.ATS_HOME, 'gate.json').read_text())
        self.api('services.delete', {'name': 'demo', 'confirm': 'demo', 'delete_files': True, 'delete_backups': True})
        self.assertIsNone(self.route('new.example.com'))
        ats_gate.sync(self.a)
        self.assertFalse((self.systemd / 'ats-gate.service').exists())
        self.assertEqual(self.api('services.deploy', dict(name='demo', domain='new.example.com', repo_url='https://github.com/o/r.git', runtime='node'))['name'], 'demo')
        self.assertIn('localhost:80', self.route('new.example.com'))                        # a new public site at the same address is public

    def test_a_site_can_be_private_from_its_first_moment(self):
        self.api('services.deploy', dict(name='demo', domain='demo.example.com', repo_url='https://github.com/o/r.git', runtime='node', private={'people': self.PEOPLE}))
        self.assertEqual(self.route(), self.gate())
        self.assertEqual(self.api('private.get', {'name': 'demo'})['people'], ['Asha'])
        with mock.patch.dict(os.environ, {'FAIL_GATE': '1'}):
            pid = Path(self.env.state) / 'pid_ats-gate'
            os.kill(int(pid.read_text()), signal.SIGTERM)
            pid.unlink()
            out = self.api('services.deploy', dict(name='two', domain='two.example.com', repo_url='https://github.com/o/r.git', runtime='node', private={'people': self.PEOPLE}), ok=False)
        self.assertIn('did not start', out['error'])
        self.assertIsNone(self.route('two.example.com'))

    def test_when_something_fails_the_site_is_as_it_was(self):
        self.deploy()
        direct = self.route()
        for fail in ('FAIL_GATE', 'FAIL_TUNNEL'):
            with mock.patch.dict(os.environ, {fail: '1'}):
                self.turn(True, ok=False, people=self.PEOPLE)
            self.assertEqual((self.route(), self.api('private.get', {'name': 'demo'})['on']), (direct, False), fail)

    def test_a_tunnel_file_that_was_edited_or_restored_does_not_leave_the_site_open(self):
        self.deploy()
        open_ = Path(self.env.cf_config).read_text()
        self.turn(True, people=self.PEOPLE)
        rest = {}
        ats_gate.mend(self.a, rest)
        Path(self.env.cf_config).write_text(open_)
        self.assertIn('past the sign-in', self.api('private.get', {'name': 'demo'})['problem'])
        ats_gate.mend(self.a, rest)
        self.assertEqual(self.route(), self.gate())
        ats_gate.mend(self.a, rest)
        with mock.patch.object(ats_gate, '_managers', side_effect=AssertionError('looked again for nothing')):
            ats_gate.mend(self.a, rest)
            ats_gate.mend(self.a, rest)
        # A rule that leads somewhere else is somebody's own; other names for the same port are told.
        config = yaml.safe_load(Path(self.env.cf_config).read_text())
        config['ingress'].insert(0, {'hostname': 'side.example.com', 'service': f"http://127.0.0.1:{self.api('services.get', {'name': 'demo'})['port']}"})
        Path(self.env.cf_config).write_text(yaml.safe_dump(config))
        self.assertEqual(self.api('private.get', {'name': 'demo'})['other_ways'], ['side.example.com'])

    def test_a_port_taken_by_something_else_moves_the_gate_and_the_routes_follow(self):
        self.deploy()
        self.turn(True, people=self.PEOPLE)
        first = self.gate()
        pid = Path(self.env.state) / 'pid_ats-gate'
        os.kill(int(pid.read_text()), signal.SIGKILL)
        pid.unlink()
        (Path(self.env.state) / 'active_ats-gate').write_text('inactive')
        time.sleep(.2)
        with socket.create_server(('127.0.0.1', int(first.rsplit(':', 1)[1]))):
            ats_gate.sync(self.a)
            ats_gate.mend(self.a, {})
        self.assertNotEqual(self.gate(), first)
        self.assertEqual(self.route(), self.gate())


for name in [n for n in dir(base.HostAPI) if n.startswith('test_')]:          # those of the class it builds on ran already
    setattr(RouteTests, name, None)
del name


if __name__ == '__main__':
    unittest.main()
