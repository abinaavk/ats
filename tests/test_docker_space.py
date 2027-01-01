"""Clearing what Docker builds leave behind (docs/docker-space.md): against a stand-in for Docker's interface, and against a real Docker where there is one."""
import http.server
import json
import logging
import os
import re
import shutil
import socketserver
import subprocess
import tempfile
import threading
import time
import types
import unittest
import urllib.parse
from unittest import mock

import ats_docker

DAY = 86400


class ServiceOpError(Exception):
    def __init__(self, text, code='internal'):
        super().__init__(text)
        self.code = code


def stamp(at):
    return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(at)) + f'.{int(at % 1 * 1e9):09d}Z'


class Case(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.home)
        self.services = ['shop']
        self.a = types.SimpleNamespace(ATS_HOME=self.home, logger=logging.getLogger('test'), ServiceOpError=ServiceOpError,
                                       db=types.SimpleNamespace(query=lambda *_, **__: [{'name': n} for n in self.services]))

    def state(self):
        return ats_docker.read(self.a)

    def age(self, days):
        """As if nothing had been needed for so long."""
        with ats_docker._change(self.a) as state:
            state['cache'] = {i: at - days * DAY for i, at in state['cache'].items()}
            for image in state['images'].values():
                image['needed'] -= days * DAY


class StandIn(Case):
    """What Docker holds is three dicts here, and it answers as Docker does, refusals included."""

    def setUp(self):
        super().setUp()
        self.cache, self.images, self.containers, self.asked = {}, {}, [], []
        case = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def address_string(self):
                return ''

            def say(self, value, code=200, **headers):
                body = json.dumps(value).encode()
                self.send_response(code)
                for k, v in dict(headers, Content_Length=len(body)).items():
                    self.send_header(k.replace('_', '-'), str(v))
                self.end_headers()
                self.wfile.write(body)

            def handle_any(self):
                url = urllib.parse.urlsplit(self.path)
                path, query = re.sub(r'^/v[\d.]+', '', url.path), dict(urllib.parse.parse_qsl(url.query))
                case.asked.append((self.command, path))
                if path == '/_ping':
                    return self.say('OK', Api_Version='1.47')
                if path == '/info':
                    return self.say({'DockerRootDir': case.home})
                if path == '/containers/json':
                    assert query['all'] == 'true'
                    return self.say(case.containers)
                if path == '/images/json' or (path, query.get('type')) == ('/system/df', 'image'):
                    rows = [{'Id': i, 'RepoTags': x['tags'] or ['<none>:<none>'], 'Size': x['size'], 'SharedSize': 0} for i, x in case.images.items()]
                    return self.say(rows if path == '/images/json' else {'Images': rows, 'LayersSize': sum(r['Size'] for r in rows)})
                if (path, query.get('type')) == ('/system/df', 'build-cache'):
                    return self.say({'BuildCache': [{'ID': i, 'Size': x['size'], 'Shared': x.get('shared', False), 'InUse': x.get('busy', False),
                                                     'CreatedAt': stamp(x['used']), 'LastUsedAt': stamp(x['used'])} for i, x in case.cache.items()]})
                if (self.command, path) == ('POST', '/build/prune'):
                    wanted, = json.loads(query['filters'])['id']
                    parents = {x['from'] for x in case.cache.values() if x.get('from')}
                    gone = [i for i, x in case.cache.items() if re.search(wanted, i) and i not in parents and not x.get('busy') and not x.get('shared')]
                    return self.say({'CachesDeleted': gone or None, 'SpaceReclaimed': sum(case.cache.pop(i)['size'] for i in gone)})
                if self.command == 'DELETE' and path.startswith('/images/'):
                    i = path.removeprefix('/images/')
                    if any(c['ImageID'] == i for c in case.containers) or len(case.images[i]['tags']) > 1:
                        return self.say({'message': 'conflict: unable to delete ' + i}, 409)
                    del case.images[i]
                    return self.say([{'Deleted': i}])
                self.say({'message': 'page not found'}, 404)
            do_GET = do_POST = do_DELETE = handle_any

        class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
            daemon_threads = True

        path = os.path.join(self.home, 's.sock')
        server = Server(path, Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        for change in (mock.patch.dict(os.environ, ATS_DOCKER_SOCKET=path), mock.patch.object(ats_docker, '_others', lambda *_: False)):
            change.start()
            self.addCleanup(change.stop)

    def n(self, text):
        return text.ljust(25, '0')

    def build(self, service, number, size=100, fail=False, uses=()):
        """One build: a layer of its own, and the image of the service becomes another one."""
        tag = f'ats-{service}:latest'
        with ats_docker.watch(self.a, service, [tag]):
            for i in uses:
                self.cache[i]['used'] = time.time()
            self.cache[self.n(f'{service}{number}')] = {'size': size, 'used': time.time()}
            if fail:
                raise ValueError('exit code 1')
            for image in self.images.values():
                image['tags'] = [t for t in image['tags'] if t != tag]
            self.images[f'sha256:{service}{number}'] = {'tags': [tag], 'size': 1000}

    def test_keeps_what_the_present_and_the_previous_version_need(self):
        for number in range(1, 5):
            self.build('shop', number)
        shown = ats_docker.space(self.a)
        self.assertEqual((shown['clear']['images'], shown['clear']['cache'], shown['clear']['bytes']), (2, 2, 2200))
        done = ats_docker.tidy(self.a)['cleared']
        self.assertEqual((done['images'], done['cache'], done['bytes']), (2, 2, 2200))
        self.assertEqual(sorted(self.images), ['sha256:shop3', 'sha256:shop4'])
        self.assertEqual(sorted(self.cache), [self.n('shop3'), self.n('shop4')])
        self.assertEqual(ats_docker.tidy(self.a)['clear']['bytes'], 0)

    def test_a_layer_that_is_used_again_stays(self):
        self.build('shop', 1)
        for number in range(2, 5):
            self.build('shop', number, uses=[self.n('shop1')])
        ats_docker.tidy(self.a)
        self.assertEqual(sorted(self.cache), [self.n(x) for x in ('shop1', 'shop3', 'shop4')])

    def test_the_same_version_again_does_not_push_the_previous_one_out(self):
        for number in (1, 2, 3):
            self.build('shop', number)
        for _ in range(3):
            with ats_docker.watch(self.a, 'shop', ['ats-shop:latest']):
                self.cache[self.n('shop3')]['used'] = time.time()
        ats_docker.tidy(self.a)
        self.assertEqual(sorted(self.images), ['sha256:shop2', 'sha256:shop3'])
        self.assertEqual(sorted(self.cache), [self.n('shop2'), self.n('shop3')])

    def test_what_others_made_is_never_touched(self):
        self.cache['foreign'.ljust(25, 'x')] = {'size': 9, 'used': 5}
        self.images['sha256:immich'] = {'tags': ['immich:1'], 'size': 5}
        self.images['sha256:old-immich'] = {'tags': [], 'size': 5}
        for number in range(1, 4):
            self.build('shop', number)
            self.cache[f'between{number}'.ljust(25, 'x')] = {'size': 7, 'used': time.time()}
        self.services = []                               # even the service is gone
        before = set(self.cache) | set(self.images)
        ats_docker.tidy(self.a)
        gone = before - set(self.cache) - set(self.images)
        self.assertEqual(gone, {self.n(f'shop{x}') for x in (1, 2, 3)} | {f'sha256:shop{x}' for x in (1, 2, 3)})
        self.assertEqual(ats_docker.space(self.a)['cache'], {'bytes': 30, 'ats': 0, 'other': 30})
        self.assertFalse([x for x in self.asked if x[0] == 'DELETE' and not x[1].startswith('/images/sha256:shop') or 'volume' in x[1]])

    def test_nothing_is_claimed_when_somebody_else_built_at_the_same_time(self):
        with mock.patch.object(ats_docker, '_others', lambda *_: True):
            self.build('shop', 1)
        self.assertEqual(self.state()['cache'], {})
        self.assertEqual(list(self.state()['images']), ['sha256:shop1'])

    def test_an_image_in_use_or_with_another_name_stays(self):
        for number in range(1, 6):
            self.build('shop', number)
        self.containers = [{'ImageID': 'sha256:shop1', 'Image': 'ats-shop', 'State': 'exited'}]
        self.images['sha256:shop2']['tags'] = ['mine:keep']
        ats_docker.tidy(self.a)
        self.assertEqual(sorted(self.images), [f'sha256:shop{x}' for x in (1, 2, 4, 5)])

    def test_cache_another_piece_was_made_from_goes_after_it(self):
        for number in range(1, 5):
            self.build('shop', number)
        self.cache[self.n('shop2')]['from'] = self.n('shop1')
        self.assertEqual(ats_docker.tidy(self.a)['cleared']['cache'], 2)

    def test_layers_of_a_living_image_and_running_builds_stay(self):
        for number in range(1, 5):
            self.build('shop', number)
        self.cache[self.n('shop1')]['shared'] = self.cache[self.n('shop2')]['busy'] = True
        self.assertEqual(ats_docker.tidy(self.a)['cleared']['cache'], 0)

    def test_a_failed_build_does_not_count_as_a_version(self):
        self.build('shop', 1)
        self.build('shop', 2)
        for number in (3, 4):
            with self.assertRaises(ValueError):
                self.build('shop', number, fail=True)
        ats_docker.tidy(self.a)
        self.assertEqual(sorted(self.cache), [self.n('shop1'), self.n('shop2')])

    def test_pulled_images_only_when_ats_fetched_them(self):
        self.images['sha256:mine'] = {'tags': ['redis:7'], 'size': 1}
        with ats_docker.watch(self.a, 'shop', ['redis:7', 'postgres:16'], 0):
            self.images['sha256:pg16'] = {'tags': ['postgres:16'], 'size': 1}
        for number in (17, 18):
            with ats_docker.watch(self.a, 'shop', [f'postgres:{number}'], 0):
                self.images[f'sha256:pg{number}'] = {'tags': [f'postgres:{number}'], 'size': 1}
        ats_docker.tidy(self.a)
        self.assertEqual(sorted(self.images), ['sha256:mine', 'sha256:pg17', 'sha256:pg18'])

    def test_the_nightly_round_waits_for_its_days_unless_the_disk_is_full(self):
        for number in range(1, 5):
            self.build('shop', number)
        night = time.mktime(time.struct_time((2027, 1, 5, ats_docker.HOUR, 10, 0, 0, 5, -1)))
        disk = lambda percent: mock.patch.object(ats_docker, '_disk', lambda d: (100, percent, percent))
        with disk(50):
            self.assertEqual(ats_docker.round_(self.a, night)['images'], 0)
            self.assertEqual(len(self.images), 4)
            with ats_docker._change(self.a) as state:
                state['last'] = {'at': night - 3600}
            self.assertIsNone(ats_docker.round_(self.a, night))                      # once a night
            self.assertIsNone(ats_docker.round_(self.a, night + 6 * 3600))           # and only then
            for x in self.cache.values():
                x['used'] -= 8 * DAY
            self.age(8)
            self.assertEqual(ats_docker.round_(self.a, night + DAY)['images'], 2)
            self.assertEqual(len(self.cache), 2)
        for number in range(5, 7):
            self.build('shop', number)
        ats_docker.set_settings(self.a, {'on': False})
        with disk(90):
            self.assertIsNone(ats_docker.round_(self.a, night + 2 * DAY))
            ats_docker.set_settings(self.a, {'on': True, 'days': 30})
            self.assertEqual(ats_docker.round_(self.a, night + 2 * DAY)['images'], 2)

    def test_not_while_something_is_being_built(self):
        with ats_docker._building(self.a):
            with ats_docker._building(self.a):                                       # builds side by side are fine
                with self.assertRaises(ServiceOpError) as caught:
                    ats_docker.tidy(self.a)
        self.assertEqual(caught.exception.code, 'busy')

    def test_settings_are_checked(self):
        for bad in ({'on': 1}, {'days': 0}, {'days': 91}, {'days': True}, {'days': '7'}):
            with self.assertRaises(ServiceOpError):
                ats_docker.set_settings(self.a, bad)
        self.assertEqual(ats_docker.set_settings(self.a, {'days': 3})['days'], 3)

    def test_a_server_without_docker_builds_and_says_so(self):
        with mock.patch.dict(os.environ, ATS_DOCKER_SOCKET=self.home + '/nothing'):
            with ats_docker.watch(self.a, 'shop', ['ats-shop:latest']):
                pass
            self.assertFalse(ats_docker.space(self.a)['available'])
            with self.assertRaises(ServiceOpError):
                ats_docker.tidy(self.a)
            self.assertIsNone(ats_docker.round_(self.a))


def _real():
    try:
        with ats_docker.Engine():
            return subprocess.run(['docker', 'buildx', 'version'], capture_output=True).returncode == 0
    except (ats_docker.DockerError, OSError):
        return False


@unittest.skipUnless(_real(), 'needs a running Docker with buildx')
class Real(Case):
    """Images made from nothing, so that no network is needed."""
    TAG, OTHER = 'ats-space-test:latest', 'space-test-of-somebody-else:latest'

    def setUp(self):
        super().setUp()
        real = mock.patch.dict(os.environ, ATS_DOCKER_SOCKET='/var/run/docker.sock')     # other tests of the same run may have pointed it at nothing
        real.start()
        self.addCleanup(real.stop)
        self.addCleanup(subprocess.run, ['docker', 'rmi', '-f', self.TAG, self.OTHER], capture_output=True)
        self.services = ['space-test']

    def context(self, name, size):
        folder = os.path.join(self.home, name)
        os.makedirs(folder, exist_ok=True)
        with open(folder + '/Dockerfile', 'w') as f:
            f.write('FROM scratch\nCOPY data /data\n')
        with open(folder + '/data', 'wb') as f:
            f.write(os.urandom(size))
        return folder

    def build(self, tag, folder):
        subprocess.run(['docker', 'build', '-q', '-t', tag, folder], check=True, capture_output=True)

    def test_only_old_layers_of_ats_go(self):
        ours, theirs = self.context('ours', 10), self.context('theirs', 400000)
        self.build(self.OTHER, theirs)
        self.context('theirs', 300000)
        self.build(self.OTHER, theirs)                           # leaves old cache of somebody else's too
        with ats_docker.Engine() as d:
            before = d.cache()
        for turn in range(4):
            self.context('ours', 500000 + turn)
            with ats_docker.watch(self.a, 'space-test', [self.TAG]):
                self.build(self.TAG, ours)
        shown = ats_docker.space(self.a)
        self.assertGreaterEqual(shown['clear']['bytes'], 1000000)
        done = ats_docker.tidy(self.a)['cleared']
        self.assertGreaterEqual(done['bytes'], 1000000)
        with ats_docker.Engine() as d:
            after, images = d.cache(), d.images()
        self.assertEqual(set(before) - set(after), set())
        tags = {t for image in images.values() for t in image['tags']}
        self.assertLessEqual({self.TAG, self.OTHER}, tags)
        began = time.time()                                      # what is there now is built again out of the cache
        out = subprocess.run(['docker', 'build', '--progress', 'plain', '-t', self.TAG, ours], check=True, capture_output=True, text=True)
        self.assertIn('CACHED', out.stderr + out.stdout)
        self.assertLess(time.time() - began, 30)


if __name__ == '__main__':
    unittest.main()
