"""A Docker Compose app (docs/compose.md) changes servers, between disposable servers that really run (tests/machine.py)."""
import json
import os
import stat
import sys
import unittest
import urllib.request

import fake_docker
import test_move

FILE = '''services:
  web:
    build: .
    ports: [{target: 5000, published: "80", protocol: tcp}]
    environment: {SECRET: "${SECRET:?set it}"}
    volumes: [{type: volume, source: data, target: /data}]
    depends_on: {db: {condition: service_started}}
  db:
    image: postgres:16
    volumes: [{type: volume, source: pg, target: /var/lib/postgresql/data}]
volumes: {data: , pg: }
'''


class MovedCompose(test_move.MoveCase):
    def setUp(self):
        super().setUp()
        for m in (self.home, self.cloud):
            m.tool('docker', fake_docker.TOOL % {'python': sys.executable})
            tool = m.root / 'bin/systemctl'                                        # this service starts the way its unit says
            tool.write_text(tool.read_text().replace("    else: command = ['python3', 'server.py']", "    elif 'docker compose' in get('ExecStart')[0]: command = get('ExecStart')[0].split()\n    else: command = ['python3', 'server.py']"))
        (self.world.origin / 'compose.yaml').write_text(FILE)
        self.world.push(1)

    def data(self, m):
        return m.root / 'storage/database/demo/volumes'

    def test_an_app_moves_with_the_volumes_of_every_container_and_their_owners(self):
        self.home.api('services.deploy', dict(name='demo', domain='demo.example.com', repo_url=test_move.machine.REPO, runtime='compose', env={'SECRET': 'a$b "c"'}))
        port = self.home.api('services.get', {'name': 'demo'})['port']
        for n in range(1, 4):
            with urllib.request.urlopen(urllib.request.Request(f'http://127.0.0.1:{port}/{n}', method='POST'), timeout=5) as answer:
                self.assertEqual(json.load(answer), {'saved': n})
        self.assertEqual(os.stat(self.data(self.home) / 'pg/PG_VERSION').st_uid, 70)
        self.move()
        self.one(self.cloud)
        state = self.state()
        self.assertEqual((state['lite'], state['secret']), ([1, 2, 3], 'a$b "c"'))
        there = self.data(self.cloud) / 'pg'
        found = os.stat(there / 'PG_VERSION'), os.stat(there)
        self.assertEqual([(s.st_uid, s.st_gid, stat.S_IMODE(s.st_mode)) for s in found], [(70, 70, 0o600), (70, 70, 0o700)])
        got = self.cloud.api('services.get', {'name': 'demo'})
        self.assertEqual((got['runtime'], got['compose']['web'], got['compose']['volumes']), ('compose', 'web', ['data', 'pg']))
        self.assertFalse(json.loads((self.cloud.root / 'storage/api/demo/.ats.compose.json').read_text())['services']['db'].get('ports'))

    def calls(self, m):
        return (m.state / 'docker/calls.log').read_text()

    def test_a_push_whose_checks_passed_brings_that_commit_and_an_older_one_changes_nothing(self):
        home = self.home
        home.api('services.deploy', dict(name='demo', domain='demo.example.com', repo_url=test_move.machine.REPO, runtime='compose', env={'SECRET': 'x'}))
        checked, newest = self.world.push(2), self.world.push(3)
        head = lambda: test_move.machine.git(home.root / 'storage/api/demo', 'rev-parse', 'HEAD')
        send = lambda commit: home.api('webhook.deliver', {'name': 'demo', 'ref': 'refs/heads/main', 'commit': commit, 'delivery': commit[:9], 'exact': True})
        self.assertTrue(send(checked)['updated'])
        self.assertEqual(head(), checked)
        self.assertTrue(send(newest)['updated'])
        before = self.calls(home)
        self.assertFalse(send(checked)['updated'])                                 # its checks ended late: what runs is newer already
        self.assertEqual(head(), newest)
        self.assertNotRegex(self.calls(home)[len(before):], r' (build|up|down|stop|restart)\b')

    def test_a_failed_build_stops_nothing_and_a_backup_brings_everything_back(self):
        home = self.home
        home.api('services.deploy', dict(name='demo', domain='demo.example.com', repo_url=test_move.machine.REPO, runtime='compose', env={'SECRET': 'x'}))
        port = home.api('services.get', {'name': 'demo'})['port']

        def ask(n=None):
            with urllib.request.urlopen(urllib.request.Request(f'http://127.0.0.1:{port}/' + ('state' if n is None else str(n)), method='GET' if n is None else 'POST'), timeout=5) as answer:
                return json.load(answer)
        ask(1)
        process = (home.state / 'pid_demo').read_text()
        self.world.push(2)
        (home.state / 'docker/fail_build').write_text('VERSION = 2')
        failed = home.api('services.action', {'name': 'demo', 'action': 'update'}, ok=False)
        self.assertIn('was put back and kept running', failed['error'])
        self.assertEqual((ask()['version'], (home.state / 'pid_demo').read_text()), (1, process))
        (home.state / 'docker/fail_build').unlink()
        home.api('services.action', {'name': 'demo', 'action': 'update'})
        self.assertEqual(ask()['version'], 2)
        made = home.api('backups.create', {'name': 'demo'})
        calls = self.calls(home)
        self.assertLess(calls.index(' pause\n'), calls.index(' unpause\n'))
        ask(2)
        home.api('backups.restore', {'name': 'demo', 'filename': made['filename'], 'source': 'local', 'confirm': 'demo'}, ok=None)
        self.until(lambda: home.running('demo'), 20, 'the app')
        self.assertEqual((ask()['lite'], os.stat(self.data(home) / 'pg/PG_VERSION').st_uid), ([1], 70))
        refused = home.api('balance.start', {'name': 'demo'}, ok=False)
        self.assertIn('Compose app with its own volumes', refused['error'])
        home.api('services.delete', {'name': 'demo', 'confirm': 'demo', 'delete_files': True})
        self.assertIn(' down --volumes', self.calls(home))
        self.assertFalse((home.root / 'storage/database/demo').exists())

    def test_a_server_without_compose_is_no_place_for_it(self):
        self.home.api('services.deploy', dict(name='demo', domain='demo.example.com', repo_url=test_move.machine.REPO, runtime='compose', env={'SECRET': 'x'}))
        (self.cloud.root / 'bin/docker').write_text('#!/bin/sh\necho "docker: unknown command: docker compose" >&2; exit 1\n')
        about = self.home.api('move.check', {'name': 'demo'})
        self.assertEqual(about['problems'], [])
        self.assertIn('Docker Compose', ' '.join(self.cloud.api('move.room.check', {'about': about})['problems']))


if __name__ == '__main__':
    unittest.main()
