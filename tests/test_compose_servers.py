"""A Docker Compose app (docs/compose.md) changes servers, between disposable servers that really run (tests/machine.py)."""
import json
import os
import stat
import sys
import time
import unittest
import urllib.request

import fake_docker
import test_copies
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


def compose(case):
    for m in (case.home, case.cloud):
        m.tool('docker', fake_docker.TOOL % {'python': sys.executable})
        tool = m.root / 'bin/systemctl'                                            # this service starts the way its unit says
        tool.write_text(tool.read_text().replace("    else: command = ['python3', 'server.py']", "    elif 'docker compose' in get('ExecStart')[0]: command = get('ExecStart')[0].split()\n    else: command = ['python3', 'server.py']"))
    (case.world.origin / 'compose.yaml').write_text(FILE)
    case.world.push(1)


class MovedCompose(test_move.MoveCase):
    def setUp(self):
        super().setUp()
        compose(self)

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

    def test_an_app_from_the_store_moves_and_goes_on_there(self):
        made = self.home.api('store.install', {'app': 'memos', 'name': 'demo', 'domain': 'demo.example.com'})
        self.assertEqual(made['title'], 'Memos')
        (self.data(self.home) / 'data/memos.db').write_text('notes')
        self.move()
        self.one(self.cloud)
        self.assertEqual((self.data(self.cloud) / 'data/memos.db').read_text(), 'notes')
        self.assertEqual({x['id']: x['installed'][0]['name'] for x in self.cloud.api('store.list')['apps'] if x['installed']}, {'memos': 'demo'})
        self.assertEqual(self.cloud.api('services.get', {'name': 'demo'})['git']['branch'], 'main')
        self.assertTrue(self.cloud.api('store.update', {'name': 'demo'})['updated'])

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


class CopiedCompose(test_copies.CopyCase):
    def setUp(self):
        super().setUp()
        compose(self)
        self.home.api('services.deploy', dict(name='demo', domain='demo.example.com', repo_url=test_move.machine.REPO, runtime='compose', env={'SECRET': 'only-here'}))
        self.introduce()

    def beside(self, m):
        return sorted(p.name for p in (m.root / 'storage/database').iterdir() if 'demo' in p.name)

    def copied(self, m):
        """The notes in the copy that lies on a server where the app does not run, read as SQLite would after a power cut."""
        import shutil, sqlite3, tempfile
        for _ in range(20):
            with tempfile.TemporaryDirectory() as folder:
                try:
                    shutil.copytree(m.root / 'storage/database/demo/volumes/data', folder + '/x')
                    db = sqlite3.connect(folder + '/x/app.db')
                    self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0], 'ok')
                    return [r[0] for r in db.execute('SELECT n FROM notes ORDER BY n')]
                except (FileNotFoundError, shutil.Error):                          # a newer copy took its place while this one was read
                    time.sleep(.05)
        return []                                                                  # none yet

    def newer(self, writer, seconds=40):
        """Wait for a copy that holds what is saved now."""
        want = writer.saved[-1]
        self.until(lambda: want in self.copied(self.cloud), seconds, 'a newer copy')
        return want

    def take_over(self, m, ok=True):
        self.world.record[test_copies.SET] = {'primary': m.id, 'epoch': self.set(m)['epoch'] + 1}
        return m.api('copy.takeover', {'id': test_copies.SET, 'confirm': 'demo'}, ok=ok)

    def test_it_follows_and_the_two_change_places_and_back_without_losing_anything(self):
        writer = test_move.machine.Writer(self.world)
        about = self.home.api('copy.check', {'name': 'demo'})
        self.assertIn('since the last copy is missing', ' '.join(about['notes']))
        self.assertEqual((about['compose'], about['files']), (['demo'], []))
        made = self.copy()
        self.assertEqual((made['state'], made['role']), ('on', 'secondary'))
        self.one(self.home)
        self.assertFalse(self.cloud.running('demo'))
        self.newer(writer)
        calls = (self.home.state / 'docker/calls.log').read_text()
        self.assertIn(' pause\n', calls)
        self.assertEqual(calls.count(' pause\n'), calls.count(' unpause\n'))
        pg = self.cloud.root / 'storage/database/demo/volumes/pg'
        self.assertEqual([(s.st_uid, s.st_gid, stat.S_IMODE(s.st_mode)) for s in map(os.stat, (pg / 'PG_VERSION', pg))], [(70, 70, 0o600), (70, 70, 0o700)])
        for m in (self.home, self.cloud):
            self.assertLess(time.time() - self.set(m)['still']['demo']['at'], 60)
            self.assertLess(self.set(m)['still']['demo']['pause'], 5)
        self.assertEqual((self.beside(self.home), self.beside(self.cloud)), (['.demo.ats-still', 'demo'], ['.demo.ats-next', 'demo']))
        there = self.switch(self.cloud)
        self.one(self.cloud)
        self.assertFalse(self.home.running('demo'))
        time.sleep(1)
        self.until(lambda: writer.saved[-1] in self.state()['lite'], 10, 'the site')
        self.until(lambda: self.beside(self.home) == ['.demo.ats-next', 'demo'], 40, 'the old primary following')
        back = self.switch(self.home)
        self.one(self.home)
        writer.end()
        value = self.state()
        self.assertEqual(self.missing(writer.saved, value, ('lite', 'files')), {'lite': [], 'files': []})
        self.assertEqual((writer.two, value['secret']), (0, 'only-here'))
        self.assertGreater(len(writer.saved), 5)
        print(f"\n  Compose: there, away {there['away']} s, back: away {back['away']} s; {len(writer.saved)} writes, none lost")
        self.cloud.api('copy.stop', {'id': test_copies.SET})
        self.home.api('copy.stop', {'id': test_copies.SET})
        self.assertEqual((self.beside(self.home), self.beside(self.cloud)), (['demo'], []))
        self.assertEqual(self.missing(writer.saved, self.state(), ('lite', 'files')), {'lite': [], 'files': []})

    def test_after_a_power_cut_the_last_whole_copy_serves_and_the_old_data_is_kept(self):
        writer = test_move.machine.Writer(self.world, pause=.01)
        self.copy()
        want = self.newer(writer)
        time.sleep(1.5)                                                            # somewhere in the middle of a copy
        self.home.power_off()
        time.sleep(1)
        taken = self.take_over(self.cloud)
        self.assertEqual((taken['role'], taken['epoch']), ('primary', 2))
        self.until(lambda: self.world.visit()[0] == 200, 20, 'the site at the other server')
        writer.end()
        value = self.state()
        early = [n for n in writer.saved if n <= want]
        self.assertEqual(self.missing(early, value, ('lite', 'files')), {'lite': [], 'files': []})
        self.assertEqual(value['lite'], list(range(1, value['lite'][-1] + 1)) if writer.saved == list(range(1, len(writer.saved) + 1)) else value['lite'])
        after = test_move.machine.Writer(self.world, first=writer.n + 1000)
        self.home.boot()
        self.until(lambda: (self.set(self.home) or {}).get('role') == 'secondary', 60, 'the old primary stepping down')
        self.until(lambda: after.saved and self.set(self.home)['kept'] and after.saved[0] in self.copied(self.home), 60, 'the old primary following')
        self.assertFalse(self.home.running('demo'))
        kept = [test_move.machine.Path(p) for p in self.set(self.home)['kept']['paths']]
        self.assertEqual(len(kept), 1)
        self.assertTrue((kept[0] / 'volumes/data/uploads' / str(writer.saved[-1])).exists() or writer.saved[-1] in value['files'])
        self.until(lambda: not self.set(self.home)['reseed'], 30, 'the end of that round')
        self.switch(self.home)
        after.end()
        self.one(self.home)
        self.assertEqual(after.two, 0)
        self.assertEqual(self.missing(early + after.saved, self.state(), ('lite', 'files')), {'lite': [], 'files': []})

    def test_a_failed_switch_goes_on_where_it_was_and_the_copy_is_whole_again(self):
        writer = test_move.machine.Writer(self.world)
        self.copy()
        self.newer(writer)
        tool = self.cloud.root / 'bin/docker'
        good = tool.read_text()
        tool.write_text(good.replace("elif verb == 'up':", "elif verb == 'up': sys.exit('no space left on device')\nelif verb == 'up':"))
        self.switch(self.cloud, ok=False)
        self.until(lambda: self.world.visit()[0] == 200, 30, 'the site where it was')
        self.one(self.home)
        tool.write_text(good)
        self.newer(writer)
        self.switch(self.cloud)
        writer.end()
        self.assertEqual(writer.two, 0)
        self.assertEqual(self.missing(writer.saved, self.state(), ('lite', 'files')), {'lite': [], 'files': []})

    def test_what_stands_in_the_way_is_said_first(self):
        about = self.home.api('copy.check', {'name': 'demo'})
        self.assertEqual((about['problems'], self.cloud.api('copy.room.check', {'about': about})['problems']), ([], []))
        ask = lambda **more: ' '.join(self.cloud.api('copy.room.check', {'about': dict(about, **more)})['problems'])
        self.assertIn('different processors', ask(machine='riscv'))
        self.assertIn('room for its data twice', ask(size=10 ** 16))


if __name__ == '__main__':
    unittest.main()
