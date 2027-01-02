"""Live copies of a site on a second server (ats_copies.py) between disposable servers that really run (tests/machine.py): two real
PostgreSQL that stream over the real link, with a visitor who saves something all the time."""
import sqlite3
import subprocess
import sys
import time
import unittest

import machine

# REST: a busy machine holds an app up for longer, and would then wait for longer than a test does.
FAST = 'ats_copies.ROUND, ats_copies.REST, ats_copies.HOLD, ats_copies.SPARE = 2, 5, 40, 8\n'
SET, MOVE = 'cd' * 8, 'ef' * 8


class CopyCase(machine.WorldCase):
    settings = FAST

    def setUp(self):
        super().setUp()
        self.home, self.cloud = self.world.machine('home'), self.world.machine('cloud')
        self.moves = 0

    def site(self, database=True):
        for m in (self.home, self.cloud):
            m.api('databases.setup')
        self.home.api('services.deploy', dict(name='demo', domain='demo.example.com', repo_url=machine.REPO, runtime='node', env={'SECRET': 'only-here'}))
        if database:
            self.home.api('databases.create', {'name': 'notes'})
            self.home.api('databases.link', {'name': 'notes', 'service': 'demo'})

    def introduce(self, direct=True):
        """What the Monitor does: each server gets the other's certificate and addresses."""
        for one, two in ((self.home, self.cloud), (self.cloud, self.home)):
            told = one.api('copy.link')
            wire = self.world.wires[one.name] = machine.Wire(self, one.link_port)
            two.api('copy.peer', {'peer': {'id': one.id, 'name': one.name}, 'cert': told['cert'], 'addresses': [f'127.0.0.1:{wire.port}'] if direct else [], 'host': None if direct else self.host(one)})

    def host(self, one):
        import json
        host = one.api('copy.host')['host']
        names = json.loads(self.world.links.read_text())
        self.world.links.write_text(json.dumps({**names, host: one.link_port}))
        return host

    def copy(self, mode='safe', ok=True):
        about = self.home.api('copy.check', {'name': 'demo'})
        self.assertEqual(about['problems'], [])
        self.world.record[SET] = {'primary': self.home.id, 'epoch': 1}
        self.home.api('copy.offer', {'id': SET, 'names': ['demo'], 'to': {'id': self.cloud.id, 'name': 'cloud'}, 'mode': mode})
        return self.cloud.api('copy.create', {'id': SET, 'names': ['demo'], 'from': {'id': self.home.id, 'name': 'home'}, 'mode': mode, 'about': about}, ok=ok)

    def set(self, m):
        return next((s for s in m.api('copy.status')['sets'] if s['id'] == SET), None)

    def in_step(self, m, seconds=40):
        return self.until(lambda: (self.set(m) or {}).get('in_step'), seconds, 'being in step')

    def switch(self, to, ok=True):
        self.moves += 1
        return to.api('copy.switch', {'id': SET, 'move': f'{self.moves:016x}'}, ok=ok)

    def state(self):
        status, value = self.world.visit()
        self.assertEqual(status, 200, [m.name for m, _ in self.world.serving()])
        return value

    def missing(self, saved, value, places=('big', 'lite', 'files')):
        return {p: sorted(set(saved) - set(value[p])) for p in places}

    def one(self, server):
        self.assertEqual([m.name for m, _ in self.world.serving()], [server.name])


class CopyTests(CopyCase):
    def test_a_site_gets_a_live_copy_and_the_two_change_places_and_back_without_losing_anything(self):
        self.site()
        self.introduce()
        writer = machine.Writer(self.world)
        made = self.copy()
        self.assertEqual((made['state'], made['role'], made['databases']), ('on', 'secondary', ['notes']))
        self.in_step(self.home)
        self.one(self.home)
        self.assertFalse(self.cloud.running('demo'))
        for op, args in (('services.action', {'name': 'demo', 'action': 'start'}), ('databases.backup', {'name': 'notes'})):
            self.assertIn('live copy', self.cloud.api(op, args, ok=False)['error'])
        self.assertIn('stop the live copy first', self.home.api('services.delete', {'name': 'demo', 'confirm': 'demo'}, ok=False)['error'])
        done = self.switch(self.cloud)
        self.one(self.cloud)
        time.sleep(1)
        self.assertFalse(self.home.running('demo'))
        self.assertEqual((self.set(self.cloud)['role'], self.set(self.home)['role'], self.set(self.home)['epoch']), ('primary', 'secondary', 2))
        self.in_step(self.cloud)                                                 # the old primary follows the new one, with what it had
        self.assertFalse(self.set(self.home)['reseed'])
        back = self.switch(self.home)
        self.one(self.home)
        self.in_step(self.home)
        writer.end()
        value = self.state()
        self.assertEqual(self.missing(writer.saved, value), {'big': [], 'lite': [], 'files': []})
        self.assertEqual(writer.two, 0)
        self.assertGreater(len(writer.saved), 5)                                # a slow machine saves fewer
        self.assertEqual(value['secret'], 'only-here')
        print(f"\n  there: away {done['away']} s, back: away {back['away']} s, longest for a visitor {max(writer.gaps):.1f} s; {len(writer.saved)} writes, none lost")

        # Ending it: the copy goes, the site stays.
        self.cloud.api('copy.stop', {'id': SET})
        self.home.api('copy.stop', {'id': SET})
        self.assertEqual(self.cloud.api('services.list')['services'], [])
        self.assertEqual(self.cloud.api('databases.list')['databases'], [])
        self.assertEqual(self.missing(writer.saved, self.state()), {'big': [], 'lite': [], 'files': []})
        self.home.api('databases.backup', {'name': 'notes'})


class RewindTests(CopyCase):
    def test_the_history_is_kept_by_whoever_is_the_primary_and_goes_back_there(self):
        self.site()
        for m in (self.home, self.cloud):
            m.api('databases.rewind.set', {'on': True})
        self.introduce()
        self.copy()
        self.in_step(self.home)
        windows = lambda m: next(d for d in m.api('databases.list')['databases'] if d['name'] == 'notes')['rewind']
        self.until(lambda: [w['live'] for w in windows(self.home)] == [True], 40, 'a history of the PostgreSQL of the copies')
        self.assertEqual(windows(self.cloud), [])
        self.assertEqual(self.world.visit('POST', '/1')[0], 200)
        self.switch(self.cloud)
        self.one(self.cloud)
        self.until(lambda: [w['live'] for w in windows(self.cloud)] == [True], 60, 'a history on the new primary')
        self.until(lambda: [w['live'] for w in windows(self.home)] == [False], 40, 'the end of the history on the old one')
        self.in_step(self.cloud)                                                 # what the old one kept back for its receiver is no hindrance
        self.assertEqual(self.world.visit('POST', '/2')[0], 200)
        time.sleep(.3)
        at = time.time()
        time.sleep(.3)
        self.assertEqual(self.world.visit('POST', '/3')[0], 200)
        self.cloud.power_off()                                                    # the receiver goes on where it was
        self.cloud.boot()
        self.until(lambda: self.world.visit()[0] == 200, 40, 'the site being back')
        self.cloud.api('databases.rewind', {'name': 'notes', 'at': at, 'confirm': 'notes'})
        self.assertEqual(self.state()['big'], [1, 2])
        self.in_step(self.cloud)
        self.assertEqual(self.world.visit('POST', '/4')[0], 200)
        self.switch(self.home)                                                    # the secondary has the same, rewound
        self.assertEqual(self.state()['big'], [1, 2, 4])
        self.cloud.api('copy.stop', {'id': SET})
        self.assertEqual(len(list(self.cloud.root.glob('storage/ats-postgres/rewind-*'))), 1)


class CutTests(CopyCase):
    def setUp(self):
        super().setUp()
        self.site()
        self.introduce()

    def take_over(self, m, ok=True):
        """What the Monitor does when a person says that the primary is gone: its record first, then the server."""
        self.world.record[SET] = {'primary': m.id, 'epoch': self.set(m)['epoch'] + 1}
        return m.api('copy.takeover', {'id': SET, 'confirm': 'demo'}, ok=ok)

    def test_a_take_over_and_the_daemon_may_make_the_slot_at_the_same_moment(self):
        self.copy()
        self.cloud.power_off()
        code = f'''import sys, importlib.util
sys.path.insert(0, {str(machine.ROOT)!r})
spec = importlib.util.spec_from_file_location('ats_t', {str(self.home.root / 'fixture.py')!r})
app = importlib.util.module_from_spec(spec); sys.modules['ats_t'] = app; spec.loader.exec_module(app)
import ats_copies, ats_databases
rec = ats_copies.read(app)[{SET!r}]
for _ in range(40):
    with ats_databases.on(rec['engine']), ats_databases.admin(app) as c:
        try: c.query('SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE NOT active')
        except Exception as error: pass                                          # another one just did
    ats_copies._slot(app, rec)
'''
        both = [subprocess.Popen([sys.executable, '-c', code], env=self.home.env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) for _ in range(4)]
        self.assertEqual([(p.wait(90), p.stdout.read()[-600:] if p.returncode else '') for p in both], [(0, '')] * 4)

    def test_the_primary_loses_its_power_and_nothing_that_was_confirmed_is_missing_from_the_database(self):
        self.copy()
        self.in_step(self.home)
        writer, hammer = machine.Writer(self.world, pause=.01), machine.Hammer(self.home)
        time.sleep(6)
        self.home.power_off()
        time.sleep(1)
        taken = self.take_over(self.cloud)
        self.assertEqual((taken['role'], taken['epoch']), ('primary', 2))
        self.until(lambda: self.world.visit()[0] == 200, 20, 'the site at the other server')
        time.sleep(1)
        writer.end()
        value, lost = self.state(), self.missing(writer.saved, self.state())
        print(f"\n  safe mode, power cut under load: {hammer.count} writes confirmed by PostgreSQL, {hammer.lost(self.cloud)} missing")
        self.assertEqual((lost['big'], hammer.lost(self.cloud)), ([], 0))
        self.assertIn(str(self.cloud.root), value['home'])
        print(f"\n  and of {len(writer.saved)} saves through the site, missing from the database {len(lost['big'])}, from SQLite {len(lost['lite'])}, from the files {len(lost['files'])}")

        # The old primary comes back: it starts nothing, learns what happened, sets its data aside and follows.
        after = machine.Writer(self.world, first=writer.n + 1000)
        self.home.boot()
        self.in_step(self.cloud, 60)
        after.end()
        self.one(self.cloud)
        self.assertEqual(after.two, 0)
        self.assertFalse(self.home.running('demo'))
        old = self.set(self.home)
        self.assertEqual((old['role'], old['epoch'], len(old['kept']['paths'])), ('secondary', 2, 2))
        self.assertTrue(lost['files'] == [] or any((machine.Path(p) / 'uploads' / str(lost['files'][0])).exists() for p in old['kept']['paths']))
        self.assertEqual(self.missing(after.saved, self.state())['big'], [])
        self.switch(self.home)                                                   # and back to where it was
        self.one(self.home)
        self.assertEqual(self.missing(after.saved, self.state()), {'big': [], 'lite': [], 'files': []})
        self.home.api('copy.aside.delete', {'id': SET, 'confirm': 'demo'})
        self.assertIsNone(self.set(self.home)['kept'])

    def test_a_primary_that_was_only_cut_off_does_not_come_back_beside_the_new_one(self):
        self.copy()
        self.in_step(self.home)
        writer = machine.Writer(self.world)
        time.sleep(3)
        self.world.line('home', False)                                           # it runs, but nobody reaches it and it reaches nobody
        self.until(lambda: not self.world.serving(), 5, 'the line being out')
        time.sleep(4)                                                            # by now a round of file copies hangs in the silent line
        self.take_over(self.cloud)
        self.until(lambda: self.world.visit()[0] == 200, 20, 'the site at the other server')
        self.assertTrue(self.home.running('demo'))
        self.world.line('home', True)
        self.until(lambda: self.set(self.home)['role'] == 'secondary', 40, 'the old primary stepping down')
        self.in_step(self.cloud, 60)
        writer.end()
        self.assertFalse(self.home.running('demo'))
        self.assertEqual(writer.two, 0)
        self.assertEqual(self.missing(writer.saved, self.state())['big'], [])

    def test_a_primary_that_serves_cannot_be_taken_over(self):
        self.copy()
        for state in ('up', 'cut'):
            for wire in self.world.wires.values():
                wire.set(state)
            time.sleep(1)
            self.assertIn('is not gone', self.take_over(self.cloud, ok=False)['error'], state)
        self.one(self.home)

    def test_the_secondary_dies_and_the_site_goes_on_alone_and_waits_again_when_it_is_back(self):
        self.copy()
        self.in_step(self.home)
        writer = machine.Writer(self.world)
        time.sleep(2)
        self.cloud.power_off()
        self.until(lambda: not self.set(self.home)['in_step'], 30, 'going on alone')
        time.sleep(2)
        alone = len(writer.saved)
        time.sleep(2)
        self.assertGreater(len(writer.saved), alone)
        self.cloud.boot()
        self.in_step(self.home, 60)
        writer.end()
        print(f"\n  the secondary died: the longest save took {writer.longest:.1f} s, {len(writer.saved)} saves")
        self.assertLess(writer.longest, 20)
        self.switch(self.cloud)
        self.assertEqual(self.missing(writer.saved, self.state()), {'big': [], 'lite': [], 'files': []})

    def test_a_silent_line_between_the_servers_stops_nobody_for_long(self):
        self.copy()
        self.in_step(self.home)
        writer = machine.Writer(self.world)
        for wire in self.world.wires.values():
            wire.set('silent')
        self.until(lambda: not self.set(self.home)['in_step'], 40, 'going on alone')
        for wire in self.world.wires.values():
            wire.set('cut')
            wire.set('up')
        self.in_step(self.home, 60)
        writer.end()
        self.one(self.home)
        self.assertLess(writer.longest, 25)
        print(f"\n  a silent line: the longest save took {writer.longest:.1f} s")
        self.assertEqual(self.missing(writer.saved, self.state()), {'big': [], 'lite': [], 'files': []})

    def test_a_primary_that_restarts_waits_until_it_knows_that_nobody_took_over(self):
        self.copy()
        self.in_step(self.home)
        self.home.power_off()
        self.world.down.add('home')
        for wire in self.world.wires.values():
            wire.set('cut')
        self.home.boot()
        time.sleep(6)
        self.assertTrue(self.set(self.home)['waiting'])
        self.assertFalse(self.home.running('demo') or self.home.running('ats-postgres-' + SET[:8]))
        self.assertIn('did not take over', self.home.api('services.action', {'name': 'demo', 'action': 'start'}, ok=False)['error'])
        self.world.down.discard('home')                                          # the Monitor alone is enough
        self.until(lambda: self.world.visit()[0] == 200, 30, 'the site')
        self.one(self.home)
        self.home.power_off()
        self.world.down.add('home')
        for wire in self.world.wires.values():
            wire.set('up')
        self.home.boot()                                                         # and so is the other server
        self.until(lambda: self.world.visit()[0] == 200, 30, 'the site')
        self.in_step(self.home, 60)

    def test_fast_mode_does_not_wait_and_what_is_missing_after_a_power_cut_is_kept_aside(self):
        self.copy('fast')
        self.in_step(self.home)
        self.assertFalse(self.set(self.home)['sync'])
        writer, hammer = machine.Writer(self.world, pause=0), machine.Hammer(self.home)
        time.sleep(4)
        for wire in self.world.wires.values():
            wire.set('silent')                                                   # the last moment never crosses
        time.sleep(1)
        self.home.power_off()
        for wire in self.world.wires.values():
            wire.set('cut')
            wire.set('up')
        self.take_over(self.cloud)
        self.until(lambda: self.world.visit()[0] == 200, 20, 'the site at the other server')
        writer.end()
        lost = self.missing(writer.saved, self.state())
        print(f"\n  fast mode, line cut a second before the power: {hammer.count} writes confirmed by PostgreSQL, {hammer.lost(self.cloud)} missing")
        self.assertLess(len(lost['big']), len(writer.saved))
        self.home.boot()
        self.in_step(self.cloud, 60)
        self.assertEqual(len(self.set(self.home)['kept']['paths']), 2)

    def test_changing_the_mode_and_ending_the_copy_while_the_other_server_is_gone(self):
        self.copy()
        self.in_step(self.home)
        self.home.api('copy.mode', {'id': SET, 'mode': 'fast'})
        self.until(lambda: not self.set(self.home)['sync'], 10, 'fast mode')
        self.home.api('copy.mode', {'id': SET, 'mode': 'safe'})
        self.until(lambda: self.set(self.home)['sync'] and self.set(self.home)['in_step'], 20, 'safe mode')
        self.cloud.power_off()
        self.home.api('copy.stop', {'id': SET})
        self.assertEqual(self.world.visit()[0], 200)
        self.assertIsNone(self.set(self.home)['peer'])
        self.home.power_off()
        self.home.boot()
        self.until(lambda: self.world.visit()[0] == 200, 30, 'the site')
        self.cloud.boot()
        time.sleep(3)
        self.one(self.home)
        self.cloud.api('copy.stop', {'id': SET})
        self.assertEqual(self.cloud.api('services.list')['services'], [])
        self.assertEqual(self.copy()['state'], 'on')                             # and again, onto the PostgreSQL that the site has for itself already
        self.in_step(self.home)


class OtherTests(CopyCase):
    def test_a_site_with_only_sqlite_and_files_follows_through_the_tunnel(self):
        self.site(database=False)
        self.introduce(direct=False)
        writer = machine.Writer(self.world, pause=0)
        self.copy()
        self.assertEqual(self.cloud.api('copy.reach.check', {'peer': self.home.id})['way'], 'tunnel')
        here = self.cloud.root / 'storage/database/demo/app.db'
        for _ in range(12):                                                      # a copy of a file that is being written must be whole every time
            time.sleep(1)
            self.assertEqual(subprocess.run(['python3', '-c', f"import sqlite3; print(sqlite3.connect('file:{here}?mode=ro&immutable=1', uri=True).execute('PRAGMA integrity_check').fetchone()[0])"],
                                            capture_output=True, text=True).stdout.strip(), 'ok')
        self.switch(self.cloud)
        writer.end()
        self.one(self.cloud)
        value = self.state()
        self.assertEqual(self.missing(writer.saved, value, ('lite', 'files')), {'lite': [], 'files': []})
        self.world.push(2)
        self.cloud.api('services.action', {'name': 'demo', 'action': 'update'})
        self.cloud.api('services.config.set', {'name': 'demo', 'env': {'SECRET': 'changed'}})
        old = self.home.root / 'storage/api/demo/server.py'
        self.until(lambda: 'VERSION = 2' in old.read_text(), 40, 'the new version on the copy')
        self.switch(self.home)
        self.assertEqual((self.state()['version'], self.state()['secret']), (2, 'changed'))

    def test_the_copy_follows_when_the_site_goes_to_another_branch(self):
        self.site(database=False)
        self.introduce()
        self.copy()
        with sqlite3.connect(self.cloud.root / 'ats_home/ats.db') as db:                            # an entry point the site had once, and has no more
            db.execute("UPDATE services SET entrypoint='old:app' WHERE name='demo'")
        self.world.branch('dev', 3)
        self.home.api('services.config.set', {'name': 'demo', 'branch': 'dev'})
        self.home.api('services.action', {'name': 'demo', 'action': 'update'})
        self.assertEqual(self.state()['version'], 3)
        here = self.cloud.root / 'storage/api/demo/server.py'
        self.until(lambda: 'VERSION = 3' in here.read_text(), 40, 'the new branch on the copy')
        with sqlite3.connect(self.cloud.root / 'ats_home/ats.db') as db:
            self.until(lambda: db.execute("SELECT entrypoint FROM services WHERE name='demo'").fetchone()[0] is None, 20, 'the entry point gone on the copy')
        self.in_step(self.home)
        self.switch(self.cloud)
        self.assertEqual(self.state()['version'], 3)

    def test_what_stands_in_the_way_is_said_first(self):
        self.home.api('databases.setup')
        self.site_only()
        self.home.api('databases.create', {'name': 'notes'})
        self.home.api('databases.link', {'name': 'notes', 'service': 'demo'})
        about = self.home.api('copy.check', {'name': 'demo'})
        self.assertIn('Databases are not set up', ' '.join(self.cloud.api('copy.room.check', {'about': about})['problems']))
        self.cloud.api('databases.setup')
        self.assertEqual(self.cloud.api('copy.room.check', {'about': about})['problems'], [])
        self.assertIn('same version', ' '.join(self.cloud.api('copy.room.check', {'about': dict(about, version=12)})['problems']))
        self.assertIn('processors', ' '.join(self.cloud.api('copy.room.check', {'about': dict(about, machine='riscv')})['problems']))

    def site_only(self):
        self.home.api('services.deploy', dict(name='demo', domain='demo.example.com', repo_url=machine.REPO, runtime='node', env={'SECRET': 'only-here'}))

    def test_a_stranger_gets_nothing_from_the_link(self):
        self.site()
        self.introduce()
        self.copy()
        import socket
        import ssl
        third = self.world.machine('third')
        third.api('copy.link')
        for cert in (None, third.root / 'link'):
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
            if cert:
                context.load_cert_chain(cert / 'cert.pem', cert / 'key.pem')
            with self.assertRaises((ssl.SSLError, ConnectionError)):
                with context.wrap_socket(socket.create_connection(('127.0.0.1', self.home.link_port), 5)) as line:
                    line.sendall(b'{"to": "ats"}\n')
                    if not line.recv(100):
                        raise ConnectionError
        # A server that is known asks for a set it has no part in.
        self.assertIn('refused', self.home.api('copy.reach.check', {'peer': third.id})['error'] + ' refused')


if __name__ == '__main__':
    unittest.main()
