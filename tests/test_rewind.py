"""Rewind (docs/rewind.md): a real PostgreSQL, a real receiver of its changes, and going back to chosen moments."""
import os
import random
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

from database_env import DatabaseCase, missing, until

import ats_databases
import ats_pgwire as pg
import ats_rewind


class RewindCase(DatabaseCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        room = mock.patch.object(ats_rewind, 'floor', return_value=1)            # the test machine's disk is not the subject
        room.start()
        cls.addClassCleanup(room.stop)

    def setUp(self):
        self.addCleanup(self.op, 'rewind.set', on=False)

    def make(self, name):
        shown = self.op('create', name=name)['shown_once']
        self.addCleanup(self.remove, name)
        return shown

    def remove(self, name):
        for d in self.op('list')['databases']:
            if d['name'] == name:
                for s in d['services']:
                    self.op('unlink', name=name, service=s['name'])
                self.op('delete', name=name, confirm=name)

    def connect(self, shown):
        rest = shown['url'].split('://', 1)[1]
        (u, p), (address, d) = rest.split('@')[0].split(':'), rest.split('@')[1].split('/')
        return pg.Connection('127.0.0.1', int(address.split(':')[1]), u, d, p, timeout=20)

    def put(self, shown, text):
        """Write a line, and say when that was done: a moment at which it is there and nothing after it."""
        with self.connect(shown) as c:
            c.query('CREATE TABLE IF NOT EXISTS lines(n serial PRIMARY KEY, x text)')
            c.query('INSERT INTO lines(x) VALUES ($1)', [text])
        time.sleep(.3)
        at = time.time()
        time.sleep(.3)
        return at

    def lines(self, shown):
        with self.connect(shown) as c:
            return [r[0] for r in c.query('SELECT x FROM lines ORDER BY n').rows]

    def inside(self, name):
        """What a database holds, whoever may sign in to it."""
        d = ats_databases.find(self.a, name)
        with ats_databases.at(self.a, d), ats_databases.admin(self.a, d['pg']) as c:
            return [r[0] for r in c.query('SELECT x FROM lines ORDER BY n').rows]

    def state(self):
        return self.op('list')['engine']['rewind']

    def runs(self):
        return ats_rewind.read(self.a)[ats_rewind._key(ats_databases._main(self.a))]['runs']


class RewindTests(RewindCase):
    def test_a_database_goes_back_to_a_chosen_moment_beside_the_current_one_and_in_its_place(self):
        shown, other = self.make('shop'), self.make('other')
        self.put(shown, 'before it was on')
        self.op('rewind.set', on=True, days=3, gigabytes=5)
        state = self.state()
        self.assertEqual((state['on'], state['days'], state['gigabytes'], state['problem']), (True, 3, 5, None))
        self.assertEqual(len(state['windows']), 1)
        one = self.put(shown, 'one')
        two = self.put(shown, 'two')
        self.put(other, 'not touched')
        with self.connect(shown) as c:
            c.query('DELETE FROM lines')                                          # the mistake
        out = self.op('rewind', name='shop', at=two, into='shop-then')
        self.addCleanup(self.remove, 'shop-then')
        self.assertEqual(self.inside('shop-then'), ['before it was on', 'one', 'two'])
        self.assertEqual(self.lines(shown), [], 'the current one stays as it is')
        self.assertLessEqual(out['last_change'], two)
        live = self.connect(shown)                                                # an app that is connected does not stop it
        out = self.op('rewind', name='shop', at=one, confirm='shop')
        live.close()
        self.assertEqual(self.lines(shown), ['before it was on', 'one'])          # with the same secret
        self.assertEqual(self.lines(other), ['not touched'])
        self.put(shown, 'goes on')                                                # and it can be written to
        before = next(b for b in self.op('backups', name='shop')['backups'] if b['reason'] == 'before rewind')
        self.assertEqual(before['filename'], out['before'])
        self.op('restore', name='shop', backup_id=before['id'], confirm='shop')
        self.assertEqual(self.lines(shown), [], 'undone')
        self.op('rewind', name='shop', at=two, confirm='shop')                    # the history goes on across all of that
        self.assertEqual(self.lines(shown), ['before it was on', 'one', 'two'])
        left = [x for x in os.listdir(os.path.dirname(ats_databases._main(self.a)['data'])) if x.startswith('.ats')]
        self.assertEqual(left, [])

    def test_any_moment_while_four_write_at_once_holds_exactly_what_was_written_by_then(self):
        shown = self.make('load')
        with self.connect(shown) as c:
            c.query('CREATE TABLE t(n int PRIMARY KEY)')
        self.op('rewind.set', on=True)
        done, halt = [], threading.Event()

        def write(first):
            with self.connect(shown) as c:
                n = first
                while not halt.is_set():
                    began = time.time()
                    c.query('INSERT INTO t VALUES ($1)', [n])
                    done.append((n, began, time.time()))
                    n += 4
        writers = [threading.Thread(target=write, args=(i,)) for i in range(4)]
        for w in writers:
            w.start()
        time.sleep(2)
        moments = []
        for _ in range(3):
            moments.append(time.time())
            time.sleep(random.uniform(.2, .9))
        halt.set()
        for w in writers:
            w.join()
        for at in moments:
            self.op('rewind', name='load', at=at, into='then')
            d = ats_databases.find(self.a, 'then')
            with ats_databases.admin(self.a, d['pg']) as c:
                held = {int(r[0]) for r in c.query('SELECT n::text FROM t').rows}
            self.remove('then')
            self.assertEqual([n for n, began, end in done if end <= at and n not in held], [], 'answered before that moment, and missing')
            self.assertEqual([n for n, began, end in done if began > at and n in held], [], 'written after that moment, and there')
            self.assertGreater(len(held), 20)

    def test_what_cannot_be_reached_is_refused_and_changes_nothing(self):
        shown = self.make('notes')
        early = self.put(shown, 'a')
        self.assertIn('not turned on', self.refused('conflict', 'rewind', name='notes', at=early, into='x'))
        self.op('rewind.set', on=True)
        self.assertIn('no history of that moment', self.refused('notfound', 'rewind', name='notes', at=early, into='x'))
        at = self.put(shown, 'b')
        self.assertIn('has passed', self.refused('validation', 'rewind', name='notes', at=time.time() + 60, into='x'))
        for bad in ('yesterday', True, None, -5):
            self.refused('validation', 'rewind', name='notes', at=bad, into='x')
        self.refused('validation', 'rewind', name='notes', at=at, confirm='wrong')
        self.refused('conflict', 'rewind', name='notes', at=at, into='notes')
        younger = self.make('younger')
        self.put(younger, 'c')
        self.assertIn('did not exist yet', self.refused('notfound', 'rewind', name='younger', at=at, into='x'))
        self.assertGreater(next(d for d in self.op('list')['databases'] if d['name'] == 'younger')['rewind'][0]['from'], at)
        self.assertEqual(self.lines(shown), ['a', 'b'])
        self.assertNotIn('x', [d['name'] for d in self.op('list')['databases']])

    def test_the_users_of_a_linked_service_keep_working_after_it(self):
        shown = self.make('app')
        self.op('rewind.set', on=True)
        at = self.put(shown, 'then')
        d = ats_databases.find(self.a, 'app')
        role, values = ats_databases.grant(self.a, d, 'later', 'read', 'DATABASE_URL', False)      # a user that did not exist at that moment
        self.put(shown, 'now')
        self.op('rewind', name='app', at=at, confirm='app')
        with self.connect({'url': values['DATABASE_URL']}) as c:
            self.assertEqual(c.query('SELECT x FROM lines').rows, [['then']])
        ats_databases._forget_link(self.a, d, role)

    def test_a_hole_in_the_chain_starts_a_new_one_and_the_old_part_still_works(self):
        shown = self.make('holes')
        self.op('rewind.set', on=True)
        first = self.put(shown, 'first')
        ats_rewind.tick(self.a)
        self.systemd.stop('ats-rewind')
        lost = self.put(shown, 'nobody saw this')
        with ats_databases.admin(self.a) as c:                                    # PostgreSQL gave up on the receiver
            c.query("SELECT pg_drop_replication_slot('ats_rewind')")
            c.query('SELECT pg_switch_wal()')
        ats_rewind.tick(self.a)
        self.assertEqual(len(self.runs()), 2)
        windows = self.state()['windows']
        self.assertEqual([w['live'] for w in windows], [False, True])
        self.assertTrue(windows[0]['until'] < lost < windows[1]['from'])
        self.refused('notfound', 'rewind', name='holes', at=lost, into='x')
        self.op('rewind', name='holes', at=min(first, windows[0]['until']), into='earlier')
        self.addCleanup(self.remove, 'earlier')
        self.assertEqual(self.inside('earlier'), ['first'])
        last = self.put(shown, 'last')
        self.op('rewind', name='holes', at=last, into='later')
        self.addCleanup(self.remove, 'later')
        self.assertEqual(self.inside('later'), ['first', 'nobody saw this', 'last'])

    def test_the_last_moment_of_a_chain_that_ended_can_be_reached(self):
        shown = self.make('ended')
        self.op('rewind.set', on=True)
        self.put(shown, 'the last thing')
        ats_rewind.tick(self.a)
        with ats_rewind.lock(self.a):
            e = ats_databases._main(self.a)
            ats_rewind._close(self.a, e, ats_rewind._state(self.a, e))
        until_ = self.runs()[-1]['until']
        self.op('rewind', name='ended', at=until_, into='end')                    # nothing was written after it, so there is no change to stop at
        self.addCleanup(self.remove, 'end')
        self.assertEqual(self.inside('end'), ['the last thing'])

    def test_finished_files_are_packed_and_the_receiver_goes_on_after_a_restart(self):
        shown = self.make('busy')
        self.op('rewind.set', on=True)
        at = self.put(shown, 'x')
        for _ in range(3):
            with ats_databases.admin(self.a) as c:
                c.query('SELECT pg_switch_wal()')
            self.put(shown, 'more')
        e, run = ats_databases._main(self.a), self.runs()[-1]
        self.assertTrue(until(lambda: len([x for x in ats_rewind._files(e, run) if not x.endswith('.partial')]) >= 3))
        ats_rewind.tick(self.a)
        files = ats_rewind._files(e, run)
        self.assertEqual([x for x in files if ats_rewind.WHOLE.fullmatch(x)], [])
        self.assertGreaterEqual(len([x for x in files if x.endswith('.gz')]), 3)
        self.assertLess(ats_rewind._size(os.path.join(ats_rewind._run_folder(e, run), 'wal')), 3 * ats_rewind.SEGMENT)
        self.systemd.stop('ats-rewind')
        self.op('engine', action='restart')
        ats_rewind.tick(self.a)
        late = self.put(shown, 'after the restart')
        self.assertEqual(len(self.runs()), 1, 'the same chain')
        for moment, expected in ((at, ['x']), (late, ['x', 'more', 'more', 'more', 'after the restart'])):
            self.op('rewind', name='busy', at=moment, into='look')
            self.assertEqual(self.inside('look'), expected)
            self.remove('look')

    def test_it_keeps_to_its_days_and_its_space(self):
        shown = self.make('kept')
        self.op('rewind.set', on=True, days=1)
        e = ats_databases._main(self.a)
        for n in range(2):
            self.put(shown, str(n))
            with ats_rewind.lock(self.a):
                state = ats_rewind._state(self.a, e)
                ats_rewind._base(self.a, e, state, state['runs'][-1])
            with ats_databases.admin(self.a) as c:
                c.query('SELECT pg_switch_wal()')
        bases = self.runs()[-1]['bases']
        self.assertEqual(len(bases), 3)
        with ats_rewind.lock(self.a):
            state = ats_rewind._state(self.a, e)
            self.assertIsNone(ats_rewind._tidy(self.a, e, state, bases[1]['at'] + 86400 + .001))       # the second is older than a day, so the first is not needed
        self.assertEqual([b['dir'] for b in self.runs()[-1]['bases']], [b['dir'] for b in bases[1:]])
        kept = [x for x in ats_rewind._files(e, self.runs()[-1])]
        self.assertTrue(all(x[8:24] >= bases[1]['wal'][8:24] for x in kept), kept)
        at = self.put(shown, 'end')
        self.op('rewind', name='kept', at=at, into='kept2')                       # what is left is enough
        self.addCleanup(self.remove, 'kept2')
        self.assertEqual(self.inside('kept2'), ['0', '1', 'end'])
        with mock.patch.object(ats_rewind, 'GIB', ats_rewind._size(ats_rewind.folder(e)) // 10 - 4096):      # the limit is 10 of these
            ats_rewind.tick(self.a)
        self.assertEqual(len(self.runs()[-1]['bases']), 1)
        with mock.patch.object(ats_rewind, 'GIB', 200_000):
            problems = ats_rewind.tick(self.a)
        self.assertIn('too little', list(problems.values())[0])
        self.assertFalse(self.systemd.active('ats-rewind'))
        self.assertIn('too little', self.state()['problem'])
        ats_rewind.tick(self.a)
        self.assertIsNone(self.state()['problem'])
        self.assertTrue(self.systemd.active('ats-rewind'))

    def test_a_full_disk_stops_the_history_and_not_the_databases(self):
        shown = self.make('full')
        self.op('rewind.set', on=True)
        self.put(shown, 'a')
        with mock.patch.object(ats_rewind, 'floor', return_value=1 << 60):
            problems = ats_rewind.tick(self.a)
            self.assertIn('nearly full', list(problems.values())[0])
            with ats_databases.admin(self.a) as c:
                self.assertEqual(c.query('SELECT 1 FROM pg_replication_slots').rows, [], 'PostgreSQL keeps nothing back for it')
            alerts = self.a.db.query("SELECT message FROM ops_alerts WHERE alert_key='databases:rewind' AND active=1", fetch_all=True)
            self.assertIn('nearly full', alerts[0]['message'])
            self.assertIn('Make room', self.refuse_on())
        ats_rewind.tick(self.a)
        self.assertEqual(self.a.db.query("SELECT 1 FROM ops_alerts WHERE alert_key='databases:rewind' AND active=1", fetch_all=True), [])
        self.assertEqual(self.lines(shown), ['a'])

    def refuse_on(self):
        ats_databases._save_engine(self.a, rewind={'on': False, 'days': 7, 'gigabytes': 10})
        try:
            return self.refused('conflict', 'rewind.set', on=True)
        finally:
            ats_databases._save_engine(self.a, rewind={'on': True, 'days': 7, 'gigabytes': 10})

    def test_turning_it_off_removes_everything_of_it(self):
        self.op('rewind.set', on=True)
        e = ats_databases._main(self.a)
        self.assertTrue(os.path.isdir(ats_rewind.folder(e)))
        self.assertEqual(os.stat(ats_rewind.folder(e)).st_mode & 0o777, 0o700)
        self.op('rewind.set', on=False)
        self.assertFalse(os.path.exists(ats_rewind.folder(e)))
        self.assertFalse(self.systemd.active('ats-rewind'))
        self.assertFalse(os.path.exists(self.a._unit_path('ats-rewind')))
        self.assertEqual(ats_rewind.read(self.a), {})
        with ats_databases.admin(self.a) as c:
            self.assertEqual(c.query('SELECT 1 FROM pg_replication_slots').rows, [])
        for bad in ({'days': 0}, {'days': 31}, {'gigabytes': 0}, {'days': True}, {'on': 'yes'}, {'what': 1}):
            self.refused('validation', 'rewind.set', **bad)

    def test_the_receiver_gets_in_without_a_password_and_nobody_else_does(self):
        self.op('rewind.set', on=True)
        e = ats_databases._main(self.a)
        import subprocess
        for user, role in (('nobody', 'ats_archive'), ('postgres', 'ats_copy')):
            done = subprocess.run(['runuser', '-u', user, '--', e['bin'] + '/pg_receivewal', '-h', ats_databases.main_socket_dir(), '-p', str(e['port']), '-U', role, '--no-password', '--no-loop', '-D', '/tmp'],
                                  capture_output=True, text=True, timeout=20, cwd='/')
            self.assertNotEqual(done.returncode, 0)
        with ats_databases.admin(self.a) as c:
            self.assertEqual(c.query("SELECT rolsuper, rolcreaterole, rolpassword IS NULL FROM pg_authid WHERE rolname='ats_archive'").rows[0], [False, False, True])


class NewPrimaryTests(unittest.TestCase):
    """A second server that has just become the primary (a live copy that changed places), with a lot still to write to its disk."""
    def setUp(self):
        if missing():
            self.skipTest(missing())
        self.dir = tempfile.mkdtemp(prefix='ats-new-primary-')
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        shutil.chown(self.dir, 'postgres')

    def tool(self, name, *argv):
        r = subprocess.run([os.path.join(ats_databases.bindir(), name), *argv], user='postgres', group='postgres', extra_groups=[], cwd=self.dir, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE if name != 'pg_ctl' else subprocess.DEVNULL, text=True, timeout=90)
        self.assertEqual(r.returncode, 0, (name, argv, r.stderr))

    def start(self, which):
        self.tool('pg_ctl', '-D', which, '-l', which + '.log', '-w', 'start')
        self.addCleanup(subprocess.run, [os.path.join(ats_databases.bindir(), 'pg_ctl'), '-D', which, '-m', 'immediate', 'stop'], user='postgres', group='postgres', extra_groups=[], cwd=self.dir, capture_output=True)

    def ask(self, port, sql, look=None):
        with pg.Connection(self.dir, port, 'postgres', 'postgres', timeout=60) as c:
            return look(c) if look else c.query(sql).rows

    def test_a_power_cut_right_after_it_is_no_reason_for_a_new_chain(self):
        self.tool('initdb', '-D', 'a', '-A', 'trust', '--no-sync')
        with open(os.path.join(self.dir, 'a', 'postgresql.conf'), 'a') as f:
            f.write(f"port = 5601\nunix_socket_directories = '{self.dir}'\nlisten_addresses = ''\nshared_buffers = 128MB\ncheckpoint_timeout = 1h\nmax_wal_size = 10GB\n")
        self.start('a')
        self.tool('pg_basebackup', '-h', self.dir, '-p', '5601', '-D', 'b', '-R', '-c', 'fast')
        with open(os.path.join(self.dir, 'b', 'postgresql.conf'), 'a') as f:
            f.write('port = 5602\n')
        self.start('b')
        self.ask(5601, "CREATE TABLE t AS SELECT g, repeat('x', 500) FROM generate_series(1, 100000) g")
        end = self.ask(5601, 'SELECT pg_current_wal_lsn()::text')[0][0]
        until(lambda: self.ask(5602, f"SELECT pg_last_wal_replay_lsn() >= '{end}'::pg_lsn")[0][0] in ('t', True), 60)
        facts = lambda: self.ask(5602, None, ats_rewind._facts)
        self.assertTrue(facts()[1])
        self.ask(5602, 'SELECT pg_promote()')
        first = facts()
        self.assertEqual((first[0]['timeline'], first[1]), ('2', False))
        self.tool('pg_ctl', '-D', 'b', '-m', 'immediate', 'stop')
        self.start('b')
        self.assertEqual(facts(), first)


class PolicyTests(unittest.TestCase):
    def test_a_primary_that_just_came_back_does_not_end_its_history(self):
        import ats_copies
        rec = {'id': 's1', 'role': 'primary', 'state': 'on', 'engine': {'data': '/x/16-s1', 'unit': 'ats-postgres-s1'}}
        answers = lambda allowed, **more: [mine for _, mine in ats_rewind.engines(None)] if [
            setattr(held, 'return_value', value) for held, value in ((sets, {'s1': dict(rec, **more)}), (permit, allowed))] else None
        with mock.patch.object(ats_databases, '_main', return_value={}), mock.patch.object(ats_copies, 'read') as sets, mock.patch.object(ats_copies, 'allowed') as permit:
            self.assertEqual(answers(True), [True])
            self.assertEqual(answers(False), [None])                         # it has not heard yet whether the other one took over
            self.assertEqual(answers(True, settling=True), [False])
            self.assertEqual(answers(False, role='secondary'), [False])
        with mock.patch.object(ats_rewind, '_state', return_value={'runs': [{'ended': None}], 'paused': None}), mock.patch.object(ats_rewind, '_close') as close:
            self.assertIsNone(ats_rewind._look_after(None, rec['engine'], True, None))
            close.assert_not_called()

    def test_when_a_new_base_is_wanted(self):
        day, now, mb = 86400, 1e9, 1024 ** 2
        run = lambda age, size=mb: {'bases': [{'at': now - age, 'wal': '000000010000000000000005', 'size': size}]}
        changes = [('000000010000000000000004.gz', 900 * mb), ('000000010000000000000006.gz', 300 * mb)]
        self.assertTrue(ats_rewind.due({'bases': []}, [], 7, now))
        self.assertFalse(ats_rewind.due(run(2 * day), [], 7, now))
        self.assertTrue(ats_rewind.due(run(3 * day), [], 7, now))
        self.assertTrue(ats_rewind.due(run(1.1 * day), [], 1, now))
        self.assertTrue(ats_rewind.due(run(2 * 3600), changes, 7, now))               # much to replay, counted from the newest base
        self.assertFalse(ats_rewind.due(run(600), changes, 7, now))
        self.assertFalse(ats_rewind.due(run(2 * 3600, 200 * mb), changes, 7, now))
        self.assertTrue(ats_rewind.due(run(600, 200 * mb), changes, 7, now, full=True))

    def test_what_is_older_than_the_days_goes_and_what_they_need_stays(self):
        day, now = 86400, 1e9
        b = lambda age: {'at': now - age * day}
        live = {'bases': [b(12), b(8), b(6), b(1)], 'ended': None, 'until': now}
        gone = {'bases': [b(20), b(15)], 'ended': now - 10 * day, 'until': now - 10 * day}
        young = {'bases': [b(9)], 'ended': now - 5 * day, 'until': now - 5 * day}
        self.assertEqual([(r is live, r['bases'].index(x)) for r, x in ats_rewind.old([gone, young, live], 7, now)], [(False, 0), (False, 1), (True, 0)])


if __name__ == '__main__':
    unittest.main()
