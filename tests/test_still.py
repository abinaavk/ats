"""Whole copies of the data of a Compose app (ats_still.py): an app that writes all the time into files that only make sense together."""
import contextlib
import json
import logging
import os
import random
import shutil
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

import ats_compose
import ats_move
import ats_still

ID = 'cd' * 8


class App:
    """Like a database: every change goes to a log, then to one of many pages, then the log says that it is done. Holding the lock is `docker pause`:
    the writer stops wherever it is, also between two parts of one change."""

    def __init__(self, folder, pages=40, size=200_000):
        self.folder, self.pages, self.n, self.saved, self.gate, self.end = folder, pages, 0, 0, threading.Lock(), False
        os.makedirs(folder + '/base', exist_ok=True)
        for i in range(pages):
            with open(f'{folder}/base/{i}', 'wb') as f:
                f.write(b'%012d' % 0 + os.urandom(size))
        open(folder + '/log', 'wb').close()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def put(self, path, data, at=None):
        with self.gate, open(path, 'ab' if at is None else 'r+b') as f:
            if at is not None:
                f.seek(at)
            f.write(data)

    def run(self):
        while not self.end:
            self.n += 1
            page = random.randrange(self.pages)
            self.put(self.folder + '/log', b'begin %012d %04d\n' % (self.n, page))
            self.put(f'{self.folder}/base/{page}', b'%012d' % self.n, 0)
            self.put(self.folder + '/log', b'done  %012d %04d\n' % (self.n, page))
            self.saved = self.n
            if self.n % 50 == 0:
                with self.gate:
                    path = f'{self.folder}/temp{self.n}'
                    os.mkdir(path)
                with self.gate:
                    if self.n > 100:
                        shutil.rmtree(f'{self.folder}/temp{self.n - 100}', ignore_errors=True)
            time.sleep(0)

    def stop(self):
        self.end = True
        self.thread.join()


def check(folder):
    """The last change of a whole copy, or an AssertionError for one that is not of one moment."""
    with open(folder + '/log', 'rb') as f:
        lines = f.read().splitlines()
    want, last = {}, 0
    for i, line in enumerate(lines):
        word, n, page = line.split()
        assert int(n) in (last, last + 1), f'a hole in the log at {n}'
        last = int(n)
        if word == b'done':
            want[int(page)] = last
    open_ = lines[-1].split() if lines and lines[-1].startswith(b'begin') else None
    for page in os.listdir(folder + '/base'):
        with open(f'{folder}/base/{page}', 'rb') as f:
            n = int(f.read(12))
        wanted = {want.get(int(page), 0)} | ({int(open_[1])} if open_ and int(open_[2]) == int(page) else set())
        assert n in wanted, f'page {page} says {n}, the log says {wanted}'
    return last


class StillCase(unittest.TestCase):
    def setUp(self):
        self.root = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        self.gate, self.crossed, self.cut = None, [], None
        self.home, self.cloud = self.server('home'), self.server('cloud')
        self.rec = {'id': ID, 'copy': ID, 'names': ['demo'], 'peer': {'id': 'x'}, 'state': 'copied'}

        @contextlib.contextmanager
        def still(a, s):
            with self.gate or contextlib.nullcontext():
                yield
        for change in (mock.patch.object(ats_still.runtime, 'row', lambda a, name: {'name': name, 'runtime': 'compose', 'where': a.ATS_HOME}), mock.patch.object(ats_compose, 'still', still),
                       mock.patch.object(ats_still.runtime, 'paths', lambda a, s: (s['where'] + '/code', s['where'] + '/database/demo')), mock.patch.object(ats_move, '_get', lambda a, i, side=None: self.rec)):
            change.start()
            self.addCleanup(change.stop)
        ats_still._READ.clear()
        ats_still._JOBS.clear()

    def server(self, name):
        import grp
        import pwd
        home = f'{self.root}/{name}'
        os.makedirs(home + '/database')
        return types.SimpleNamespace(ATS_HOME=home, logger=logging.getLogger('test'), SERVICE_USER=pwd.getpwuid(os.geteuid()).pw_name, SERVICE_GROUP=grp.getgrgid(os.getegid()).gr_name, ServiceOpError=ValueError,
                                     _free_bytes=lambda path: 10 ** 13, service_lock=lambda name: contextlib.nullcontext(), redact_repo_url=lambda x: x, data=home + '/database/demo')

    def ask(self, what, **args):
        """The line: what the other server would answer, as JSON."""
        if self.cut is not None:
            self.cut -= 1
            if self.cut < 0:
                raise ats_move.MoveError('The line is down')
        if what == 'still':
            value = ats_still.answer(self.home, self.rec, args['name'], args['turn'])
        else:
            value = ats_move.ask(self.home, dict(args, what=what, id=ID, **{'from': 'x'}))
        if what == 'parts':
            self.crossed.append(sum(p[4] for p in args['parts']))
        return json.loads(json.dumps(value))

    def take(self, **more):
        return ats_still.take(self.cloud, self.ask, ID, 'demo', **more)

    def same(self):
        one, two = (ats_still._look(m.data) for m in (self.home, self.cloud))
        plain = lambda found: {p: [e[0], e[1], e[2] if e[0] == 'f' else 0, e[4] if e[0] != 'l' else 0, e[5], e[6], e[7]] for p, e in found.items()}
        self.assertEqual(plain(one), plain(two))
        for path, entry in one.items():
            if entry[0] == 'f':
                with open(f'{self.home.data}/{path}', 'rb') as a, open(f'{self.cloud.data}/{path}', 'rb') as b:
                    self.assertEqual(a.read(), b.read(), path)


class StillTests(StillCase):
    def test_every_copy_is_one_moment_while_the_app_writes(self):
        os.makedirs(self.home.data)
        app = App(self.home.data)
        self.addCleanup(app.stop)
        self.gate = app.gate
        seen = []
        for _ in range(12):
            before = app.saved
            self.take()
            n = check(self.cloud.data)
            self.assertGreaterEqual(n, before)                       # nothing that was saved when the copy began is missing
            seen.append(n)
        self.assertEqual(seen, sorted(set(seen)))
        app.stop()
        self.take(last=True)
        self.assertEqual(check(self.cloud.data), app.saved)          # changing places: every last one
        self.same()

    def test_without_the_pause_the_check_of_this_test_would_notice(self):
        os.makedirs(self.home.data)
        app = App(self.home.data)
        self.addCleanup(app.stop)                                    # nobody holds its gate
        with self.assertRaises((AssertionError, ValueError, ats_move.MoveError)):
            for _ in range(30):
                self.take()
                check(self.cloud.data)

    def test_a_cut_at_any_point_leaves_a_whole_copy(self):
        os.makedirs(self.home.data)
        app = App(self.home.data, pages=12)
        self.addCleanup(app.stop)
        self.gate = app.gate
        self.take()
        last, whole = check(self.cloud.data), 0
        for _ in range(25):
            self.cut = random.randrange(1, 12)
            with contextlib.suppress(ats_move.MoveError):
                self.take()
                whole += 1
            self.cut = None
            n = check(self.cloud.data)
            self.assertGreaterEqual(n, last)
            last = n
        self.assertLess(whole, 25)
        before = app.saved
        self.take()
        self.assertGreaterEqual(check(self.cloud.data), before)

    def files(self):
        for path, text in (('pg/base/1', b'a' * 3_000_000), ('pg/PG_VERSION', b'16'), ('pg/wal/0001', b'w' * 1000), ('web/upload.txt', b'hello')):
            os.makedirs(os.path.dirname(f'{self.home.data}/{path}'), exist_ok=True)
            with open(f'{self.home.data}/{path}', 'wb') as f:
                f.write(text)
        os.symlink('wal', self.home.data + '/pg/link')
        if os.geteuid() == 0:
            for x in ('pg', 'pg/PG_VERSION', 'pg/base', 'pg/base/1', 'pg/wal', 'pg/wal/0001'):
                os.chown(f'{self.home.data}/{x}', 70, 70)
        os.chmod(self.home.data + '/pg', 0o700)
        os.chmod(self.home.data + '/pg/PG_VERSION', 0o640)

    def test_owners_rights_links_and_what_was_removed(self):
        self.files()
        self.take()
        self.same()
        shutil.rmtree(self.home.data + '/web')
        os.unlink(self.home.data + '/pg/link')
        os.mkdir(self.home.data + '/pg/link')                        # a folder where a link was
        os.rename(self.home.data + '/pg/wal/0001', self.home.data + '/pg/wal/0002')
        os.chmod(self.home.data + '/pg/PG_VERSION', 0o600)           # the same contents, other rights
        for _ in range(2):                                           # each of the two folders has to get there
            self.take()
            self.same()
            with open(self.home.data + '/pg/PG_VERSION', 'ab') as f:
                f.write(b'\n')

    def test_only_what_changed_crosses_and_nothing_is_paused_when_nothing_did(self):
        self.files()
        self.take()
        with mock.patch.object(ats_compose, 'still', side_effect=AssertionError('paused for nothing')):
            self.crossed.clear()
            self.assertEqual(self.take(), 0)
        self.assertEqual(self.crossed, [])
        for n in range(3):
            with open(self.home.data + '/pg/base/1', 'r+b') as f:
                f.seek(1_500_000)
                f.write(b'%d' % n)
            self.take()
            self.same()
        self.crossed.clear()
        self.take(last=True)
        self.assertEqual(sum(self.crossed), 0)                       # the last state is known to be what the copy already has
        self.same()

    def test_a_big_file_crosses_by_blocks(self):
        self.files()
        with open(self.home.data + '/big', 'wb') as f:
            f.write(os.urandom(20 * 1024 ** 2))
        self.take()
        self.take()
        for n in range(2):
            with open(self.home.data + '/big', 'r+b') as f:
                f.seek(5 * 1024 ** 2 + 7)
                f.write(b'changed %d' % n)
            self.crossed.clear()
            self.take()
            self.same()
            self.assertLessEqual(sum(self.crossed), 2 * 1024 ** 2)

    def test_an_app_that_was_tried_here_leaves_nothing_behind_when_changing_places_failed(self):
        self.files()
        self.take()
        with open(self.home.data + '/web/upload.txt', 'wb') as f:
            f.write(b'the last state')
        good = ats_still._look(self.cloud.data)
        self.take(last=True)
        self.same()
        with open(self.cloud.data + '/web/upload.txt', 'wb') as f:
            f.write(b'tried, not true')
        ats_still.back(self.cloud, ID, 'demo')
        self.assertEqual({p: e[:3] for p, e in ats_still._look(self.cloud.data).items()}, {p: e[:3] for p, e in good.items()})
        self.take()
        self.same()

    def test_a_power_cut_while_it_is_tried_is_noticed_at_the_next_copy(self):
        self.files()
        self.take()
        self.take(last=True)
        with open(self.cloud.data + '/pg/PG_VERSION', 'r+b') as f:   # as long as before
            f.write(b'99')
        for n in range(3):                                           # nobody put the older folder back; both folders have their turn
            with open(self.home.data + '/web/upload.txt', 'wb') as f:
                f.write(b'%d' % n)
            self.take()
            self.same()

    def test_the_two_change_places_and_the_old_data_is_used_again(self):
        self.files()
        with open(self.home.data + '/big', 'wb') as f:
            f.write(os.urandom(9 * 1024 ** 2))
        self.take()
        self.take(last=True)
        self.home, self.cloud = self.cloud, self.home
        with open(self.home.data + '/web/upload.txt', 'ab') as f:
            f.write(b' from the other side')
        self.crossed.clear()
        self.take()
        self.same()
        self.assertLess(sum(self.crossed), 1000)
        beside = lambda m: sorted(x for x in os.listdir(os.path.dirname(m.data)) if x != 'demo')
        self.assertEqual((beside(self.home), beside(self.cloud)), (['.demo.ats-still'], ['.demo.ats-next']))
        for m in (self.home, self.cloud):
            ats_still.clear(m, ID, 'demo')
            self.assertEqual(beside(m), [])
            self.assertEqual(os.listdir(m.ATS_HOME + '/moves'), [])

    def test_where_folders_cannot_change_names_in_one_step(self):
        self.files()
        self.take()
        data, fresh = self.cloud.data, ats_still._beside(self.cloud.data, 'next')
        with mock.patch.object(ats_still, '_libc', types.SimpleNamespace(renameat2=lambda *_: -1, syncfs=lambda *_: 0)):
            with open(self.home.data + '/web/upload.txt', 'wb') as f:
                f.write(b'2')
            self.take()
            self.same()
            self.assertTrue(os.path.isdir(fresh))
            os.rename(data, data + '-aside')                         # the power went between the first step and the second
            ats_still.ready(self.cloud, 'demo')
            self.same()
            os.rename(data, data + '-aside')                         # and between the second and the third
            os.rename(fresh, data)
            ats_still.ready(self.cloud, 'demo')
            self.assertEqual(sorted(os.listdir(os.path.dirname(data))), ['.demo.ats-next', 'demo'])

    def test_no_room_and_too_much_at_once_are_said(self):
        self.files()
        self.home._free_bytes = lambda path: 1024 ** 3
        self.assertIn('room for its data a second time', ats_still.problems(self.home, 'demo')[0])
        with self.assertRaisesRegex(ats_move.MoveError, 'On the other server: .*second time'):
            self.take()
        self.home._free_bytes = lambda path: 10 ** 13
        with mock.patch.object(ats_still, 'MOST', -1), self.assertRaisesRegex(ats_move.MoveError, 'let go on'):
            self.take()
        self.assertFalse(os.path.exists(self.cloud.data))
        self.take()
        self.same()


if __name__ == '__main__':
    unittest.main()
