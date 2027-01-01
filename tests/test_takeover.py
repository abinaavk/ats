"""The second server takes over by itself (ats_judge.py, docs/two-servers.md): real servers, real PostgreSQL, power and lines really cut.
The Monitor's answers are played by tests/machine.py with the same rules; ATS Monitor tests the real one in tests/copies_rehearsal.py."""
import re
import time
import unittest

import fake_cloudflare
import machine
from test_copies import SET, CopyCase

ACCOUNT = 'a' * 32


class Watch:
    """Who serves, looked at all the time: two at once is what may never be."""
    def __init__(self, case):
        import threading
        self.case, self.two, self.stop = case, [], False
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()
        case.addCleanup(self.end)

    def run(self):
        servers = (self.case.home, self.case.cloud)
        while not self.stop:
            up = [m.name for m in servers if m.on and m.running('demo')]
            if len(up) > 1:
                self.two.append(time.monotonic())
            time.sleep(.05)

    def end(self):
        self.stop = True
        self.thread.join(5)


class TakeoverCase(CopyCase):
    def setUp(self):
        super().setUp()
        self.site(self.database)
        self.introduce()

    database = True

    def auto(self, backup=False, mode='safe'):
        self.copy(mode)
        self.world.switches_by_itself(SET, self.home, self.cloud)
        self.record = None
        if backup:
            cf = self.world.cf
            ident = cf.d1_api('POST', f'/accounts/{ACCOUNT}/d1/database', {'name': 'judge'}, fake_cloudflare.TOKEN, [ACCOUNT])[1]['result']['uuid']
            self.record = cf.d1[ident][2]
            self.record.executescript(machine.ats_judge.TABLES)
            self.world.switches_by_itself(SET, self.home, self.cloud, self.record)
            backup = {'account': ACCOUNT, 'database': ident}
        for m in (self.cloud, self.home):
            told = m.api('copy.auto', {'id': SET, 'auto': True, 'backup': backup or None})
            self.assertEqual((told['auto'], told['problem']), (True, None))
        self.in_step(self.home)
        self.known()
        self.watch = Watch(self)

    def known(self):
        """The judge has heard that the copy is in step."""
        table = self.record if self.world.away else self.world.table
        self.until(lambda: machine.judge_query(table, 'SELECT in_step FROM sets', ())[0]['in_step'], 20, 'the judge knowing')

    def taken(self, m, began, seconds=60):
        def there():                                                             # one visit: a second one may meet a server that is just stopping
            status, value = self.world.visit()
            return status == 200 and str(m.root) in value['home']
        self.until(there, seconds, 'the takeover')
        return time.monotonic() - began


class TakeoverTests(TakeoverCase):
    def test_the_primary_loses_its_power_and_the_second_server_takes_over_by_itself(self):
        self.auto()
        writer, hammer = machine.Writer(self.world, pause=.01), machine.Hammer(self.home)
        time.sleep(5)
        began = time.monotonic()
        self.home.power_off()
        took = self.taken(self.cloud, began)
        lost, epoch = hammer.lost(self.cloud), self.set(self.cloud)['epoch']
        time.sleep(1)
        writer.end()
        print(f"\n  power cut, the Monitor decides: the site is back after {took:.0f} s; {hammer.count} writes confirmed by PostgreSQL, {lost} missing")
        self.assertEqual((lost, epoch, self.missing(writer.saved, self.state())['big']), (0, 2, []))
        self.assertLess(took, 45)
        self.home.boot()                                                         # it comes back as the second server, and takes over in its turn
        self.in_step(self.cloud, 60)
        self.assertEqual((self.set(self.home)['role'], self.home.running('demo')), ('secondary', False))
        self.known()
        writer = machine.Writer(self.world, first=writer.n + 1000)
        time.sleep(2)
        self.cloud.power_off()
        self.taken(self.home, time.monotonic())
        writer.end()
        self.assertEqual(self.missing(writer.saved, self.state())['big'], [])
        self.assertEqual(self.watch.two, [])

    def test_a_primary_whose_line_is_out_stops_before_the_other_one_starts(self):
        self.auto()
        writer = machine.Writer(self.world)
        time.sleep(2)
        began = time.monotonic()
        self.world.line('home', False)
        self.until(lambda: not self.home.running('demo'), 30, 'the old primary stopping by itself')
        stopped = time.monotonic() - began
        self.assertFalse(self.cloud.running('demo'))
        took = self.taken(self.cloud, began)
        print(f"\n  the line of the primary is out: it stops after {stopped:.0f} s, the other one serves after {took:.0f} s")
        self.world.line('home', True)
        self.until(lambda: self.set(self.home)['role'] == 'secondary', 40, 'stepping down')
        self.in_step(self.cloud, 60)
        writer.end()
        self.assertEqual((self.watch.two, self.missing(writer.saved, self.state())['big']), ([], []))

    def test_the_second_server_dies_and_the_primary_goes_on_once_the_judge_knows(self):
        self.auto()
        writer = machine.Writer(self.world)
        time.sleep(2)
        self.cloud.power_off()
        self.until(lambda: not self.set(self.home)['in_step'], 30, 'going on alone')
        time.sleep(20)                                                           # longer than any promise
        self.world.away = True                                                   # now it is alone for good, and nobody can take over: it goes on
        time.sleep(20)
        saved = len(writer.saved)
        time.sleep(1)
        self.assertGreater(len(writer.saved), saved)
        self.world.away = False
        self.cloud.boot()
        self.in_step(self.home, 60)
        writer.end()
        print(f"\n  the second server died: the longest save took {writer.longest:.1f} s")
        self.assertLess(writer.longest, 25)
        self.assertEqual((self.watch.two, self.missing(writer.saved, self.state())), ([], {'big': [], 'lite': [], 'files': []}))

    def test_without_monitor_and_without_the_other_server_the_primary_stops_and_goes_on_when_one_is_back(self):
        self.auto()
        self.world.away = True
        time.sleep(20)
        self.one(self.home)                                                      # the two servers keep each other going
        self.assertEqual(self.world.visit()[0], 200)
        self.cloud.power_off()
        self.until(lambda: not self.home.running('demo'), 40, 'stopping')
        self.assertTrue(self.set(self.home)['waiting'])
        self.world.away = False
        self.until(lambda: self.world.visit()[0] == 200, 40, 'going on')
        self.one(self.home)

    def test_a_planned_change_of_places_is_heard_by_the_judge(self):
        self.auto()
        writer = machine.Writer(self.world)
        self.switch(self.cloud)
        self.in_step(self.cloud)
        self.known()
        row = machine.judge_query(self.world.table, 'SELECT primary_id, secondary_id, epoch FROM sets', ())[0]
        self.assertEqual(row, {'primary_id': self.cloud.id, 'secondary_id': self.home.id, 'epoch': 2})
        self.cloud.power_off()
        self.taken(self.home, time.monotonic())
        writer.end()
        self.assertEqual((self.watch.two, self.missing(writer.saved, self.state())['big']), ([], []))

    def test_the_answer_of_the_judge_gets_lost(self):
        self.auto()
        judge, lost = self.world.judge, []

        def forgetful(caller, ident, args):
            answer = judge(caller, ident, args)
            if args['do'] == 'claim' and answer['granted'] and not lost:
                lost.append(1)
                self.world.line('home', True)                                    # and in that very moment the old primary is back
                return None and answer
            return answer
        self.world.judge = lambda *args: forgetful(*args) or {}
        self.world.line('home', False)
        self.until(lambda: lost, 40, 'the lost answer')
        self.taken(self.cloud, time.monotonic(), 90)
        self.until(lambda: self.set(self.home)['role'] == 'secondary', 40, 'stepping down')
        self.assertEqual(self.watch.two, [])

    def test_switching_by_itself_can_be_turned_off_again(self):
        self.auto()
        machine.judge_query(self.world.table, "UPDATE sets SET auto = 0, in_step = 0", ())
        for m in (self.home, self.cloud):
            m.api('copy.auto', {'id': SET, 'auto': False, 'backup': None})
        self.home.power_off()
        time.sleep(25)
        self.assertEqual((self.set(self.cloud)['role'], self.world.serving()), ('secondary', []))
        self.home.boot()
        self.world.record[SET] = {'primary': self.home.id, 'epoch': 1}
        self.until(lambda: self.world.visit()[0] == 200, 40, 'the site')


class BackupTests(TakeoverCase):
    """The Monitor is off all the time, so only the record at Cloudflare can decide."""
    def setUp(self):
        super().setUp()
        self.world.away = True

    def test_the_home_with_the_primary_and_the_monitor_is_cut_off(self):
        self.auto(backup=True)
        writer = machine.Writer(self.world)
        time.sleep(2)
        began = time.monotonic()
        self.world.line('home', False)
        self.until(lambda: not self.home.running('demo'), 30, 'the old primary stopping by itself')
        self.assertFalse(self.cloud.running('demo'))
        took = self.taken(self.cloud, began, 90)
        print(f"\n  Monitor and primary out together, Cloudflare decides: the site is back after {took:.0f} s")
        self.world.line('home', True)
        self.until(lambda: self.set(self.home)['role'] == 'secondary', 40, 'stepping down')
        self.in_step(self.cloud, 60)
        writer.end()
        self.assertEqual((self.watch.two, self.missing(writer.saved, self.state())['big']), ([], []))

    def test_the_second_server_dies(self):
        self.auto(backup=True)
        writer = machine.Writer(self.world)
        self.cloud.power_off()
        self.until(lambda: not self.set(self.home)['in_step'], 40, 'going on alone')
        time.sleep(20)
        self.one(self.home)
        writer.end()
        self.assertEqual(self.world.visit()[0], 200)
        self.assertLess(writer.longest, 25)

    def test_nobody_is_given_anything_while_the_monitor_holds_the_record(self):
        self.auto(backup=True)
        self.record.execute(f'UPDATE judge SET until = {machine.ats_judge.NOW} + 1000')
        self.home.power_off()
        time.sleep(45)
        self.assertEqual(self.set(self.cloud)['role'], 'secondary')
        self.record.execute('UPDATE judge SET until = 0')
        self.taken(self.cloud, time.monotonic())

    def test_a_token_without_the_permission_is_said(self):
        self.auto(backup=True)
        self.world.cf.no_d1.add(machine.token('cloud'))
        backup = {'account': ACCOUNT, 'database': next(iter(self.world.cf.d1))}
        self.assertRegex(self.cloud.api('copy.auto', {'id': SET, 'auto': True, 'backup': backup})['problem'], re.escape('Account > D1 > Edit'))
        self.assertIsNone(self.home.api('copy.auto', {'id': SET, 'auto': True, 'backup': backup})['problem'])


class FilesTests(TakeoverCase):
    database = False

    def test_a_site_with_only_sqlite_and_files(self):
        self.auto()
        writer = machine.Writer(self.world, pause=.2)
        time.sleep(8)
        self.home.power_off()
        self.taken(self.cloud, time.monotonic())
        writer.end()
        lost = self.missing(writer.saved, self.state(), ('lite', 'files'))
        print(f"\n  SQLite and files, copied every 2 s in this test: of {len(writer.saved)} saves, missing from SQLite {len(lost['lite'])}, from the files {len(lost['files'])}")
        self.assertLess(len(lost['lite']), 25)
        self.assertEqual(self.watch.two, [])


if __name__ == '__main__':
    unittest.main()
