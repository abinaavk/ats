"""Workers and scheduled tasks (ats_background.py) of a site that changes servers, between disposable servers that really run (tests/machine.py).
Every run writes down where it was and which time it was for: no time may be there twice, and nothing may run where the site does not."""
import collections
import time
import unittest

import test_copies
import test_move

# A task every two seconds. It writes its server, the time it began and the time it ended.
OFTEN = 'ats_background.next_after = lambda text, tz, after: (int(after) // 2 + 1) * 2.0\n'
JOBS = {'tick.py': "import os, sys, time\nb = time.time(); time.sleep(.5)\nopen(sys.argv[1], 'a').write('%s %s %s\\n' % (os.environ['ATS_DATABASE_DIR'].split('/storage')[0], b, time.time()))\n",
        'queue.py': 'import time\ntime.sleep(1e6)\n'}


class Jobs:
    def give(self, m):
        self.diary = self.home.root.parent / (self.home.root.name + '-diary')
        self.diary.touch()
        self.addCleanup(lambda: self.diary.unlink(missing_ok=True))
        m.api('background.save', {'name': 'demo', 'job': 'tick', 'kind': 'task', 'command': f'python3 tick.py {self.diary}', 'schedule': '* * * * *'})
        m.api('background.save', {'name': 'demo', 'job': 'queue', 'kind': 'worker', 'command': 'python3 queue.py'})

    def runs(self):
        return [(where, float(a), float(b)) for where, a, b in (line.split() for line in self.diary.read_text().splitlines())]

    def on(self, m):
        """Where the task ran in the last seconds, and whether the worker runs there."""
        start = time.time()
        self.until(lambda: [r for r in self.runs() if r[1] > start], 20, 'a run')
        self.assertEqual({r[0] for r in self.runs() if r[1] > start}, {str(m.root)})
        self.until(lambda: m.running('demo.queue'), 10, 'the worker')
        for other in (self.home, self.cloud):
            self.assertEqual(other.running('demo.queue'), other is m, other.name)

    def once(self):
        twice = [t for t, n in collections.Counter(int(a) // 2 for _, a, _ in self.runs()).items() if n > 1]
        self.assertEqual(twice, [], self.runs())
        rows = sorted(self.runs(), key=lambda r: r[1])
        for one, two in zip(rows, rows[1:]):
            self.assertTrue(one[0] == two[0] or one[2] <= two[1], (one, two))    # never on both servers at the same moment


class MovedJobs(Jobs, test_move.MoveCase):
    settings = test_move.FAST + OFTEN

    def test_jobs_follow_a_site_to_another_server_and_back(self):
        self.world.push(1, JOBS)
        self.deploy(False)
        self.give(self.home)
        self.on(self.home)
        self.move()
        self.on(self.cloud)
        self.assertIn('was moved to cloud', self.home.api('background.list', {'name': 'demo'})['elsewhere'])
        for op, args in (('background.action', {'job': 'tick', 'action': 'run'}), ('background.action', {'job': 'queue', 'action': 'start'}), ('background.save', {'job': 'tick', 'command': 'x'}), ('background.delete', {'job': 'tick'})):
            self.assertIn('was moved to cloud', self.home.api(op, dict(args, name='demo'), ok=False)['error'], op)
        self.cloud.api('background.action', {'name': 'demo', 'job': 'queue', 'action': 'stop'})
        self.cloud.api('background.save', {'name': 'demo', 'job': 'new', 'kind': 'worker', 'command': 'python3 queue.py'})
        back = self.offer(old=self.cloud, new=self.home, ident='cd' * 8)
        self.home.api('move.take', back)
        jobs = {j['name']: j for j in self.home.api('background.list', {'name': 'demo'})['jobs']}
        self.assertEqual({n: j['state'] for n, j in jobs.items() if n != 'tick'}, {'queue': 'stopped', 'new': 'running'})      # as they were there
        self.home.api('background.action', {'name': 'demo', 'job': 'queue', 'action': 'start'})
        self.on(self.home)
        self.once()


class CopiedJobs(Jobs, test_copies.CopyCase):
    settings = test_copies.FAST + OFTEN

    def test_jobs_run_only_where_the_site_runs_and_change_places_with_it(self):
        self.world.push(1, JOBS)
        self.site(False)
        self.introduce()
        self.give(self.home)
        self.copy()
        self.in_step(self.home)
        self.on(self.home)
        self.assertIn('live copy', self.cloud.api('background.list', {'name': 'demo'})['elsewhere'])
        self.assertIn('live copy', self.cloud.api('background.action', {'name': 'demo', 'job': 'tick', 'action': 'run'}, ok=False)['error'])
        self.home.api('background.save', {'name': 'demo', 'job': 'later', 'kind': 'worker', 'command': 'python3 queue.py'})       # made after the copy
        self.until(lambda: 'later' in str(self.cloud.api('background.list', {'name': 'demo'})['jobs']), 30, 'the new job over there')
        self.assertFalse(self.cloud.running('demo.later'))
        self.switch(self.cloud)
        self.on(self.cloud)
        self.assertTrue(self.cloud.running('demo.later'))
        self.switch(self.home)
        self.on(self.home)
        self.once()


if __name__ == '__main__':
    unittest.main()
