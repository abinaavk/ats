"""Webhook deliveries left pending or running when the daemon stopped are recovered at start-up, one by one."""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')      # the host's own gh login must not change what these tests see
import asyncio
import json
import logging
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

import ats_cluster as cluster
import ats_routing


def row(db, nonce, state, result):
    db.execute("INSERT INTO seen(scope, nonce, created, state, result) VALUES('webhook', ?, ?, ?, ?)", (nonce, time.time(), state, result))


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        patcher = mock.patch.dict(os.environ, {'ATS_CLUSTER_DB': str(Path(self.tmp.name) / 'registry.db')})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.store = cluster.Store()
        self.store.configure('local', 'Primary', webhook='hooks.example.com')
        self.a = mock.Mock()
        self.a.logger = logging.getLogger('test-recovery')

    def states(self):
        with self.store.db() as db:
            return {r['nonce']: (r['state'], r['result']) for r in db.execute("SELECT nonce, state, result FROM seen WHERE scope='webhook'")}

    def delivery(self, nonce, state='pending'):
        data = json.dumps({'route': {'service': 's'}, 'payload': {}, 'delivery': nonce})
        with self.store.db() as db:
            row(db, nonce, state, data)
            row(db, 'twin-of-' + nonce, state, data)          # route() stores a second row keyed by the content fingerprint

    def recover(self, process):
        async def run():
            self.a._WEBHOOK_TASKS = set()
            await ats_routing.recover(self.a)
            await asyncio.gather(*list(self.a._WEBHOOK_TASKS))          # the daemon keeps running them; the test waits for them
        with mock.patch.object(ats_routing, 'process', process):
            asyncio.run(run())

    def test_a_slow_delivery_never_holds_up_the_daemon_start(self):
        # A delivery forwarded to a Global now waits for that server's update; start-up must not wait with it.
        self.delivery('slow')
        finished = []

        async def process(a, store, nonce):
            await asyncio.sleep(0.5)
            finished.append(nonce)

        async def run():
            self.a._WEBHOOK_TASKS = set()
            began = time.monotonic()
            await ats_routing.recover(self.a)
            self.assertLess(time.monotonic() - began, 0.2)
            self.assertEqual(finished, [])
            await asyncio.gather(*list(self.a._WEBHOOK_TASKS))
            self.assertEqual(finished, ['slow'])
        with mock.patch.object(ats_routing, 'process', process):
            asyncio.run(run())

    def test_pending_deliveries_run_once_each_and_their_fingerprint_twins_are_ignored(self):
        self.delivery('d1')
        self.delivery('d2')
        ran = []

        async def process(a, store, nonce):
            ran.append(nonce)
        self.recover(process)
        self.assertEqual(sorted(ran), ['d1', 'd2'])

    def test_a_delivery_that_was_running_is_marked_interrupted_and_never_rerun(self):
        self.delivery('d1', state='running')
        ran = []

        async def process(a, store, nonce):
            ran.append(nonce)
        self.recover(process)
        self.assertEqual(ran, [])                                           # its outcome is uncertain: an operator decides, not a retry
        self.assertEqual({v[0] for v in self.states().values()}, {'interrupted'})

    def test_one_bad_row_cannot_stop_the_daemon_or_the_deliveries_after_it(self):
        with self.store.db() as db:
            row(db, 'garbage', 'pending', '{not json')                      # unreadable
            row(db, 'no-key', 'pending', json.dumps({'route': {}}))         # readable but missing its delivery id
        self.delivery('good')
        ran = []

        async def process(a, store, nonce):
            ran.append(nonce)
            if nonce == 'boom':
                raise RuntimeError('database is locked')
        self.delivery('boom')
        self.recover(process)                                               # must not raise
        self.assertIn('good', ran)
        self.assertIn('boom', ran)
        states = self.states()
        for nonce in ('garbage', 'no-key', 'boom'):
            self.assertEqual(states[nonce][0], 'failed', nonce)
            self.assertIn('could not be recovered', json.loads(states[nonce][1])['error'])
        self.assertNotIn('database is locked', states['boom'][1])           # only the error type is stored, never raw text

    def test_nothing_to_recover_is_fine(self):
        self.recover(mock.AsyncMock())


if __name__ == '__main__':
    unittest.main()
