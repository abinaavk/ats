"""Muted issues: one list on the Local, honoured by Monitor and by the fleet watcher's alerts."""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import ats_cluster as cluster
import ats_fleet
import ats_mutes
import ats_notify

REMOTE = 'b' * 32


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.store = cluster.Store(Path(self.tmp.name) / 'local.sqlite3')
        self.local = self.store.configure('local', 'Local', webhook='hooks.example.com')['id']

    def test_a_timed_mute_ends_by_itself(self):
        ats_mutes.add(self.store, self.local, 'disk:/', '1h', 'Disk / is 80% full', 'warn', now=1000)
        self.assertEqual([m['key'] for m in ats_mutes.load(self.store, now=4599)], ['disk:/'])
        self.assertEqual(ats_mutes.load(self.store, now=4600), [])

    def test_muting_again_replaces_and_unmute_removes(self):
        ats_mutes.add(self.store, self.local, 'unit:coturn.service', '1h', now=1000)
        ats_mutes.add(self.store, self.local, 'unit:coturn.service', 'fixed', now=1000)
        self.assertEqual([m['until'] for m in ats_mutes.load(self.store, now=1000)], ['fixed'])
        self.assertEqual(ats_mutes.remove(self.store, self.local, 'unit:coturn.service'), 1)
        self.assertEqual(ats_mutes.load(self.store), [])

    def test_bad_input_is_refused(self):
        for args in (('nothex', 'disk:/', '1h'), (self.local, '', '1h'), (self.local, 'disk:/', 'forever'), (self.local, 'x\ny', '1h')):
            with self.assertRaises(ValueError, msg=args):
                ats_mutes.add(self.store, *args)

    def test_until_fixed_ends_only_after_the_issue_has_been_gone_for_ten_minutes(self):
        ats_mutes.add(self.store, self.local, 'unit:coturn.service', 'fixed', now=1000)
        ats_mutes.observe(self.store, self.local, [], now=1100)                     # gone: starts counting
        ats_mutes.observe(self.store, self.local, ['unit:coturn.service'], now=1300)  # back: stops counting
        ats_mutes.observe(self.store, self.local, [], now=1400)
        self.assertEqual(ats_mutes.observe(self.store, self.local, [], now=1999), [])
        self.assertEqual(ats_mutes.observe(self.store, self.local, [], now=2000), ['unit:coturn.service'])
        self.assertEqual(ats_mutes.load(self.store), [])

    def test_the_watcher_leaves_alone_what_it_cannot_see(self):
        ats_mutes.add(self.store, self.local, 'load', 'fixed', now=1000)
        ats_mutes.observe(self.store, self.local, [], ats_mutes.WATCHED, now=1000)
        ats_mutes.observe(self.store, self.local, [], ats_mutes.WATCHED, now=5000)
        self.assertEqual([m['key'] for m in ats_mutes.load(self.store)], ['load'])

    def test_every_key_must_be_muted(self):
        ats_mutes.add(self.store, self.local, 'disk:/', '1d', now=1000)
        mutes = ats_mutes.load(self.store, now=1000)
        self.assertTrue(ats_mutes.muted(mutes, self.local, 'disk:/', 'warn'))
        self.assertFalse(ats_mutes.muted(mutes, self.local, ['disk:/', 'disk:/mnt/data'], 'warn'))
        self.assertFalse(ats_mutes.muted(mutes, REMOTE, 'disk:/'))
        self.assertFalse(ats_mutes.muted(mutes, self.local, None))
        self.assertTrue(ats_mutes.muted(mutes, self.local, 'disk:/', 'warn'))
        self.assertFalse(ats_mutes.muted(mutes, self.local, 'disk:/', 'bad'))       # muted as a warning: an error still counts


class WatcherTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.store = cluster.Store(Path(self.tmp.name) / 'local.sqlite3')
        self.local = self.store.configure('local', 'Local', webhook='hooks.example.com')['id']
        with mock.patch.object(cluster.Store, '_verified', return_value={}):
            self.store.pair(REMOTE, 'Remote', 'https://api.example.com', 'c' * 64)
        ats_notify.save(self.store, {'ntfy': {'url': 'https://ntfy.example.com/t'}, 'enabled': {'ntfy': True}, 'thresholds': {'failures': 3}})
        self.sent, self.down, self.units, self.disk = [], False, [], 40

    def data(self):
        return {'metrics': {'cpu_percent': 1.0, 'memory': {'used_percent': 30.0}, 'disks': [{'path': '/', 'used_percent': self.disk}]},
                'host': {'uptime': 99, 'failed_units': list(self.units)}, 'ats': {'short': 'abc1234'}, 'companion': {}}

    def cycle(self, at):
        probe = lambda server: (False, None, 'refused') if self.down else (True, self.data(), None)
        return ats_fleet.cycle(self.store, now=at, probe=probe, send=lambda *a: self.sent.append(a) or {}, local=lambda: {'metrics': {}, 'host': {}})

    def test_a_muted_failed_unit_is_not_sent_but_another_one_is(self):
        ats_mutes.add(self.store, REMOTE, 'unit:coturn.service', 'fixed', now=1000)
        self.cycle(1000)
        self.units = ['coturn.service']
        self.assertEqual(self.cycle(1060), [])
        self.units = ['coturn.service', 'nginx.service']
        sent = self.cycle(1120)
        self.assertEqual(len(sent), 1)
        self.assertIn('nginx.service', sent[0][2]); self.assertNotIn('coturn', sent[0][2])

    def test_a_disk_muted_as_a_warning_still_alerts_when_it_crosses_the_alert_threshold(self):
        ats_mutes.add(self.store, REMOTE, 'disk:/', '1d', tone='warn', now=1000)
        self.cycle(1000)
        self.disk = 95
        self.assertEqual(len(self.cycle(1060)), 1)

    def test_a_muted_disk_alert_is_kept_in_the_history_but_not_sent(self):
        ats_mutes.add(self.store, REMOTE, 'disk:/', '1d', tone='bad', now=1000)
        self.cycle(1000)
        self.disk = 95
        self.assertEqual(self.cycle(1060), [])
        event = [e for e in self.store.kv_get('fleet_events') if 'disk is 95%' in e['message']][0]
        self.assertTrue(event['muted'])

    def test_an_issue_still_there_when_its_timed_mute_ends_is_sent_then(self):
        ats_mutes.add(self.store, REMOTE, 'disk:/', '1h', tone='bad', now=1000)
        ats_mutes.add(self.store, REMOTE, 'unit:coturn.service', '1h', now=1000)
        self.cycle(1000)
        self.disk, self.units = 95, ['coturn.service']
        self.assertEqual(self.cycle(1060), [])                                  # muted: not sent
        self.assertEqual(self.cycle(2000), [])
        later = self.cycle(1000 + 3600 + 60)                                    # the hour is over and both are still there
        text = ' | '.join(m for _, _, m in later)
        self.assertIn('Still unresolved now that its mute has ended', text)
        self.assertIn('disk is 95%', text)
        self.assertIn('coturn.service', text)
        self.assertEqual(self.cycle(1000 + 3600 + 120), [])                     # and only once

    def test_an_issue_that_clears_while_muted_is_not_sent_later(self):
        ats_mutes.add(self.store, REMOTE, 'disk:/', '1h', tone='bad', now=1000)
        self.cycle(1000)
        self.disk = 95
        self.cycle(1060)
        self.disk = 40
        self.cycle(1120)
        self.assertEqual([k for k, _, m in self.cycle(1000 + 3600 + 60) if 'Still unresolved' in m], [])

    def test_a_muted_server_outage_is_not_sent(self):
        ats_mutes.add(self.store, REMOTE, 'reachable', '1h', tone='bad', now=1000)
        self.cycle(1000); self.down = True
        self.assertEqual([self.cycle(t) for t in (1060, 1120, 1180)], [[], [], []])
        self.assertEqual(self.store.kv_get('fleet_state')[REMOTE]['status'], 'down')

    def test_an_until_fixed_mute_ends_when_the_unit_has_recovered_for_ten_minutes(self):
        self.units = ['coturn.service']
        ats_mutes.add(self.store, REMOTE, 'unit:coturn.service', 'fixed', now=1000)
        self.cycle(1000)
        self.units = []
        for at in range(1060, 1700, 60):
            self.cycle(at)
        self.assertEqual(ats_mutes.load(self.store), [])
        self.units = ['coturn.service']
        self.assertEqual(len(self.cycle(1720)), 1)            # back after the mute ended: announced again


if __name__ == '__main__':
    unittest.main()
