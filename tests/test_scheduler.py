"""The nightly backup scheduler: what it backs up, how it retries, and that one bad night never ends the schedule."""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')      # the host's own gh login must not change what these tests see
import asyncio
import datetime
import json
import unittest
from unittest import mock

import test_findings as base


class SchedulerTests(base.AppTestCase):
    def setUp(self):
        super().setUp()
        self.audit = []
        patcher = mock.patch.object(self.app, 'audit_log', lambda action, target, details=None: self.audit.append((action, target, details)))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.app.auto_backup_scheduler.started = False
        self.addCleanup(setattr, self.app.auto_backup_scheduler, 'started', False)
        import ats_operations
        ats_operations.init(self.app)
        with ats_operations.connection(self.app) as conn:
            conn.execute('DELETE FROM ops_config')

    def actions(self):
        return [a for a, _, _ in self.audit]

    # ── next midnight ──
    def test_next_midnight_is_always_the_following_local_midnight(self):
        f = self.app._next_midnight
        self.assertEqual(f(datetime.datetime(2026, 11, 22, 15, 30, 5)), datetime.datetime(2026, 11, 23, 0, 0))
        self.assertEqual(f(datetime.datetime(2026, 11, 22, 0, 0, 0)), datetime.datetime(2026, 11, 23, 0, 0))     # exactly midnight means tomorrow's
        self.assertEqual(f(datetime.datetime(2026, 12, 31, 23, 59, 59)), datetime.datetime(2027, 1, 1, 0, 0))
        self.assertEqual(f(datetime.datetime(2028, 2, 28, 12)), datetime.datetime(2028, 2, 29, 0, 0))            # leap day

    # ── one pass ──
    def test_a_pass_backs_up_each_service_skips_scheduled_ones_and_survives_a_failure(self):
        for name, port in (('svc1', 18001), ('svc2', 18002), ('svc3', 18003), ('svc4', 18004)):
            self.add_service(name=name, port=port)
        import ats_operations
        with ats_operations.connection(self.app) as conn:
            conn.execute("INSERT INTO ops_config(name, config) VALUES('svc3', '{}')")                # svc3 has its own schedule
        made, offloaded = [], []

        def fake_backup(svc):
            made.append(svc['name'])
            if svc['name'] == 'svc2':
                raise RuntimeError('disk exploded')
            return None if svc['name'] == 'svc4' else f"/b/{svc['name']}.zip"
        self.app.db.query("INSERT INTO remote_configs(service_name, target, auto_offload) VALUES('svc1', 'remote:bucket', 1)")

        async def fake_offload(path, config):
            offloaded.append((path, config['target']))
        done = set()
        with mock.patch.object(self.app, 'create_local_backup', fake_backup), mock.patch.object(self.app, 'offload_backup', fake_offload), \
                mock.patch.object(self.app, 'backup_gdrive_now', lambda: (True, 'ok')):
            asyncio.run(self.app._midnight_backup_run(done))
        self.assertEqual(sorted(made), ['svc1', 'svc2', 'svc4'])                                       # svc3 never touched
        self.assertEqual(done, {'svc1', 'svc3'})                                                       # failed and empty ones are not "done"
        self.assertEqual(offloaded, [('/b/svc1.zip', 'remote:bucket')])
        self.assertIn(('SCHEDULED_BACKUP_SERVICE_FAILED', 'svc2', {'error': 'disk exploded'}), self.audit)
        end = [d for a, _, d in self.audit if a == 'SCHEDULED_BACKUP_END'][0]
        self.assertEqual((end['services_count'], end['backed_up']), (4, 2))

    def test_no_services_is_recorded_and_the_drive_backup_still_runs(self):
        ran = []
        with mock.patch.object(self.app, 'drive_problem', lambda: ''), mock.patch.object(self.app, 'backup_gdrive_now', lambda: ran.append(1) or (False, 'rclone missing')):
            asyncio.run(self.app._midnight_backup_run(set()))                                         # a failed Drive backup is logged, not raised
        self.assertIn('SCHEDULED_BACKUP_SKIP', self.actions())
        self.assertEqual(ran, [1])

    def test_a_server_without_google_drive_is_not_an_error(self):
        with mock.patch.object(self.app, 'drive_problem', lambda: 'rclone is not installed'), \
                mock.patch.object(self.app, 'backup_gdrive_now', side_effect=AssertionError('must not run')):
            asyncio.run(self.app._midnight_backup_run(set()))

    def test_a_health_check_alone_does_not_end_the_nightly_backup(self):
        import ats_operations
        self.add_service(name='svc1', port=18001)
        ats_operations.set_config(self.app, {'name': 'svc1', 'health_enabled': True})
        made = []
        with mock.patch.object(self.app, 'drive_problem', lambda: 'no'), mock.patch.object(self.app, 'create_local_backup', lambda svc: made.append(svc['name']) or '/b.zip'):
            asyncio.run(self.app._midnight_backup_run(set()))
            self.assertEqual(made, ['svc1'])
            ats_operations.set_config(self.app, {'name': 'svc1', 'nightly': False})
            asyncio.run(self.app._midnight_backup_run(set()))
            self.assertEqual(made, ['svc1'])

    def test_a_service_with_a_remote_database_is_skipped(self):
        self.add_service(name='svc1', port=18001)
        self.app.db.query("UPDATE services SET database_mode='remote' WHERE name='svc1'")
        done = set()
        with mock.patch.object(self.app, 'drive_problem', lambda: 'no'), mock.patch.object(self.app, 'create_local_backup', side_effect=AssertionError('must not run')):
            asyncio.run(self.app._midnight_backup_run(done))
        self.assertEqual(done, {'svc1'})

    def test_a_retry_continues_where_the_failed_pass_stopped(self):
        self.add_service(name='svc1', port=18001)
        self.add_service(name='svc2', port=18002)
        calls = []
        attempts = {'n': 0}

        def drive():
            attempts['n'] += 1
            if attempts['n'] == 1:
                raise RuntimeError('rclone crashed')
            return True, 'ok'
        done = set()
        with mock.patch.object(self.app, 'create_local_backup', lambda svc: calls.append(svc['name']) or f"/b/{svc['name']}.zip"), \
                mock.patch.object(self.app, 'backup_gdrive_now', drive):
            with self.assertRaises(RuntimeError):
                asyncio.run(self.app._midnight_backup_run(done))
            asyncio.run(self.app._midnight_backup_run(done))
        self.assertEqual(sorted(calls), ['svc1', 'svc2'])                                             # each service exactly once across both passes

    # ── the loop ──
    def run_loop(self, run):
        """Drive auto_backup_scheduler through one night with a recorded fake clock; stop when it asks to wait for the next night."""
        sleeps = []

        async def fake_sleep(seconds):
            sleeps.append(seconds)
            if len([s for s in sleeps if s < 0]) >= 2:                                                # second "until midnight" wait = next night
                raise asyncio.CancelledError
        past = lambda now: datetime.datetime.now() - datetime.timedelta(seconds=1)                    # midnight "has just passed"
        with mock.patch.object(self.app, '_next_midnight', past), mock.patch.object(self.app, '_midnight_backup_run', run), \
                mock.patch.object(self.app.asyncio, 'sleep', fake_sleep):
            with self.assertRaises(asyncio.CancelledError):
                asyncio.run(self.app.auto_backup_scheduler())
        return sleeps

    def test_a_transient_failure_is_retried_after_ten_minutes_and_the_same_done_set_is_shared(self):
        seen = []

        async def flaky(done):
            seen.append(done)
            done.add(f'pass{len(seen)}')
            if len(seen) < 3:
                raise RuntimeError('database is locked')
        sleeps = self.run_loop(flaky)
        self.assertEqual(len(seen), 3)
        self.assertTrue(seen[0] is seen[1] is seen[2])
        self.assertEqual([s for s in sleeps if s > 0], [self.app.SCHEDULED_BACKUP_RETRY_SECONDS] * 2)
        self.assertEqual(self.actions().count('SCHEDULED_BACKUP_RETRY'), 2)
        self.assertNotIn('SCHEDULED_BACKUP_GAVE_UP', self.actions())

    def test_after_three_failures_it_gives_up_for_the_night_and_keeps_the_schedule_alive(self):
        runs = []

        async def always_fails(done):
            runs.append(1)
            raise RuntimeError('still broken')
        sleeps = self.run_loop(always_fails)
        self.assertEqual(len(runs), self.app.SCHEDULED_BACKUP_ATTEMPTS)
        self.assertIn('SCHEDULED_BACKUP_GAVE_UP', self.actions())
        self.assertEqual(len([s for s in sleeps if s < 0]), 2)                                         # it went on to schedule the next night

    # ── missed nights and Drive retries ──
    def test_a_night_counts_as_missed_only_when_the_last_run_is_older_than_the_last_midnight(self):
        f, d = self.app._missed_nightly, datetime.datetime
        self.assertFalse(f(d(2026, 12, 30, 12, 25), None))                          # nothing recorded yet: assume nothing
        self.assertTrue(f(d(2026, 12, 30, 12, 25), d(2026, 12, 27, 0, 10)))         # server off over two midnights
        self.assertTrue(f(d(2026, 12, 30, 0, 30), d(2026, 12, 29, 0, 10)))          # booted just after a missed midnight
        self.assertFalse(f(d(2026, 12, 30, 23, 0), d(2026, 12, 30, 0, 10)))         # tonight's run already happened

    def fake_drive(self, outcomes):
        """A stand-in for backup_gdrive_now that records `only` and reports failures the way the real one does."""
        calls = []

        def drive(only=None):
            calls.append(None if only is None else sorted(only))
            failed = outcomes[min(len(calls), len(outcomes)) - 1]
            drive.failed = list(failed)
            return (not failed, 'failed' if failed else 'ok')
        return drive, calls

    def run_once(self, drive):
        async def no_wait(seconds):
            self.waits.append(seconds)
        self.waits = []
        with mock.patch.object(self.app, 'drive_problem', lambda: ''), mock.patch.object(self.app, 'backup_gdrive_now', drive), \
                mock.patch.object(self.app.asyncio, 'sleep', no_wait):
            asyncio.run(self.app._midnight_backup_run(set()))

    def test_failed_drive_uploads_are_retried_for_just_those_services(self):
        drive, calls = self.fake_drive([['svc2', 'svc3'], ['svc3'], []])
        self.run_once(drive)
        self.assertEqual(calls, [None, ['svc2', 'svc3'], ['svc3']])
        self.assertEqual(self.waits, [self.app.DRIVE_RETRY_SECONDS] * 2)
        self.assertEqual(self.actions().count('GDRIVE_BACKUP_RETRY'), 2)

    def test_drive_retries_stop_after_the_limit(self):
        drive, calls = self.fake_drive([['svc1']])
        self.run_once(drive)
        self.assertEqual(len(calls), 1 + self.app.DRIVE_RETRY_ATTEMPTS)

    def test_a_finished_run_records_its_time(self):
        drive, _ = self.fake_drive([[]])
        if os.path.exists(self.app.NIGHTLY_STAMP):
            os.remove(self.app.NIGHTLY_STAMP)
        self.run_once(drive)
        self.assertIsNotNone(self.app._last_nightly())

    def start_scheduler(self, stamp_time):
        """Start the scheduler and stop it at its first wait for midnight; return the catch-up runs and the waits."""
        if os.path.exists(self.app.NIGHTLY_STAMP):
            os.remove(self.app.NIGHTLY_STAMP)
        if stamp_time is not None:
            open(self.app.NIGHTLY_STAMP, 'w').close()
            os.utime(self.app.NIGHTLY_STAMP, (stamp_time.timestamp(), stamp_time.timestamp()))
        runs, waits = [], []

        async def run(done):
            runs.append(1)

        async def fake_sleep(seconds):
            waits.append(seconds)
            if seconds != self.app.CATCHUP_DELAY_SECONDS:
                raise asyncio.CancelledError                                          # the wait for midnight: stop here
        with mock.patch.object(self.app, '_midnight_backup_run', run), mock.patch.object(self.app.asyncio, 'sleep', fake_sleep):
            with self.assertRaises(asyncio.CancelledError):
                asyncio.run(self.app.auto_backup_scheduler())
        return runs, waits

    def test_a_missed_night_is_made_up_ten_minutes_after_start(self):
        runs, waits = self.start_scheduler(datetime.datetime.now() - datetime.timedelta(days=3))
        self.assertEqual(runs, [1])
        self.assertEqual(waits[0], self.app.CATCHUP_DELAY_SECONDS)
        self.assertIn('SCHEDULED_BACKUP_CATCHUP', self.actions())

    def test_no_catch_up_when_tonights_run_happened_or_nothing_is_recorded(self):
        today = datetime.datetime.combine(datetime.date.today(), datetime.time(0, 5))
        self.assertEqual(self.start_scheduler(max(today, datetime.datetime.now() - datetime.timedelta(minutes=1)))[0], [])
        self.app.auto_backup_scheduler.started = False
        runs, _ = self.start_scheduler(None)
        self.assertEqual(runs, [])
        self.assertIsNotNone(self.app._last_nightly())                               # first start records a baseline

    def test_a_second_start_is_refused(self):
        self.app.auto_backup_scheduler.started = True
        self.assertIsNone(asyncio.run(self.app.auto_backup_scheduler()))


if __name__ == '__main__':
    unittest.main()
