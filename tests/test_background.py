"""Workers and scheduled tasks (docs/background.md): schedules, units, what the daemon starts and never starts twice, and how a run ended.
systemd is a stand-in here. test_background_servers.py has real processes on servers that change places."""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')
import datetime
from pathlib import Path
import threading
import time
import unittest
from unittest import mock
from zoneinfo import ZoneInfo

import test_findings as base
import ats_api
import ats_background as bg
import ats_operations

HOUR = 3600
SITE = '''[Unit]
Description=x
StartLimitInterval=300

[Service]
Type=notify
User=gaia
Environment="PORT=8001"
Environment="PATH=/old"
EnvironmentFile=-/srv/api/shop/.ats.env
MemoryMax=512M
ExecStart=/srv/api/shop/venv/bin/gunicorn \\
  app:app
Restart=on-failure
StandardOutput=append:/srv/api/shop/logs/stdout.log
ProtectSystem=full

[Install]
WantedBy=multi-user.target
'''
DOCKER = '''[Service]
User=root
ExecStart=/usr/bin/docker run --rm --name ats-shop --publish 127.0.0.1:8001:80 --env-file /srv/.env --memory 512m ats-shop:latest
ExecStop=/usr/bin/docker stop ats-shop
'''


def at(zone, *when):
    return datetime.datetime(*when, tzinfo=ZoneInfo(zone)).timestamp()


def say(zone, moment):
    return datetime.datetime.fromtimestamp(moment, ZoneInfo(zone)).strftime('%a %d %b %H:%M')


class Schedules(unittest.TestCase):
    def times(self, text, zone, *start, count=3):
        out, moment = [], at(zone, *start)
        for _ in range(count):
            moment = bg.next_after(text, zone, moment)
            out.append(say(zone, moment))
        return out

    def test_the_usual_schedules_in_a_time_zone(self):
        self.assertEqual(self.times('30 6 * * 1-5', 'Asia/Kolkata', 2027, 1, 1, 7), ['Mon 04 Jan 06:30', 'Tue 05 Jan 06:30', 'Wed 06 Jan 06:30'])
        self.assertEqual(self.times('*/15 * * * *', 'Asia/Kolkata', 2027, 1, 1, 7, 7), ['Fri 01 Jan 07:15', 'Fri 01 Jan 07:30', 'Fri 01 Jan 07:45'])
        self.assertEqual(self.times('0 9 1 * mon', 'UTC', 2027, 1, 30), ['Mon 01 Feb 09:00', 'Mon 08 Feb 09:00', 'Mon 15 Feb 09:00'])      # both given: either is enough, as in cron
        self.assertEqual(self.times('@weekly', 'UTC', 2027, 1, 1, count=1), ['Sun 03 Jan 00:00'])
        self.assertEqual(self.times('0 0 31 * *', 'UTC', 2027, 1, 31, 1, count=2), ['Wed 31 Mar 00:00', 'Mon 31 May 00:00'])
        self.assertEqual(self.times('0 0 * * 7', 'UTC', 2027, 1, 1, count=1), ['Sun 03 Jan 00:00'])

    def test_a_night_with_a_change_of_the_clock_has_every_task_once(self):
        self.assertEqual(self.times('30 2 * * *', 'Europe/Berlin', 2027, 3, 27, 3), ['Sun 28 Mar 03:00', 'Mon 29 Mar 02:30', 'Tue 30 Mar 02:30'])       # 02:30 does not exist
        self.assertEqual(self.times('30 2 * * *', 'Europe/Berlin', 2027, 10, 31, 1), ['Sun 31 Oct 02:30', 'Mon 01 Nov 02:30', 'Tue 02 Nov 02:30'])       # 02:30 is there twice

    def test_what_is_no_schedule_says_which_part(self):
        for text, word in (('* * *', 'five fields'), ('60 * * * *', '"60" is not a minute'), ('* * * * 8', 'day of the week'), ('*/0 * * * *', 'minute'), ('5-1 * * * *', 'minute'), ('x * * * *', 'minute')):
            with self.assertRaisesRegex(ValueError, word):
                bg.cron(text)
        self.assertIsNone(bg.next_after('0 0 30 2 *', 'UTC', time.time()))

    def test_the_older_name_a_browser_gives_a_zone(self):
        """Chrome says Asia/Calcutta, and Ubuntu 24.04 has no file of that name."""
        self.assertEqual(bg.zone('Asia/Calcutta').utcoffset(datetime.datetime(2027, 1, 1)), datetime.timedelta(hours=5.5))
        with mock.patch.object(bg.zoneinfo, 'TZPATH', ('/nowhere',)):
            bg._canonical.cache_clear()
            self.addCleanup(bg._canonical.cache_clear)
            self.assertEqual(bg._canonical('Asia/Calcutta'), 'Asia/Kolkata')
        for bad in ('Mars/Base', '../../etc/passwd', '', None):
            with self.assertRaises(ValueError):
                bg.zone(bad)


class Jobs(base.AppTestCase):
    def setUp(self):
        super().setUp()
        ats_operations.init(self.app)
        self.app.db.query('DELETE FROM ops_alerts')
        self.app.db.query('DROP TABLE IF EXISTS background_jobs')
        self.app.db.query('DROP TABLE IF EXISTS background_runs')
        self.service('shop')
        run = mock.patch.dict(os.environ, {'ATS_JOBS_RUN': os.path.join(self.env.state, 'jobs')})
        run.start()
        self.addCleanup(run.stop)
        self.units = {}                                    # what systemd says of each unit
        for target, name, value in ((bg, 'show', lambda names: {n: self.units[n] for n in names if n in self.units}), (self.app, 'RESTART_SETTLE_SECONDS', 0)):
            patch = mock.patch.object(target, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def service(self, name, port=18001, unit=SITE):
        self.folder = Path(self.env.storage, 'api', name)
        (self.folder / 'logs').mkdir(parents=True, exist_ok=True)
        self.add_service(name, port, runtime='python')
        Path(self.app._unit_path(name)).write_text(unit)

    def api(self, op, **args):
        return ats_api.run(self.app, op, dict({'name': 'shop'}, **args))

    def task(self, job='clean', **more):
        return self.api('background.save', **dict({'job': job, 'kind': 'task', 'command': 'python clean.py', 'schedule': '0 3 * * *'}, **more))

    def calls(self, word):
        path = Path(self.env.state, 'calls.log')
        return [line for line in path.read_text().splitlines() if word in line] if path.exists() else []

    def due(self, job='clean', ago=1.0):
        self.app.db.query('UPDATE background_jobs SET next_run=? WHERE name=?', (time.time() - ago, job))

    def runs(self, job='clean'):
        return [(r['status'], r['code'], r['note']) for r in next(j for j in self.api('background.list')['jobs'] if j['name'] == job)['runs']]

    def ends(self, text, job='clean'):
        path = Path(bg.outcome('shop.' + job))
        path.write_text(text + '\n')

    # ── what is saved ───────────────────────────────────────────────────────
    def test_a_worker_gets_a_unit_made_from_the_unit_of_its_site(self):
        self.units['shop.queue'] = {'ActiveState': 'active', 'NRestarts': '2', 'MemoryCurrent': '1048576'}
        found = self.api('background.save', job='queue', new=True, kind='worker', command='python worker.py --name "a b" 100%')
        self.assertEqual((found['warnings'], found['jobs'][0]['state'], found['jobs'][0]['restarts'], found['jobs'][0]['memory_mb']), ([], 'running', 2, 1.0))
        unit = Path(self.app._unit_path('shop.queue')).read_text()
        for line in ('BindsTo=shop.service', 'After=shop.service', 'User=gaia', 'EnvironmentFile=-/srv/api/shop/.ats.env', 'MemoryMax=512M', 'ProtectSystem=full', 'Restart=always',
                     'ExecStart=/usr/bin/env python worker.py --name "a b" "100%%"', 'WantedBy=shop.service'):
            self.assertIn(line + '\n', unit)
        self.assertRegex(unit, r'StandardOutput=append:.*/shop/logs/job-queue\.log\n')
        for gone in ('PORT=', 'gunicorn', 'PATH=/old', 'Type=notify', 'multi-user', 'stdout.log'):
            self.assertNotIn(gone, unit)

    def test_a_task_is_bound_to_nothing_that_would_start_it_again(self):
        self.task(timeout_minutes=5)
        unit = Path(self.app._unit_path('shop.clean')).read_text()
        for line in ('Type=oneshot', 'TimeoutStartSec=300', 'ExecStopPost=+/bin/sh'):
            self.assertIn(line, unit)
        for tie in ('BindsTo', 'Requires', 'Requisite', 'PartOf', 'Restart=', '[Install]'):
            self.assertNotIn(tie, unit)

    def test_a_docker_site_runs_its_jobs_in_containers_of_their_own(self):
        self.app.db.query("UPDATE services SET runtime='docker'")
        Path(self.app._unit_path('shop')).write_text(DOCKER)
        self.api('background.save', job='queue', kind='worker', command='./work.sh "a b"')
        self.task(command='./clean.sh')
        worker, task = (Path(self.app._unit_path('shop.' + n)).read_text() for n in ('queue', 'clean'))
        self.assertIn('ExecStart=/usr/bin/docker run --name ats-shop.queue --rm --env-file /srv/.env --memory 512m ats-shop:latest ./work.sh "a b"\n', worker)
        self.assertNotIn('--publish', worker + task)
        self.assertIn('ExecStop=-/bin/sh -c "/usr/bin/docker stop -t 20 ats-shop.queue', worker)
        self.assertIn('ExecStopPost=-/bin/sh -c "/usr/bin/docker stop -t 20 ats-shop.clean', task)      # systemd runs no ExecStop for a task that is cancelled

    def test_what_cannot_be_saved_says_why(self):
        for more, word in (({'job': 'Bad name'}, 'small letters'), ({'command': 'a && b'}, 'one command|&&'), ({'schedule': '61 * * * *'}, 'minute'), ({'schedule': '0 0 30 2 *'}, 'never comes'), ({'timezone': 'Mars/Base'}, 'time zone'),
                           ({'timeout_minutes': 0}, 'between 1'), ({'kind': 'x'}, 'worker or task'), ({'enabled': 'yes'}, 'true or false')):
            with self.assertRaisesRegex(ValueError, '(?i)' + word, msg=more):
                self.task(**more)
        self.task()
        with self.assertRaisesRegex(self.app.ServiceOpError, 'already'):
            self.task(new=True)
        with self.assertRaisesRegex(ValueError, 'cannot become'):
            self.task(kind='worker')
        self.app.db.query("UPDATE services SET runtime='static'")
        with self.assertRaisesRegex(self.app.ServiceOpError, 'static site'):
            self.task('other')

    def test_a_change_of_the_command_keeps_the_next_time_and_one_of_the_schedule_does_not(self):
        before = self.task()['jobs'][0]['next_run']
        self.due(ago=-5 * HOUR)
        kept = self.api('background.save', job='clean', command='python other.py')['jobs'][0]
        self.assertAlmostEqual(kept['next_run'], time.time() + 5 * HOUR, delta=10)
        self.assertEqual((kept['command'], kept['schedule']), ('python other.py', '0 3 * * *'))
        self.assertEqual(self.api('background.save', job='clean', schedule='0  3 * * *', timezone='UTC')['jobs'][0]['schedule'], '0 3 * * *')
        self.assertNotEqual(self.api('background.save', job='clean', schedule='0 4 * * *')['jobs'][0]['next_run'], before)

    # ── what the daemon does ────────────────────────────────────────────────
    def test_a_time_that_has_come_runs_once_even_with_two_daemons(self):
        self.task()
        self.due()
        threads = [threading.Thread(target=bg.tick, args=(self.app,)) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(self.calls('start --no-block shop.clean.service')), 1)
        self.assertEqual(self.runs(), [('running', None, None)])
        self.ends('success exited 0')
        bg.tick(self.app)
        self.assertEqual(self.runs(), [('ok', 0, None)])
        self.assertGreater(self.api('background.list')['jobs'][0]['next_run'], time.time())

    def test_a_time_while_the_server_was_off_is_missed_or_caught_up_once(self):
        self.task()
        self.task('late', catch_up=True)
        for job in ('clean', 'late'):
            self.due(job, ago=30 * HOUR)
        bg.tick(self.app)
        bg.tick(self.app)
        self.assertEqual([r[0] for r in self.runs()], ['missed'])
        self.assertEqual([r[0] for r in self.runs('late')], ['running'])
        self.assertEqual(len(self.calls('start --no-block shop.late.service')), 1)

    def test_a_task_waits_for_the_run_before_it_and_for_its_site(self):
        self.task()
        self.due()
        bg.tick(self.app)
        self.due()
        bg.tick(self.app)
        self.assertEqual([(r[0], r[2]) for r in self.runs()], [('skipped', 'The run before it was still going'), ('running', None)])
        self.ends('success exited 0')
        Path(self.env.state, 'active_shop').write_text('inactive')
        self.due()
        bg.tick(self.app)
        self.assertEqual(self.runs()[0], ('skipped', None, 'The service was not running'))
        with self.assertRaisesRegex(self.app.ServiceOpError, 'is stopped'):
            self.api('background.action', job='clean', action='run')
        self.assertEqual(len(self.calls('start --no-block')), 1)

    def test_every_way_a_run_can_end_and_the_alert_for_it(self):
        self.task()
        for text, expected in (('success exited 0', ('ok', 0, None)), ('exit-code exited 3', ('failed', 3, None)), ('timeout killed TERM', ('failed', None, 'It took longer than allowed and was stopped')),
                               ('oom-kill killed KILL', ('failed', None, 'It was killed: out of memory')), ('signal killed SEGV', ('failed', None, 'It was ended by the signal SEGV'))):
            self.api('background.action', job='clean', action='run')
            with self.assertRaisesRegex(self.app.ServiceOpError, 'running already'):
                self.api('background.action', job='clean', action='run')
            self.ends(text)
            self.assertEqual(self.runs()[0], expected)
            alert = self.app.db.query("SELECT active,message FROM ops_alerts WHERE alert_key='shop:task:clean'", fetch_one=True)
            self.assertEqual(bool(alert and alert['active']), expected[0] == 'failed', text)
            self.assertIn('reset-failed', self.calls('shop.clean.service')[-1])       # one alert, not a second one for a failed unit
        self.api('background.action', job='clean', action='run')
        self.assertEqual(self.api('background.action', job='clean', action='cancel')['jobs'][0]['runs'][0]['status'], 'cancelled')
        self.assertTrue(self.calls('stop shop.clean.service'))
        self.assertIn('Failed with exit code 3', '\n'.join(self.api('services.logs', source='job:clean')['lines']))

    def test_a_run_that_the_power_took_and_one_that_never_began(self):
        self.task()
        self.api('background.action', job='clean', action='run')
        with mock.patch.object(bg, '_boot', return_value='the next one'):
            self.assertEqual(self.runs()[0], ('interrupted', None, 'The server restarted'))
        self.api('background.action', job='clean', action='run')
        self.app.db.query("UPDATE background_runs SET started=started-60 WHERE status='running'")
        self.units['shop.clean'] = {'ActiveState': 'activating'}
        self.assertEqual(self.runs()[0][0], 'running')
        self.units.clear()
        self.assertEqual(self.runs()[0], ('failed', None, 'systemd did not start it'))

    def test_pause_and_stop_hold_until_someone_takes_them_back(self):
        self.task()
        self.assertEqual([(j['state'], j['next_run']) for j in self.api('background.action', job='clean', action='pause')['jobs']], [('paused', None)])
        bg.tick(self.app)
        self.assertEqual(self.calls('start --no-block'), [])
        self.assertEqual(self.api('background.action', job='clean', action='resume')['jobs'][0]['state'], 'waiting')
        self.api('background.save', job='queue', kind='worker', command='python worker.py')
        found = next(j for j in self.api('background.action', job='queue', action='stop')['jobs'] if j['name'] == 'queue')
        self.assertEqual((found['enabled'], found['state']), (False, 'stopped'))
        with self.assertRaisesRegex(ValueError, 'must be one of'):
            self.api('background.action', job='queue', action='run')

    def test_a_worker_that_is_down_raises_an_alert_and_one_that_was_stopped_does_not(self):
        self.api('background.save', job='queue', kind='worker', command='python worker.py')
        state = lambda: bool(self.app.db.query("SELECT active FROM ops_alerts WHERE alert_key='shop:worker:queue'", fetch_one=True)['active'])
        self.units['shop.queue'] = {'ActiveState': 'activating', 'ExecMainStatus': '7'}
        bg.sample(self.app, 'shop')
        self.assertTrue(state())
        self.units['shop.queue'] = {'ActiveState': 'active'}
        bg.sample(self.app, 'shop')
        self.assertFalse(state())

    # ── changing servers ────────────────────────────────────────────────────
    def test_nothing_runs_where_the_site_does_not(self):
        self.task()
        self.due()
        with mock.patch.object(bg, 'elsewhere', return_value='It runs on cloud'):
            bg.tick(self.app)
            for act in ('run', 'resume'):
                with self.assertRaisesRegex(self.app.ServiceOpError, 'runs on cloud'):
                    self.api('background.action', job='clean', action=act)
            with self.assertRaisesRegex(self.app.ServiceOpError, 'runs on cloud'):
                self.task('more')
        self.assertEqual(self.calls('start --no-block'), [])

    def test_a_load_balanced_copy_leaves_the_jobs_to_the_main_server(self):
        self.task()
        import ats_balance
        with mock.patch.object(ats_balance, 'shared', return_value={'shop': {'role': 'follower'}}):
            self.assertIn('main server only', self.api('background.list')['elsewhere'])
        with mock.patch.object(ats_balance, 'shared', return_value={'shop': {'role': 'owner'}}):
            self.assertIsNone(self.api('background.list')['elsewhere'])

    def test_jobs_are_taken_over_as_they_are_and_a_time_in_between_is_left_out(self):
        self.task(timezone='Asia/Kolkata')
        self.api('background.save', job='queue', kind='worker', command='python worker.py', enabled=False)
        carried = bg.carried(self.app, 'shop')
        self.service('other', 18002)
        bg.take(self.app, 'other', carried)
        self.assertEqual(bg.carried(self.app, 'other'), carried)
        bg.take(self.app, 'other', [j for j in carried if j['name'] == 'clean'])
        self.assertEqual([j['name'] for j in bg.jobs(self.app, 'other')], ['clean'])
        with self.assertRaises(ValueError):                            # it came from another server, so it is read like anything else that comes in
            bg.take(self.app, 'other', [dict(carried[0], command='a; b')])
        self.app.db.query('UPDATE background_jobs SET next_run=? WHERE kind=\'task\'', (time.time() - 60,))
        bg.renew(self.app, ['shop'])
        bg.tick(self.app)
        self.assertEqual([r[0] for r in self.runs()], ['missed'])
        self.assertGreater(next(j['next_run'] for j in bg.jobs(self.app, 'shop') if j['kind'] == 'task'), time.time())

    # ── the end ─────────────────────────────────────────────────────────────
    def test_deleting_a_job_or_its_service_leaves_nothing_behind(self):
        self.task()
        self.api('background.save', job='queue', kind='worker', command='python worker.py')
        self.api('background.action', job='clean', action='run')
        self.assertEqual([j['name'] for j in self.api('background.delete', job='clean')['jobs']], ['queue'])
        self.assertFalse(os.path.exists(self.app._unit_path('shop.clean')) or (self.folder / 'logs/job-clean.log').exists())
        self.assertTrue(self.calls('stop shop.clean.service'))
        bg.forget(self.app, 'shop')
        self.assertFalse(os.path.exists(self.app._unit_path('shop.queue')))
        self.assertEqual(bg.jobs(self.app), [])

    def test_the_log_of_a_job_is_listed_read_and_cleared_like_the_others(self):
        self.task()
        (self.folder / 'logs/job-clean.log').write_text('one\ntwo\n')
        found = self.api('services.logs', source='job:clean', grep='TWO')
        self.assertEqual(found['lines'], ['two'])
        self.assertIn({'id': 'job:clean', 'label': 'clean', 'exists': True, 'size_bytes': 8}, found['sources'])
        self.api('services.logs.clear', source='job:clean')
        self.assertEqual((self.folder / 'logs/job-clean.log').read_text(), '')
        for bad in ('job:', 'job:../../x', 'job:A'):
            with self.assertRaises(ValueError):
                self.api('services.logs', source=bad)


if __name__ == '__main__':
    unittest.main()
