"""The ATS log (ats_oplog.py): what is written, what never is, who it names, and that a broken log never stops the work."""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')
import asyncio
import contextlib
import io
import json
import sqlite3
import stat
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

import ats_ai_access as ai
import ats_cluster as cluster
import ats_headless
import ats_oplog as log
import ats_remote


class Fail(Exception):
    def __init__(self, text, code='failed'):
        super().__init__(text)
        self.code = code


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.warnings = []
        self.app = types.SimpleNamespace(ATS_HOME=self.tmp.name, logger=types.SimpleNamespace(warning=lambda *a: self.warnings.append(a)))
        log._process['actor'] = None
        log._pruned['at'] = time.time()

    def entries(self, **args):
        return log.listing(self.app, args)['entries']

    def raw(self):
        with contextlib.closing(sqlite3.connect(log.path(self.app))) as db:
            return '\n'.join(str(r) for r in db.execute('SELECT * FROM log'))


class WritingTests(Base):
    def test_operation_with_result_duration_and_steps(self):
        who = {'kind': 'person', 'name': 'asha', 'via': 'web'}
        with log.operation(self.app, 'services.deploy', args={'name': 'shop', 'env': {'DB_PASSWORD': 'hunter2'}}, actor=who):
            log.event(self.app, 'DEPLOY_START', 'shop', {'runtime': 'python'})
            time.sleep(0.02)
        entry, = self.entries()
        self.assertEqual((entry['op'], entry['target'], entry['state'], entry['actor'], entry['actor_kind'], entry['via']),
                         ('services.deploy', 'shop', 'ok', 'asha', 'person', 'web'))
        self.assertGreaterEqual(entry['ms'], 20)
        self.assertEqual([s['op'] for s in entry['steps']], ['DEPLOY_START'])
        self.assertEqual(entry['detail']['env_names'], ['DB_PASSWORD'])
        self.assertNotIn('hunter2', self.raw())

    def test_failure_and_refusal(self):
        for code, state in (('conflict', 'failed'), ('denied', 'denied')):
            with self.assertRaises(Fail), log.operation(self.app, 'services.delete', args={'name': 'shop'}):
                raise Fail('no', code)
            self.assertEqual((self.entries()[0]['state'], self.entries()[0]['code']), (state, code))

    def test_running_is_visible_and_a_dead_process_is_not_left_running(self):
        entry = log.begin(self.app, 'services.deploy', {'name': 'shop'})
        self.assertEqual(self.entries()[0]['state'], 'running')
        with log.connection(self.app) as db:
            db.execute('UPDATE log SET pid=999999999, at=at-60 WHERE uid=?', (entry['uid'],))
        self.assertEqual((self.entries()[0]['state'], self.entries()[0]['code']), ('failed', 'interrupted'))

    def test_no_secret_value_is_ever_written(self):
        secrets = {'token': 'cf-token-AAA', 'content': 'tunnel: BBB', 'url': 'postgres://u:CCC@h/db', 'env': {'KEY': 'DDD'}, 'new_secret': 'EEE',
                   'repo_url': 'https://user:FFF@github.com/o/r.git', 'something_new': 'GGG', 'name': 'shop'}
        with self.assertRaises(Fail), log.operation(self.app, 'x.y', args=secrets):
            log.event(self.app, 'STEP', 'shop', {'webhook_secret': 'HHH', 'error': 'clone https://a:III@github.com/o/r failed', 'nested': {'k': 'JJJ'},
                                                 'note': 'password=KKK token: LLL ghp_MMMMMMMMMMMM'})
            raise Fail('push to https://x:NNN@github.com/o/r with password=OOO and atsk_abcdef_PPPPPPPPPPPP')
        raw = self.raw()
        for secret in ('AAA', 'BBB', 'CCC', 'DDD', 'EEE', 'FFF', 'GGG', 'HHH', 'III', 'JJJ', 'KKK', 'LLL', 'MMM', 'NNN', 'OOO', 'PPP'):
            self.assertNotIn(secret, raw)
        self.assertIn('github.com/o/r.git', raw)
        self.assertIn('something_new', raw)                     # the name is there, the value is not

    def test_page_reads_are_not_kept_but_ai_and_key_reads_are(self):
        for kind, kept in (('person', 0), ('terminal', 0), ('ai', 1), ('key', 2)):
            with log.operation(self.app, 'services.get', args={'name': 'shop'}, actor={'kind': kind, 'name': 'x'}):
                pass
            self.assertEqual(len(self.entries()), kept, kind)

    def test_looking_at_the_rows_of_a_database_is_kept_once_for_each_table(self):
        who = {'kind': 'person', 'name': 'asha', 'via': 'web'}
        for args in ({'table': 'people'}, {'table': 'people', 'offset': 50}, {'table': 'people', 'column': 'name', 'find': 'has', 'value': 'O Hara'}, {'table': 'orders'}):
            with log.operation(self.app, 'tables.rows', args=dict(args, database='club'), actor=who):
                pass
        kept = {e['detail']['table']: e for e in self.entries()}
        self.assertEqual({k: (e['target'], e['actor'], e['state'], e['repeats']) for k, e in kept.items()}, {'people': ('club', 'asha', 'ok', 2), 'orders': ('club', 'asha', 'ok', 0)})
        self.assertNotIn('Hara', self.raw())
        self.assertFalse([op for _, ops in ai.GROUPS.values() for op in ops if op in log.VIEWS])             # an AI session has no way there

    def test_a_failing_read_is_one_row_with_a_count(self):
        for _ in range(5):
            with self.assertRaises(Fail), log.operation(self.app, 'services.list', actor={'kind': 'person', 'name': 'x'}):
                raise Fail('database is locked')
        entry, = self.entries()
        self.assertEqual((entry['state'], entry['repeats']), ('failed', 4))

    def test_every_operation_that_changes_something_is_kept(self):
        """READS must hold only operations that look: anything else missing from the log would be a silent change."""
        for op in log.READS - {'operations.collect'}:
            self.assertRegex(op, r'(list|get|check|read|suggest|status|status_text|logs|inspect|info|dependencies|backups|where|resources|local_state|settings|export|heads|preview|plan)$')

    def test_a_broken_log_never_stops_the_work(self):
        self.app.ATS_HOME = os.path.join(self.tmp.name, 'missing', 'folder')
        with log.operation(self.app, 'services.deploy', args={'name': 'shop'}):
            log.event(self.app, 'STEP', 'shop')
        with self.assertRaises(Fail), log.operation(self.app, 'services.deploy'):
            raise Fail('real error')
        self.assertTrue(self.warnings)

    def test_the_file_is_private_and_links_are_not_followed(self):
        log.event(self.app, 'STEP')
        self.assertEqual(stat.S_IMODE(os.stat(log.path(self.app)).st_mode), 0o600)
        with tempfile.TemporaryDirectory() as other:
            victim = Path(other) / 'victim'; victim.write_text('x')
            home = Path(other) / 'home'; home.mkdir()
            (home / log.FILE).symlink_to(victim)
            self.app.ATS_HOME = str(home)
            log.event(self.app, 'STEP')
            self.assertEqual(victim.read_text(), 'x')


class ActorTests(Base):
    def test_unknown_or_malformed_actor_falls_back(self):
        for bad in (None, 'root', {}, {'kind': 'admin', 'name': 'x'}, []):
            with mock.patch.dict(os.environ, {'SUDO_USER': 'gaia'}):
                self.assertEqual(log.actor(bad), {'kind': 'terminal', 'name': 'gaia', 'via': 'command line'})
        self.assertNotIn('\n', log.actor({'kind': 'key', 'name': 'a\nb' + 'c' * 500})['name'])
        self.assertLessEqual(len(log.actor({'kind': 'key', 'name': 'c' * 500})['name']), 80)

    def test_steps_carry_the_operations_actor_also_from_a_thread(self):
        async def main():
            with log.operation(self.app, 'webhook.deliver', 'shop', actor=log.WEBHOOK):
                await asyncio.to_thread(log.event, self.app, 'UPDATE', 'shop')
        asyncio.run(main())
        step, = [e for e in self.entries(steps=True) if e['op'] == 'UPDATE']
        self.assertEqual(step['actor_kind'], 'webhook')

    def test_the_daemon_is_not_a_person(self):
        log.set_process_actor(log.SYSTEM)
        log.event(self.app, 'ALERT_RAISED', 'shop')
        self.assertEqual(self.entries()[0]['actor_kind'], 'system')


class HeadlessTests(Base):
    def invoke(self, op, payload):
        fake = types.ModuleType('ats_api'); seen = []

        def run(app, op, args):
            seen.append(args)
            if args.get('fail'):
                raise ValueError('bad input')
            return {}
        fake.run = run
        source = Path(self.tmp.name) / 'app.py'
        source.write_text(f'ATS_HOME = {self.tmp.name!r}\nimport logging\nlogger = logging.getLogger("x")\ndef redact_repo_url(t): return t\n')
        with mock.patch.dict(sys.modules, {'ats_api': fake}), mock.patch.object(sys, 'argv', ['app.py', '--api', op]), \
                mock.patch.object(sys, 'stdin', io.StringIO(json.dumps(payload))), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            ats_headless.main(str(source))
        return seen

    def test_actor_is_taken_off_and_the_operation_logged(self):
        seen = self.invoke('services.action', {'name': 'shop', 'action': 'stop', '_actor': {'kind': 'key', 'name': 'claude', 'via': 'mcp'}})
        self.assertEqual(seen, [{'name': 'shop', 'action': 'stop'}])
        entry, = self.entries()
        self.assertEqual((entry['op'], entry['actor_kind'], entry['actor'], entry['via'], entry['detail']['action']), ('services.action', 'key', 'claude', 'mcp', 'stop'))

    def test_failure_is_logged(self):
        self.invoke('services.action', {'name': 'shop', 'fail': True})
        self.assertEqual((self.entries()[0]['state'], self.entries()[0]['error']), ('failed', 'bad input'))


class AiTests(Base):
    def test_an_ai_session_cannot_name_someone_else(self):
        store = cluster.Store(Path(self.tmp.name) / 'local.sqlite3')
        store.configure('local', 'Local', webhook='hooks.example.com')
        ai.save(store, {'enabled': True, 'rules': {'delete': 'off'}})
        calls, refused = [], []

        async def runner(op, args, emit):
            calls.append((args, ai.ASKING.get()))
            return {'t': 'result', 'ok': True, 'data': {}}
        server = ai.Server(store, runner, {0}, denied=lambda *a: refused.append(a))

        async def emit(event):
            pass
        policy = ai.load(store)
        forged = {'kind': 'person', 'name': 'owner'}
        asyncio.run(server.local('services.action', {'name': 'shop', 'action': 'restart', '_actor': forged}, 'claude', emit, policy))
        self.assertEqual(calls, [({'name': 'shop', 'action': 'restart'}, {'kind': 'ai', 'name': 'claude', 'via': 'ats-ai'})])
        with self.assertRaises(ai.Refused):
            asyncio.run(server.local('services.delete', {'name': 'shop', '_actor': forged}, 'claude', emit, policy))
        op, args, actor, reason = refused[0]
        self.assertEqual((op, actor['kind'], '_actor' in args), ('services.delete', 'ai', False))


class RemoteTests(Base):
    def test_requests_from_the_monitor_are_logged_with_who_asked(self):
        with mock.patch.object(ats_remote, 'LOG_APP', self.app), mock.patch.object(ats_remote, '_dispatch', return_value={'secret': 'NEVER'}):
            ats_remote.dispatch(None, {'kind': 'rotate', 'actor': {'kind': 'person', 'name': 'asha', 'via': 'web'}})
            ats_remote.dispatch(None, {'kind': 'update', 'targets': 'both'})
            ats_remote.dispatch(None, {'kind': 'status'})
        self.assertEqual([(e['op'], e['actor']) for e in self.entries()], [('monitor.update', 'Monitor'), ('monitor.rotate', 'asha')])
        self.assertNotIn('NEVER', self.raw())


class ReadingTests(Base):
    def fill(self):
        for i, (op, target, kind) in enumerate((('services.action', 'shop', 'person'), ('services.action', 'blog', 'key'), ('backups.create', 'shop', 'schedule'))):
            with log.operation(self.app, op, target, actor={'kind': kind, 'name': f'n{i}'}):
                pass

    def test_filters_search_and_paging(self):
        self.fill()
        self.assertEqual(len(self.entries(actor_kind='key')), 1)
        self.assertEqual({e['target'] for e in self.entries(targets=['blog'])}, {'blog'})
        self.assertEqual(self.entries(targets=[]), [])                   # someone who may see nothing sees nothing
        self.assertEqual(len(self.entries(search='shop backups')), 1)
        self.assertEqual(self.entries(search='%'), [])
        self.assertEqual(len(self.entries(until=time.time() - 60)), 0)
        first = log.listing(self.app, {'limit': 2})
        self.assertTrue(first['more'])
        rest = log.listing(self.app, {'limit': 2, 'before': first['entries'][-1]['id']})
        self.assertEqual((len(rest['entries']), rest['more']), (1, False))

    def test_bad_filters(self):
        for bad in ({'limit': 0}, {'limit': True}, {'state': 'x'}, {'state': []}, {'actor_kind': 'root'}, {'targets': 'shop'}, {'search': 'x' * 101}, {'since': 'x'}, {'before': '1'}):
            with self.assertRaises(ValueError, msg=bad):
                log.listing(self.app, bad)

    def test_clean_up_and_its_own_entry(self):
        self.fill()
        with log.connection(self.app) as db:
            db.execute("UPDATE log SET at=at-40*86400 WHERE target='shop'")
        self.assertEqual(log.clear(self.app, {'days': 30})['removed'], 2)
        self.assertEqual([e['op'] for e in self.entries()], ['LOG_CLEARED', 'services.action'])
        for bad in ({}, {'days': -1}, {'days': True}, {'days': 1, 'x': 1}):
            with self.assertRaises(ValueError):
                log.clear(self.app, bad)

    def test_retention(self):
        self.fill()
        with log.connection(self.app) as db:
            db.execute('UPDATE log SET at=at-100*86400 WHERE id=1')
        self.assertEqual(log.set_settings(self.app, {'keep_days': 30})['keep_days'], 30)
        self.assertEqual(len(self.entries()), 2)
        for bad in ({}, {'keep_days': 0}, {'keep_rows': 1}, {'x': 1}, {'keep_days': True}):
            with self.assertRaises(ValueError):
                log.set_settings(self.app, bad)


class WholeAppTests(unittest.TestCase):
    """audit_log() in the real app.py feeds the log, and the log.* operations answer."""

    def test_audit_entries_reach_the_log(self):
        from harness import load_app
        env = load_app(); self.addCleanup(env.close)
        app = env.app
        app.audit_log('CONFIG_UPDATE', 'shop', {'fields': ['port'], 'token': 'NEVER'})
        import ats_api
        found = ats_api.run(app, 'log.list', {})['entries']
        self.assertEqual((found[0]['op'], found[0]['target'], found[0]['detail']), ('CONFIG_UPDATE', 'shop', {'fields': ['port']}))
        self.assertIn('CONFIG_UPDATE', Path(app.AUDIT_FILE).read_text())        # the old trace is still written


if __name__ == '__main__':
    unittest.main()
