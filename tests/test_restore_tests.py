"""Test restores (ats_restore_test.py): a good backup passes, each way a backup can be bad is found, and nothing live is touched."""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')      # the host's own gh login must not change what these tests see
import base64
import hashlib
from pathlib import Path
import shutil
import sqlite3
import sys
import time
import unittest
from unittest import mock
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.dirname(os.path.abspath(__file__))]
import ats_api
import ats_databases
import ats_offsite
import ats_operations as ops
import ats_restore_test as tests
import test_findings as base
from database_env import DatabaseCase


class ServiceCase(base.AppTestCase):
    def setUp(self):
        super().setUp()
        self.a = self.app
        ops.init(self.a)
        with tests._db(self.a) as c:
            for table in ('services', 'backups', 'restore_tests', 'ops_alerts', 'ops_state'):
                c.execute('DELETE FROM ' + table)
        for folder in (self.a.BACKUP_DIR, os.path.join(self.env.storage, 'database'), os.path.join(self.env.state, 'remote')):
            shutil.rmtree(folder, ignore_errors=True)
        self.svc = self.add_service()
        tests._looked.clear()
        self.dir = Path(self.env.storage) / 'database' / 'svc'
        (self.dir / 'uploads').mkdir(parents=True, exist_ok=True)
        (self.dir / 'uploads' / 'photo.jpg').write_text('photo')
        self.fill('app.db', 300)

    def fill(self, leaf, rows):
        db = sqlite3.connect(self.dir / leaf)
        db.execute('CREATE TABLE IF NOT EXISTS visits(id INTEGER PRIMARY KEY, who TEXT)')
        db.executemany('INSERT INTO visits(who) VALUES (?)', [('someone ' * 20,)] * rows)
        db.commit()
        db.close()

    def backup(self, **args):
        made = ats_api.run(self.a, 'backups.create', dict(args, name='svc'))
        return self.a.db.query('SELECT * FROM backups WHERE filename=?', (made['filename'],), fetch_one=True)

    def verify(self, row):
        return ats_api.run(self.a, 'backups.verify', {'name': 'svc', 'id': row['id']})

    def alerts(self):
        with ops.connection(self.a) as c:
            return {r['alert_key']: r['message'] for r in c.execute('SELECT * FROM ops_alerts WHERE active=1')}

    def leftovers(self):
        return [p for p in os.listdir(self.a.BACKUP_DIR) if p.startswith('.')]


class ServiceTests(ServiceCase):
    def test_a_good_backup_comes_back_and_the_live_files_stay_as_they_are(self):
        row = self.backup()
        before = {p: (p.stat().st_mtime_ns, p.stat().st_ino) for p in self.dir.rglob('*')}
        result = self.verify(row)
        self.assertEqual((result['state'], result['restore_tested'], result['location']), ('passed', True, 'local'), result)
        self.assertEqual(result['message'], '1 database with 1 table and 300 rows, and 1 other file came back')
        self.assertEqual(before, {p: (p.stat().st_mtime_ns, p.stat().st_ino) for p in self.dir.rglob('*')})
        self.assertEqual((self.alerts(), self.leftovers()), ({}, []))
        self.assertNotIn('systemctl stop', self.env.calls())

    def test_a_damaged_file_fails_raises_an_alert_and_a_good_backup_clears_it(self):
        row = self.backup()
        path = Path(row['local_path'])
        data = bytearray(path.read_bytes())
        data[len(data) // 2] ^= 255
        path.write_bytes(data)
        result = self.verify(row)
        self.assertEqual(result['state'], 'failed')
        self.assertIn('changed or was damaged', self.alerts()['svc:restore'])
        self.a.db.query('UPDATE backups SET checksum=NULL')                    # without a checksum, the unpacking finds it
        self.assertEqual(self.verify(row)['state'], 'failed')
        self.assertEqual(self.verify(self.backup())['state'], 'passed')
        self.assertEqual(self.alerts(), {})

    def test_an_archive_that_is_whole_but_holds_a_broken_database_fails(self):
        # What a checksum can never find: the file was already bad when it was backed up.
        row = self.backup()
        path = Path(row['local_path'])
        broken = bytearray((self.dir / 'app.db').read_bytes())
        broken[4096 * 2 + 8:4096 * 3] = b'\xff' * (4096 - 8)
        with zipfile.ZipFile(path, 'w') as z:
            z.writestr('app.db', bytes(broken))
        self.a.db.query('UPDATE backups SET checksum=? WHERE id=?', (self.a.calculate_file_hash(str(path)), row['id']))
        ops.check_archive(self.a, {'name': 'svc', 'id': row['id']})             # the quick check is satisfied
        result = self.verify(row)
        self.assertEqual(result['state'], 'failed', result)
        self.assertIn('app.db is damaged in it', result['message'])

    def test_files_that_were_left_out_make_it_incomplete(self):
        with mock.patch.object(self.a, '_free_bytes', return_value=8):         # no room: a backup then holds the top of the folder only
            row = self.backup()
        two_minutes_on = lambda name: real_time(name) + 120                    # nobody can set the time of a file's last change
        with mock.patch.object(tests, 'made_at', two_minutes_on):
            result = self.verify(row)
        self.assertEqual((result['state'], result['detail']['missing']), ('incomplete', ['uploads/photo.jpg']))
        self.assertIn('uploads/photo.jpg', self.alerts()['svc:restore'])
        time.sleep(1.1)
        (self.dir / 'later.txt').write_text('made after the backup')
        with mock.patch.object(tests, 'made_at', lambda name: real_time(name) + 120):
            newer = self.backup()
            self.assertEqual(self.verify(newer)['state'], 'passed')
            self.assertEqual(self.verify(row)['state'], 'passed')              # an older backup is not compared with what is there now
        self.assertEqual(self.alerts(), {})

    def test_no_room_is_said_and_is_not_called_a_bad_backup(self):
        row = self.backup()
        with mock.patch.object(self.a, '_free_bytes', return_value=1000):
            result = self.verify(row)
        self.assertEqual(result['state'], 'untested')
        self.assertIn('could not be tested', self.alerts()['svc:restore'])

    def test_an_encrypted_copy_on_drive_is_fetched_decrypted_and_tested(self):
        self.backup(gdrive=True)
        row = tests.newest(self.a, self.svc, 'gdrive')
        self.assertEqual((self.verify(row)['state'], self.leftovers()), ('passed', []))
        remote = next(Path(self.env.state, 'remote').rglob('*.enc'))
        remote.write_bytes(b'nobody can read this')
        self.a.db.query('UPDATE backups SET checksum=NULL')
        self.assertIn('could not be decrypted', self.verify(row)['message'])
        remote.unlink()
        self.assertEqual(self.verify(row)['state'], 'untested')                 # the Drive did not give it
        self.assertIn('svc:restore:drive', self.alerts())
        self.assertNotIn('svc:restore', self.alerts())

    def test_a_backup_of_another_service_is_refused(self):
        row = self.backup()
        self.add_service('other', port=8123)
        with self.assertRaises(ValueError):
            ats_api.run(self.a, 'backups.verify', {'name': 'other', 'id': row['id']})


class ScheduleTests(ServiceCase):
    def states(self):
        return [(r['location'], r['state']) for r in tests.run_due(self.a)]

    def test_the_newest_backup_is_tested_once_a_day_and_drive_once_a_week(self):
        self.assertEqual(self.states(), [])                                    # no backup yet
        self.backup(gdrive=True)
        tests._looked.clear()
        self.assertEqual(self.states(), [('local', 'passed'), ('gdrive', 'passed')])
        self.assertEqual(self.states(), [])
        time.sleep(1.1)
        self.backup(gdrive=True)
        self.assertEqual(tests.due(self.a), [])
        now = time.time()
        self.assertEqual([(k, w) for k, _, w in tests.due(self.a, now + 21 * 3600)], [('service', 'local')])
        self.assertEqual([(k, w) for k, _, w in tests.due(self.a, now + 7 * 86400)], [('service', 'local'), ('service', 'gdrive')])

    def test_after_a_bad_backup_the_next_one_does_not_wait(self):
        row = self.backup()
        Path(row['local_path']).write_bytes(b'nothing')
        self.assertEqual(self.states(), [('local', 'failed')])
        self.assertEqual(self.states(), [])
        time.sleep(1.1)
        self.backup()
        self.assertEqual(self.states(), [('local', 'passed')])

    def test_a_backup_that_has_what_the_last_one_missed_clears_both_alerts_at_once(self):
        self.backup(gdrive=True)
        self.fill('late.db', 3)
        tests._looked.clear()
        with mock.patch.object(tests, 'made_at', lambda name: time.time() + 120):       # as if an older ATS had left the file out
            self.assertEqual(self.states(), [('local', 'incomplete'), ('gdrive', 'incomplete')])
        self.assertEqual(self.states(), [])
        self.assertEqual(len(self.alerts()), 2)
        time.sleep(1.1)
        self.backup(gdrive=True)
        self.assertEqual(self.states(), [('local', 'passed'), ('gdrive', 'passed')])
        self.assertEqual(self.alerts(), {})

    def test_it_can_be_weekly_or_off_and_the_page_shows_the_last_result(self):
        self.backup()
        self.assertEqual(ats_api.run(self.a, 'backups.tests.set', {'every': 'off'}), {'every': 'off'})
        self.assertEqual(self.states(), [])
        ats_api.run(self.a, 'backups.tests.set', {'every': 'week'})
        self.assertEqual(self.states(), [('local', 'passed')])
        with self.assertRaises(ValueError):
            ats_api.run(self.a, 'backups.tests.set', {'every': 'hour'})
        page = ats_api.run(self.a, 'backups.tests.list', {})
        self.assertEqual(page['settings'], {'every': 'week'})
        self.assertEqual([(t['kind'], t['name'], t['local']['state'], t['gdrive']) for t in page['tests']], [('service', 'svc', 'passed', None)])
        self.assertEqual(page['tests'][0]['newest']['id'], page['tests'][0]['local']['backup_id'])

    def test_one_at_a_time_and_what_a_cut_off_test_left_is_removed(self):
        row = self.backup()
        (Path(self.a.BACKUP_DIR) / '.ats-test-old' / 'restored').mkdir(parents=True)
        with tests._one_at_a_time(self.a):
            self.assertEqual(self.leftovers(), [])
            self.assertEqual(tests.run_due(self.a), [])
            with self.assertRaises(self.a.ServiceOpError) as caught, mock.patch.object(tests, '_one_at_a_time', lambda a, wait: real(a, 0)):
                self.verify(row)
        self.assertEqual(caught.exception.code, 'busy')


class KeyTests(ServiceCase):
    def setUp(self):
        super().setUp()
        for leaf in os.listdir(self.a.ATS_HOME):
            if leaf.startswith('.backup_key'):
                os.unlink(os.path.join(self.a.ATS_HOME, leaf))
        fake = Path(self.env.bin, 'openssl')                                     # the real one: this is about keys
        fake.rename(fake.with_name('openssl-off'))
        self.addCleanup(lambda: fake.with_name('openssl-off').rename(fake))

    def test_a_new_server_opens_the_drive_copies_of_a_dead_one_with_its_key(self):
        self.backup(gdrive=True)
        row = tests.newest(self.a, self.svc, 'gdrive')
        shown = ats_api.run(self.a, 'backups.key', {})
        self.assertRegex(shown['key'], '^[0-9a-f]{64}$')
        os.unlink(self.a.ENCRYPTION_KEY_FILE)                                    # the disk died; this is the new server
        self.assertEqual(self.verify(row)['state'], 'failed')
        fresh = ats_api.run(self.a, 'backups.key', {})                           # it has already made a key of its own
        self.assertNotEqual(fresh['key'], shown['key'])
        self.assertEqual(self.verify(row)['state'], 'failed')
        added = ats_api.run(self.a, 'backups.key.add', {'key': ' ' + shown['key'].upper() + '\n'})
        self.assertEqual(added, {'id': shown['id'], 'used_for': 'older copies'})
        self.assertEqual(self.verify(row)['state'], 'passed')
        ats_api.run(self.a, 'backups.restore', {'name': 'svc', 'id': row['id'], 'source': 'gdrive'})
        self.assertEqual(ats_api.run(self.a, 'backups.key', {})['key'], fresh['key'])       # new backups go on with its own
        self.assertEqual(oct(os.stat(self.a.ENCRYPTION_KEY_FILE + '.' + shown['id']).st_mode & 0o777), '0o600')

    def test_a_server_without_a_key_goes_on_with_the_one_it_is_given(self):
        ats_api.run(self.a, 'backups.key.add', {'key': 'ab' * 32})
        self.assertEqual(ats_api.run(self.a, 'backups.key', {})['key'], 'ab' * 32)
        for bad in ('', 'ab' * 31, 'zz' * 32, None, 7):
            with self.assertRaises(ValueError):
                ats_api.run(self.a, 'backups.key.add', {'key': bad})


class FetchTests(ServiceCase):
    """backups.fetch with a Monitor that is a function: the signed connection itself is tested with the real one in ats-monitor."""
    def serve(self, filename, data, **wrong):
        def ask(store, path, question, timeout):
            self.assertEqual((path, question['ticket']), (ats_offsite.BACKUP_PATH, 'ab' * 16))
            i = question['index']
            return dict({'ok': True, 'filename': filename, 'size': len(data), 'parts': -(-len(data) // 1000), 'index': i,
                         'sha256': hashlib.sha256(data).hexdigest(), 'data': base64.b64encode(data[i * 1000:(i + 1) * 1000]).decode()}, **wrong)
        return mock.patch('ats_agent.ask', ask)

    def fetch(self):
        return ats_api.run(self.a, 'backups.fetch', {'name': 'svc', 'ticket': 'ab' * 16})

    def test_a_backup_the_monitor_kept_becomes_one_of_this_servers_and_restores(self):
        row = self.backup()
        data = Path(row['local_path']).read_bytes()
        ats_api.run(self.a, 'backups.delete', {'id': row['id']})
        self.fill('app.db', 50)
        with self.serve(row['filename'], data):
            self.assertEqual(self.fetch()['filename'], row['filename'])
            self.fetch()                                                         # twice is the same backup, not two
        rows = self.a.db.query('SELECT * FROM backups', fetch_all=True)
        self.assertEqual(([r['checksum'] for r in rows], self.leftovers()), ([row['checksum']], []))
        self.assertEqual(self.verify(rows[0])['state'], 'passed')
        ats_api.run(self.a, 'backups.restore', {'name': 'svc', 'id': rows[0]['id']})
        self.assertEqual(sqlite3.connect(self.dir / 'app.db').execute('SELECT count(*) FROM visits').fetchone()[0], 300)

    def test_what_is_damaged_wrong_or_of_another_service_is_not_kept(self):
        row = self.backup()
        data = Path(row['local_path']).read_bytes()
        ats_api.run(self.a, 'backups.delete', {'id': row['id']})
        for name, content, wrong in ((row['filename'], data, {'sha256': '0' * 64}), (row['filename'], b'x' * 5000, {}), ('other_db_20260101_000000.zip', data, {}),
                                     ('../svc_db_20260101_000000.zip', data, {}), (row['filename'], data, {'size': 10 ** 15})):
            with self.subTest(name=name, wrong=wrong), self.serve(name, content, **wrong), self.assertRaises((self.a.ServiceOpError, ValueError)):
                self.fetch()
        self.assertEqual((self.a.db.query('SELECT * FROM backups', fetch_all=True), os.listdir(self.a.BACKUP_DIR)), ([], []))


real, real_time = tests._one_at_a_time, tests.made_at


class DatabaseTests(DatabaseCase):
    def sql(self, name, *statements):
        d = ats_databases.find(self.a, name)
        role = ats_databases._roles(d)['own']
        with ats_databases.admin(self.a, d['pg']) as c:
            c.run(f'SET ROLE {role}')
            for s in statements:
                c.run(s)

    def databases_here(self):
        with ats_databases.admin(self.a) as c:
            return sorted(r[0] for r in c.query('SELECT datname::text FROM pg_database').rows), sorted(r[0] for r in c.query('SELECT rolname::text FROM pg_roles').rows)

    def leftovers(self):
        return [x for base in tests._bases(self.a) if os.path.isdir(base) for x in os.listdir(base) if x.startswith(tests.SCRATCH)]

    def test_a_dump_is_loaded_into_a_postgresql_of_its_own(self):
        self.op('create', name='shop')
        self.sql('shop', 'CREATE TABLE orders(id int primary key, what text)', "INSERT INTO orders SELECT i, 'thing' FROM generate_series(1,1234) i",
                 'CREATE SCHEMA more', 'CREATE TABLE more."odd ""name"(a int)', 'CREATE EXTENSION pg_trgm')
        made, before = self.op('backup', name='shop'), self.databases_here()
        result = self.op('backup.test', id=made['id'])
        self.assertEqual((result['state'], result['message']), ('passed', '2 tables with 1,234 rows came back'), result)
        self.assertEqual((self.databases_here(), self.leftovers()), (before, []))
        self.assertEqual(os.popen('pgrep -f [.]ats-test-').read(), '')
        self.assertEqual([t['local']['state'] for t in ats_api.run(self.a, 'backups.tests.list', {})['tests'] if t['name'] == 'shop'], ['passed'])

    def test_a_dump_that_does_not_load_fails_and_its_alert_stays(self):
        self.op('create', name='brittle')
        self.sql('brittle', 'CREATE TABLE t(a text)', "INSERT INTO t SELECT repeat(md5(i::text), 20) FROM generate_series(1,2000) i")
        made = self.op('backup', name='brittle')
        row = ats_databases._backup_row(self.a, made['id'])
        data = bytearray(Path(row['path']).read_bytes())
        data[len(data) // 2:len(data) // 2 + 200] = b'\0' * 200
        Path(row['path']).write_bytes(data)
        self.assertIn('damaged', self.op('backup.test', id=made['id'])['message'])
        with ats_databases.records(self.a) as c:
            c.execute('UPDATE managed_backups SET sha256=NULL WHERE id=?', (made['id'],))
        result = self.op('backup.test', id=made['id'])
        self.assertEqual(result['state'], 'failed')
        self.assertIn('does not load', result['message'])
        self.assertEqual(self.leftovers(), [])
        ops.collect(self.a, backups=False)                                       # the minute's round used to clear every alert of a database
        with ops.connection(self.a) as c:
            self.assertEqual(c.execute("SELECT active FROM ops_alerts WHERE name='brittle'").fetchone()['active'], 1)

    def test_a_dump_the_monitor_kept_is_listed_here_and_can_be_brought_back(self):
        self.op('create', name='away')
        self.sql('away', 'CREATE TABLE t(a int)', 'INSERT INTO t VALUES (1),(2)')
        row = ats_databases._backup_row(self.a, self.op('backup', name='away')['id'])
        data = Path(row['path']).read_bytes()
        self.op('backup.delete', id=row['id'])
        answer = lambda store, path, q, timeout: {'filename': row['filename'], 'size': len(data), 'parts': 1, 'index': 0, 'sha256': row['sha256'], 'data': base64.b64encode(data).decode()}
        with mock.patch('ats_agent.ask', answer):
            here = self.op('backup.fetch', pg=row['pg'], ticket='ab' * 16)
            gone = self.op('backup.fetch', pg='other_12ab', ticket='ab' * 16)     # a database this server never had
        self.assertEqual((here['here'], gone['here']), (True, False))
        self.op('revive', name='away-two', backup_id=gone['id'])
        self.assertEqual(self.op('backup.test', id=gone['id'])['state'], 'passed')
        with mock.patch('ats_agent.ask', answer):
            for bad in ('../x', '', 'Other_12ab'):
                self.refused('validation', 'backup.fetch', pg=bad, ticket='ab' * 16)

    def test_code_in_a_dump_runs_with_no_more_than_the_owners_rights(self):
        self.op('create', name='sly')
        self.sql('sly', "CREATE FUNCTION who() RETURNS text LANGUAGE plpgsql IMMUTABLE AS $$ BEGIN RETURN current_setting('is_superuser'); END $$",
                 'CREATE TABLE seen(a text)', "INSERT INTO seen VALUES ('x')", 'CREATE INDEX ON seen((who()))',
                 "CREATE FUNCTION no() RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$ BEGIN IF current_setting('is_superuser') = 'on' THEN RAISE EXCEPTION 'ran as superuser'; END IF; RETURN true; END $$",
                 'ALTER TABLE seen ADD CHECK (no()) NOT VALID')
        made = self.op('backup', name='sly')
        self.assertEqual(self.op('backup.test', id=made['id'])['state'], 'passed')


if __name__ == '__main__':
    unittest.main()
