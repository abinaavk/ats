"""Where each service keeps its data: what ATS finds, what the person says, the file it leaves, and backups that follow it."""
import json
import os
import shutil
import sqlite3
import sys
import unittest

sys.path[:0] = [os.path.dirname(os.path.dirname(os.path.abspath(__file__))), os.path.dirname(os.path.abspath(__file__))]
import ats_ai_access  # noqa: E402
import ats_api  # noqa: E402
import ats_databases  # noqa: E402
import ats_datamap  # noqa: E402
import ats_manage_runtime as runtime  # noqa: E402
from harness import load_app  # noqa: E402


def database(path, value):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with sqlite3.connect(path) as c:
        c.execute('CREATE TABLE IF NOT EXISTS t (x)')
        c.execute('DELETE FROM t')
        c.execute('INSERT INTO t VALUES (?)', (value,))
    c.close()


def value(path):
    c = sqlite3.connect(path)
    try:
        return c.execute('SELECT x FROM t').fetchone()[0]
    finally:
        c.close()


class DataMap(unittest.TestCase):
    def setUp(self):
        self.env = load_app()
        self.addCleanup(self.env.close)
        self.a = self.env.app
        self.a.check_systemd_active = lambda name: True
        self.a._systemctl_and_verify = lambda *x: None
        self.a._systemctl = lambda *x: None

    def service(self, name='site', port=8001, code='', env=None, mode='local'):
        folder, data = os.path.join(self.env.storage, 'api', name), os.path.join(self.env.storage, 'database', name)
        os.makedirs(folder), os.makedirs(data)
        with open(os.path.join(folder, 'app.py'), 'w') as stream:
            stream.write(code)
        self.a.db.query('INSERT INTO services(name,port,domain,storage_path,repo_url,runtime,container_port,database_mode) VALUES (?,?,?,?,?,?,8000,?)',
                        (name, port, name + '.example.com', self.env.storage, 'https://github.com/o/r.git', 'python', mode))
        runtime.write_env(self.a, runtime.row(self.a, name), env or {})
        return folder, data

    def where(self, name='site'):
        return ats_api.run(self.a, 'databases.where', {'service': name})

    def say(self, **args):
        return ats_api.run(self.a, 'databases.where.set', dict({'service': 'site'}, **args))

    def note(self, folder):
        with open(os.path.join(folder, '.ats.database.json')) as stream:
            return json.load(stream)

    def test_existing_services_are_recorded_without_being_touched(self):
        code, data = self.service(code="import sqlite3\nsqlite3.connect('instance/app.db')")
        database(os.path.join(code, 'instance', 'app.db'), 1)
        before = self.env.calls()
        ats_databases.upkeep(self.a)
        self.assertEqual(self.env.calls(), before)                                  # no restart, no command
        found = self.where()
        self.assertEqual((found['kind'], found['files'], found['confirmed'], found['move']), ('code', ['instance/app.db'], False, 'code'))
        note = self.note(code)
        self.assertEqual((note['kind'], note['files'], note['confirmed']), ('code', [os.path.join(code, 'instance/app.db')], False))

    def test_what_is_found(self):
        cases = {
            'folder': dict(files='data'), 'code': dict(files='code'), 'none': dict(code='print(1)'),
            'external': dict(env={'DATABASE_URL': 'postgresql://u:p4ss@db.example.net:5432/x'}), 'server': dict(env={'DB': 'mysql://u:p4ss@127.0.0.1/x'}),
        }
        for n, (kind, case) in enumerate(cases.items()):
            code, data = self.service(kind, 8010 + n, case.get('code', ''), case.get('env'))
            if case.get('files'):
                database(os.path.join(data if case['files'] == 'data' else code, 'x.sqlite'), 1)
            found = self.where(kind)
            self.assertEqual(found['kind'], kind, found)
            self.assertNotIn('p4ss', json.dumps(found) + json.dumps(self.note(code)))
        self.assertEqual(self.where('external')['server'], 'db.example.net')
        self.assertIn('does not back this database up', self.where('server')['note'])

    def test_the_persons_word_stays_and_a_difference_is_shown(self):
        code, _ = self.service()
        database(os.path.join(code, 'old.db'), 1)
        self.assertEqual(self.where()['kind'], 'code')
        self.say(kind='external', server='pi', database='shop')
        ats_datamap.sync(self.a)
        kept = self.where()
        self.assertEqual((kept['kind'], kept['server'], kept['database'], kept['confirmed'], kept['found']['kind']), ('external', 'pi', 'shop', True, 'code'))
        self.assertEqual(self.note(code)['server'], 'pi')
        self.assertTrue(os.path.isfile(os.path.join(code, 'old.db')))                # nothing moved or removed
        for bad in (dict(kind='x'), dict(kind='external'), dict(kind='external', server='<b>'), dict(kind='external', server='x', url='http://x'), dict(kind='none', other=1)):
            with self.assertRaises(ValueError, msg=bad):
                self.say(**bad)
        with self.assertRaises(self.a.ServiceOpError):
            self.say(kind='managed')

    def test_a_new_address_reaches_the_app_and_is_not_repeated_anywhere_else(self):
        code, _ = self.service(env={'KEEP': '1'})
        self.say(kind='external', server='pi', url='postgresql://u:hunter2@10.0.0.5/shop')
        env = ats_api.read_env(self.a, runtime.row(self.a, 'site'))
        self.assertEqual(env, {'KEEP': '1', 'DATABASE_URL': 'postgresql://u:hunter2@10.0.0.5/shop'})
        self.assertNotIn('hunter2', json.dumps(self.where()) + json.dumps(self.note(code)))
        self.assertEqual(self.where()['engine'], 'postgres')
        with open(self.a.AUDIT_FILE) as stream:
            self.assertNotIn('hunter2', stream.read())

    def test_backups_follow_the_record(self):
        code, data = self.service()
        self.say(kind='external', server='pi')
        self.assertEqual(runtime.row(self.a, 'site')['database_mode'], 'remote')
        self.assertFalse(self.where()['own_backup'])
        with open(os.path.join(data, 'photo.jpg'), 'w') as stream:
            stream.write('x')
        self.say(kind='external', server='pi')
        self.assertEqual(runtime.row(self.a, 'site')['database_mode'], 'local')       # its uploads are still here
        self.say(kind='folder')
        self.assertEqual(runtime.row(self.a, 'site')['database_mode'], 'local')

    def test_a_database_in_the_apps_own_folder_is_backed_up_and_comes_back_there(self):
        code, data = self.service()
        inside, beside = os.path.join(code, 'instance', 'app.db'), os.path.join(data, 'more.db')
        database(inside, 'first')
        database(beside, 'kept')
        made = ats_api.run(self.a, 'backups.create', {'name': 'site'})
        database(inside, 'second')
        database(beside, 'changed')
        ats_api.run(self.a, 'backups.restore', {'name': 'site', 'filename': made['filename'], 'source': 'local'})
        self.assertEqual((value(inside), value(beside)), ('first', 'kept'))
        self.assertEqual(sorted(os.listdir(data)), ['more.db'])                       # no trace of how it was packed
        self.assertTrue(os.path.isfile(os.path.join(code, 'app.py')))

    def test_a_backup_of_only_the_apps_folder_leaves_the_database_folder_alone(self):
        code, data = self.service()
        inside = os.path.join(code, 'app.db')
        database(inside, 1)
        made = ats_api.run(self.a, 'backups.create', {'name': 'site'})
        shutil.rmtree(data)                                                          # a service whose folder never existed is backed up too
        ats_api.run(self.a, 'backups.create', {'name': 'site'})
        os.makedirs(data)
        with open(os.path.join(data, 'upload.txt'), 'w') as stream:
            stream.write('new')
        database(inside, 2)
        ats_api.run(self.a, 'backups.restore', {'name': 'site', 'filename': made['filename'], 'source': 'local'})
        self.assertEqual(value(inside), 1)
        self.assertEqual(os.listdir(data), ['upload.txt'])

    def test_a_restore_whose_service_does_not_start_puts_both_places_back(self):
        code, data = self.service()
        inside, beside = os.path.join(code, 'app.db'), os.path.join(data, 'more.db')
        database(inside, 1), database(beside, 1)
        made = ats_api.run(self.a, 'backups.create', {'name': 'site'})
        database(inside, 2), database(beside, 2)

        def fail(*_):
            raise RuntimeError('does not start')
        self.a._systemctl_and_verify = fail
        with self.assertRaises(RuntimeError):
            ats_api.run(self.a, 'backups.restore', {'name': 'site', 'filename': made['filename'], 'source': 'local'})
        self.assertEqual((value(inside), value(beside)), (2, 2))
        self.assertEqual([x for x in os.listdir(os.path.dirname(data)) if x.startswith('.ats-restore')], [])

    def test_the_drive_copy_holds_it_too(self):
        code, _ = self.service()
        database(os.path.join(code, 'app.db'), 1)
        ok, _ = self.a.backup_gdrive_now()
        self.assertTrue(ok)
        self.assertEqual(len(os.listdir(os.path.join(self.env.state, 'remote', 'backups', 'site'))), 1)

    def test_ai_sessions_have_no_way_to_databases(self):
        for op in ats_databases.OPS:
            self.assertIsNone(ats_ai_access.group_of(op), op)

    def test_nothing_is_set_up_until_asked(self):
        out = ats_api.run(self.a, 'databases.list', {})
        self.assertFalse(out['engine']['ready'])
        self.assertEqual(out['databases'], [])
        with self.assertRaisesRegex(self.a.ServiceOpError, 'not set up'):
            ats_api.run(self.a, 'databases.create', {'name': 'x'})
        self.assertEqual(ats_databases.nightly(self.a), {'made': 0, 'failed': []})


if __name__ == '__main__':
    unittest.main()
