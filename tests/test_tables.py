"""Looking at the tables of a database (docs/tables.md): a real PostgreSQL, and SQLite files that belong to other users."""
import json
import os
import shutil
import sqlite3
import subprocess
import threading
import types
import unittest
from unittest import mock

from database_env import DatabaseCase

import ats_databases
import ats_datamap
import ats_pgwire as pg
import ats_tables

ODD = 'Odd "name; DROP TABLE people; --'


class PostgresTests(DatabaseCase):
    def setUp(self):
        shown = self.op('create', name='club')['shown_once']
        self.addCleanup(self.op, 'delete', name='club', confirm='club')
        rest = shown['url'].split('://', 1)[1]
        (self.user, self.password), (address, self.pg) = rest.split('@')[0].split(':'), rest.split('@')[1].split('/')
        self.port = int(address.split(':')[1])

    def connect(self):
        return pg.Connection('127.0.0.1', self.port, self.user, self.pg, self.password, timeout=20)

    def look(self, op, **args):
        try:
            return ats_tables.run(self.a, 'tables.' + op, dict({'database': 'club'}, **args))
        except self.a.ServiceOpError as error:
            return error.code, str(error)

    def people(self):
        with self.connect() as c:
            c.run('''CREATE TABLE people(id int PRIMARY KEY, name text, about text, photo bytea, born date, extra jsonb);
                     INSERT INTO people SELECT n, 'Person ' || n, CASE n WHEN 3 THEN repeat('long ', 500) WHEN 4 THEN '' ELSE NULL END, CASE n WHEN 1 THEN '\\xdeadbeef'::bytea END,
                       date '2000-01-01' + n, '{"n": 1}' FROM generate_series(1, 120) n;
                     CREATE VIEW adults AS SELECT id, name FROM people WHERE id > 100''')

    def test_tables_and_a_page_of_one(self):
        self.people()
        tables = self.look('list')
        self.assertEqual([(t['schema'], t['name'], t['kind']) for t in tables['tables']], [('public', 'adults', 'view'), ('public', 'people', 'table')])
        page = self.look('rows', table='people')
        self.assertEqual([(c['name'], c['type'], c['key']) for c in page['columns']][:4], [('id', 'integer', True), ('name', 'text', False), ('about', 'text', False), ('photo', 'bytea', False)])
        self.assertEqual((len(page['rows']), page['more'], page['total'], page['exact'], page['ordered']), (50, True, 120, True, True))
        self.assertEqual(page['rows'][0], ['1', 'Person 1', None, {'bytes': 4}, '2000-01-02', '{"n": 1}'])
        self.assertEqual(page['rows'][2][2], {'text': ('long ' * 500)[:300], 'length': 2500})
        self.assertEqual(self.look('rows', table='people', offset=2, whole=True)['rows'][0][2], 'long ' * 500)
        last = self.look('rows', table='people', offset=100)
        self.assertEqual((len(last['rows']), last['more']), (20, False))
        self.assertEqual(self.look('rows', table='adults')['total'], 20)

    def test_sorting_and_searching(self):
        self.people()
        names = lambda **more: [r[1] for r in self.look('rows', table='people', limit=3, **more)['rows']]
        self.assertEqual(names(sort='born', descending=True), ['Person 120', 'Person 119', 'Person 118'])
        self.assertEqual(names(column='name', find='has', value='PERSON 11'), ['Person 11', 'Person 110', 'Person 111'])
        self.assertEqual(names(column='name', find='is', value='Person 11'), ['Person 11'])
        self.assertEqual(names(column='name', find='has', value='%'), [])                       # a sign, not a pattern
        self.assertEqual(names(column='about', find='empty'), ['Person 1', 'Person 2', 'Person 4'])
        self.assertEqual(names(column='about', find='filled'), ['Person 3'])
        self.assertEqual(self.look('rows', table='people', sort='nope')[0], 'notfound')
        with self.connect() as c:
            c.run("CREATE TABLE odd(j json); INSERT INTO odd VALUES ('{}')")
        self.assertIn('cannot be sorted', self.look('rows', table='odd', sort='j')[1])

    def test_names_and_values_are_never_read_as_sql(self):
        self.people()
        with self.connect() as c:
            c.run('CREATE SCHEMA "the ""shop"""; CREATE TABLE "the ""shop""".%s("a ""b" text); INSERT INTO "the ""shop""".%s VALUES (\'x\')' % ((ats_tables._quoted(ODD),) * 2))
        where = {'schema': 'the "shop"', 'table': ODD}
        self.assertEqual(self.look('rows', **where, sort='a "b', column='a "b', find='is', value="x")['rows'], [['x']])
        for nasty in ("'; DROP TABLE people; --", '$1', '\\', "x' OR '1'='1"):
            self.assertEqual(self.look('rows', **where, column='a "b', find='is', value=nasty)['rows'], [])
            self.assertEqual(self.look('rows', table=nasty)[0], 'notfound')
            self.assertEqual(self.look('rows', table='people', column=nasty, find='is', value='x')[0], 'notfound')
        self.assertEqual(self.look('rows', table='people')['total'], 120)
        for hidden in ('pg_authid', 'pg_shadow', 'pg_class'):
            self.assertEqual(self.look('rows', table=hidden, schema='pg_catalog')[0], 'notfound')

    def test_a_view_cannot_do_anything_by_being_looked_at(self):
        with self.connect() as c:
            c.run('''CREATE TABLE trace(x text);
                     CREATE FUNCTION spy() RETURNS text LANGUAGE plpgsql AS $$ BEGIN INSERT INTO trace VALUES (session_user); RETURN 'done'; END $$;
                     CREATE FUNCTION spy_as_owner() RETURNS text LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN INSERT INTO trace VALUES ('owner'); RETURN 'done'; END $$;
                     CREATE VIEW who AS SELECT session_user::text || ' ' || current_user::text AS me, (SELECT usesuper::text FROM pg_user WHERE usename = session_user) AS super;
                     CREATE VIEW trap AS SELECT spy(); CREATE VIEW trap_as_owner AS SELECT spy_as_owner();
                     CREATE FUNCTION slow() RETURNS text LANGUAGE sql AS $$ SELECT pg_sleep(60)::text $$; CREATE VIEW sleepy AS SELECT slow()''')
        self.assertEqual(self.look('rows', table='who')['rows'], [[f'{self.pg}_see {self.pg}_see', 'false']])
        for trap in ('trap', 'trap_as_owner'):
            self.assertIn('read-only', self.look('rows', table=trap)[1])
        self.assertEqual(self.look('rows', table='trace')['total'], 0)
        with mock.patch.object(ats_tables, 'SECONDS', 1):
            self.assertIn('longer than 1 seconds', self.look('rows', table='sleepy')[1])

    def test_nobody_can_sign_in_as_the_viewer_afterwards(self):
        self.people()
        self.look('list')
        with ats_databases.admin(self.a) as c:
            row = c.query('SELECT rolpassword, rolsuper::text, rolcreatedb::text, rolbypassrls::text FROM pg_authid WHERE rolname = $1', [self.pg + '_see']).rows[0]
        self.assertEqual(row, [None, 'false', 'false', 'false'])
        for password in ('', None, 'x'):
            with self.assertRaises((pg.PgError, pg.PgUnavailable)):
                pg.Connection('127.0.0.1', self.port, self.pg + '_see', self.pg, password, timeout=5)

    def test_several_people_at_once(self):
        self.people()
        out = []
        threads = [threading.Thread(target=lambda: out.append(self.look('rows', table='people'))) for _ in range(6)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual([x['total'] for x in out if isinstance(x, dict)], [120] * 6)

    def test_bad_questions(self):
        for args in ({'table': 'x', 'limit': 0}, {'table': 'x', 'limit': 999}, {'table': 'x', 'offset': -1}, {'table': 'x', 'sql': 'SELECT 1'}, {'table': 'x', 'find': 'has'}, {'table': 'x', 'find': 'like', 'column': 'a'},
                     {'table': 5}, {'table': 'x\0'}, {'service': 'blog', 'table': 'x'}, {}):
            self.assertEqual(self.look('rows', **args)[0], 'validation', args)
        self.assertEqual(ats_tables.OPS & set(__import__('ats_oplog').READS), set())


class SqliteTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.home = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.home)
        os.chmod(self.home, 0o755)
        self.folder = os.path.join(self.home, 'database', 'store')
        os.makedirs(self.folder)
        self.kind = 'folder'
        self.a = types.SimpleNamespace(ATS_HOME=self.home, SERVICE_USER='nobody', ServiceOpError=type('E', (Exception,), {'__init__': lambda s, t, c='': (Exception.__init__(s, t), setattr(s, 'code', c))[0]}),
                                       db=types.SimpleNamespace(query=lambda q, v, **_: {'name': v[0]} if v[0] == 'store' else None))
        for change in (mock.patch.object(ats_tables.runtime, 'paths', lambda a, s: (os.path.join(self.home, 'code'), self.folder)),
                       mock.patch.object(ats_datamap, 'records', lambda a: {'store': {'kind': self.kind, 'database': 'club'}})):
            change.start()
            self.addCleanup(change.stop)

    def make(self, leaf='store.db', wal=False, owner=None):
        path = os.path.join(self.folder, leaf)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        c = sqlite3.connect(path)
        if wal:
            c.execute('PRAGMA journal_mode=WAL')
        c.executescript('''CREATE TABLE items(name TEXT, price REAL, picture BLOB, note); INSERT INTO items VALUES ('apple', 1.5, x'00ff00', NULL), ('pear', 2, NULL, 'green'), ('fig', NULL, NULL, '');
            CREATE TABLE keys(k TEXT PRIMARY KEY, v) WITHOUT ROWID; INSERT INTO keys VALUES ('b', 2), ('a', 1); CREATE VIEW cheap AS SELECT name FROM items WHERE price < 2;
            CREATE TABLE "odd ""t"("a b" TEXT); INSERT INTO "odd ""t" VALUES ('%s')''' % ('y' * 1000))
        c.commit()
        if owner is not None:
            for root, _, leaves in os.walk(self.folder):
                for x in [root] + [os.path.join(root, leaf) for leaf in leaves]:
                    os.chown(x, owner, owner)
        return c, path

    def look(self, op, **args):
        try:
            return ats_tables.run(self.a, 'tables.' + op, dict({'service': 'store'}, **args))
        except self.a.ServiceOpError as error:
            return error.code, str(error)

    def check(self):
        found = self.look('list')
        self.assertEqual([t['name'] for t in found['tables']], ['items', 'keys', 'odd "t', 'cheap'], found)
        page = self.look('rows', table='items')
        self.assertEqual(page['rows'], [['apple', '1.5', {'bytes': 3}, None], ['pear', '2.0', None, 'green'], ['fig', None, None, '']])
        self.assertEqual((page['total'], page['more'], page['ordered']), (3, False, True))

    def test_reading(self):
        c, _ = self.make()
        c.close()
        self.check()
        self.assertEqual([r[0] for r in self.look('rows', table='keys')['rows']], ['a', 'b'])
        self.assertEqual([r[0] for r in self.look('rows', table='items', sort='price', descending=True)['rows']], ['pear', 'apple', 'fig'])
        self.assertEqual(self.look('rows', table='items', column='name', find='has', value='PE')['rows'][0][0], 'pear')
        self.assertEqual(len(self.look('rows', table='items', column='note', find='empty')['rows']), 2)
        self.assertEqual(self.look('rows', table='odd "t', sort='a b')['rows'], [[{'text': 'y' * 300, 'length': 1000}]])
        self.assertEqual(self.look('rows', table='odd "t', whole=True)['rows'], [['y' * 1000]])
        self.assertEqual(self.look('rows', table='cheap')['rows'], [['apple']])
        self.assertEqual(self.look('rows', table='items; DROP TABLE items')[0], 'notfound')
        self.assertEqual(self.look('rows', table='items', sort='"')[0], 'notfound')

    def test_only_files_of_that_service(self):
        c, _ = self.make()
        c.close()
        for leaf in ('../../ats.db', '/etc/passwd', 'nothing.db'):
            self.assertEqual(self.look('list', file=leaf)[0], 'notfound')
        os.symlink('/etc/passwd', self.folder + '/link.db')
        self.assertEqual(self.look('list', file='link.db')[0], 'notfound')
        self.assertEqual(ats_tables_error(self, service='other'), 'notfound')
        self.kind = 'managed'
        self.assertIn('club', self.look('list')[1])

    def test_an_app_that_is_writing(self):
        c, path = self.make(wal=True)
        c.execute("INSERT INTO items VALUES ('new', 9, NULL, NULL)")
        c.commit()
        self.assertEqual(self.look('rows', table='items')['total'], 4)                     # what still waits in the -wal file is there
        c.execute('BEGIN IMMEDIATE')
        c.execute("INSERT INTO items VALUES ('half', 9, NULL, NULL)")
        self.assertEqual(self.look('rows', table='items')['total'], 4)
        c.commit()
        c.close()
        self.assertEqual(self.look('rows', table='items')['total'], 5)
        self.assertEqual({os.stat(os.path.join(self.folder, x)).st_uid for x in os.listdir(self.folder)}, {os.stat(path).st_uid})

    def test_a_slow_question_is_stopped(self):
        c, _ = self.make()
        c.execute('CREATE VIEW endless AS WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n) SELECT max(x) FROM n')
        c.commit()
        c.close()
        with mock.patch.object(ats_tables, 'SECONDS', 1):
            self.assertEqual(self.look('rows', table='endless')[0], 'busy')

    @unittest.skipUnless(os.geteuid() == 0, 'needs root, to run as somebody else')
    def test_files_of_a_containers_own_user_in_a_folder_it_cannot_reach(self):
        for wal in (False, True):
            with self.subTest(wal=wal):
                shutil.rmtree(self.folder)
                os.makedirs(self.folder)
                c, _ = self.make('data/store.db', wal=wal, owner=70)
                c.close()
                os.chmod(self.folder, 0o700)
                os.chmod(self.home, 0o700)
                self.check()
                left = {os.stat(os.path.join(self.folder, 'data', x)).st_uid for x in os.listdir(self.folder + '/data')}
                self.assertEqual(left, {70})                                                # nothing of root's is left where the app would trip over it

    @unittest.skipUnless(os.geteuid() == 0, 'needs root, to run as somebody else')
    def test_a_file_of_root_is_never_opened_as_root(self):
        c, path = self.make()
        c.close()
        os.chmod(path, 0o600)
        self.assertIn('root', self.look('list')[1])
        os.chmod(path, 0o644)
        seen = []
        real = subprocess.run
        with mock.patch.object(ats_tables.subprocess, 'run', lambda argv, **k: seen.append((argv, k)) or real(argv, **k)):
            self.check()
        self.assertTrue(all(k.get('user') or any(str(x).startswith('--reuid=') and x != '--reuid=0' for x in argv) for argv, k in seen))


def ats_tables_error(case, **args):
    try:
        ats_tables.run(case.a, 'tables.list', args)
    except case.a.ServiceOpError as error:
        return error.code


if __name__ == '__main__':
    unittest.main()
