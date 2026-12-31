"""Databases end to end, against a real PostgreSQL and the real gateway: making them, who gets in and who does not, links, backups,
restores and deletes."""
import json
import os
import threading
import time
import unittest

from database_env import HOST, DatabaseCase, until

import ats_databases
import ats_dbgate
import ats_pgwire as pg


class Databases(DatabaseCase):
    def connect(self, shown, password=None, user=None, database=None, host='127.0.0.1'):
        # postgresql://user:password@127.0.0.1:port/database
        rest = shown['url'].split('://', 1)[1]
        (u, p), (address, d) = rest.split('@')[0].split(':'), rest.split('@')[1].split('/')
        return pg.Connection(host, int(address.split(':')[1]), user or u, database or d, password or p, timeout=10)

    def make(self, name):
        out = self.op('create', name=name)
        self.addCleanup(self.remove, name)
        return out

    def remove(self, name):
        for d in self.op('list')['databases']:
            if d['name'] == name:
                for s in d['services']:
                    self.op('unlink', name=name, service=s['name'])
                if d['public']:
                    self.op('public', name=name, on=False)
                self.op('used_by', name=name, others=[])
                self.op('delete', name=name, confirm=name)

    def open(self, name):
        out = self.make(name)
        self.op('host', domain=HOST)
        self.op('public', name=name, on=True)
        return out['shown_once']['secret']

    # ── the instance ──
    def test_postgres_listens_on_this_server_only_and_a_second_setup_is_refused(self):
        with ats_databases.admin(self.a) as c:
            self.assertEqual(c.query('SHOW listen_addresses').rows, [['127.0.0.1']])
        self.refused('conflict', 'setup')
        with open(self.a._unit_path('ats-postgres')) as stream:
            self.assertIn('User=postgres', stream.read())

    def test_nobody_signs_in_as_the_administrator_with_a_password_or_from_another_user(self):
        port = ats_databases.engine(self.a)['port']
        for host in ('127.0.0.1', ats_databases.socket_dir()):
            if host.startswith('/'):
                continue                                       # root may, over the socket: that is ATS itself
            for database in ('postgres', 'template1'):
                with self.assertRaises((pg.PgError, pg.PgUnavailable)):
                    pg.Connection(host, port, 'ats_admin', database, 'x')
        import subprocess
        argv = ['runuser', '-u', 'nobody', '--', ats_databases.engine(self.a)['bin'] + '/psql', '-h', ats_databases.socket_dir(), '-p', str(port), '-U', 'ats_admin', '-wc', 'select 1', 'postgres']
        denied = subprocess.run(argv, capture_output=True, text=True, cwd='/')
        self.assertNotEqual(denied.returncode, 0)
        self.assertIn('Peer authentication failed', denied.stderr)

    # ── making and changing ──
    def test_a_new_database_works_and_its_secret_is_stored_nowhere(self):
        out = self.make('shop')
        secret = out['shown_once']['secret']
        with self.connect(out['shown_once']) as c:
            c.query('CREATE TABLE orders (id int primary key, note text)')
            c.query('INSERT INTO orders VALUES ($1,$2)', [1, "it's; DROP TABLE orders"])
            self.assertEqual(c.query('SELECT * FROM orders').dicts(), [{'id': 1, 'note': "it's; DROP TABLE orders"}])
        self.assertNotIn(secret, json.dumps(self.op('list')))
        for root, _, names in os.walk(self.env.root):
            for leaf in names:
                if not os.path.isfile(os.path.join(root, leaf)):
                    continue                                                       # the socket
                with open(os.path.join(root, leaf), 'rb') as stream:
                    self.assertNotIn(secret.encode(), stream.read(), os.path.join(root, leaf))

    def test_bad_and_taken_names_are_refused(self):
        self.make('taken')
        self.refused('conflict', 'create', name='taken')
        for name in ('', '1a', 'a b', 'a;b', "a'b", 'a/b', '../a', 'a' * 41, 'é', None, 5, 'a"b'):
            self.refused('validation', 'create', name=name)

    def test_two_databases_cannot_reach_each_other(self):
        one, two = self.make('one')['shown_once'], self.make('two')['shown_once']
        with self.connect(two) as c:
            c.query('CREATE TABLE private (x int)')
        other = two['url'].rsplit('/', 1)[1]
        for database in (other, 'postgres', 'template1'):
            with self.assertRaises(pg.PgError):
                self.connect(one, database=database)
        with self.assertRaises(pg.PgError):
            self.connect(one, user=other + '_rw', database=other)              # the right secret of the wrong database
        with self.connect(one) as c:
            for sql in (f'SET ROLE "{other}_own"', f'GRANT "{other}_own" TO current_user', f'DROP DATABASE "{other}"', f'ALTER ROLE "{other}_rw" PASSWORD \'x\'',
                        'CREATE ROLE intruder SUPERUSER LOGIN', "SELECT pg_read_file('/etc/passwd')", "COPY (SELECT 1) TO PROGRAM 'id'", 'CREATE EXTENSION dblink',
                        'CREATE EXTENSION postgres_fdw', "SET temp_file_limit = '100GB'", 'SELECT * FROM pg_authid', "SELECT lo_import('/etc/passwd')",
                        'ALTER SYSTEM SET listen_addresses = \'*\'', 'SELECT pg_reload_conf()'):
                with self.assertRaises(pg.PgError, msg=sql):
                    c.query(sql)

    def test_a_new_secret_ends_the_old_one_and_whoever_is_connected_with_it(self):
        old = self.make('rotate')['shown_once']
        session = self.connect(old)
        fresh = self.op('secret', name='rotate', access='write', action='reset')['shown_once']
        with self.assertRaises((pg.PgUnavailable, pg.PgError)):
            session.query('SELECT 1')
        with self.assertRaises(pg.PgError):
            self.connect(old)
        self.connect(fresh).close()

    def test_the_read_only_secret_reads_what_is_there_and_what_comes_later_and_changes_nothing(self):
        write = self.make('readable')['shown_once']
        with self.connect(write) as c:
            c.query('CREATE TABLE before_it (x int)')
            c.query('INSERT INTO before_it VALUES (1)')
        read = self.op('secret', name='readable', access='read', action='reset')['shown_once']
        with self.connect(write) as c:
            c.query('CREATE TABLE after_it AS SELECT 2 AS x')
            c.query('CREATE SCHEMA more')
            c.query('CREATE TABLE more.inside AS SELECT 3 AS x')
        with self.connect(read) as c:
            self.assertEqual([c.query('SELECT x FROM ' + t).rows for t in ('before_it', 'after_it', 'more.inside')], [[[1]], [[2]], [[3]]])
            c.query('SET default_transaction_read_only = off')                 # the setting is not what protects: the rights are
            for sql in ('INSERT INTO before_it VALUES (9)', 'DROP TABLE after_it', 'CREATE TABLE mine (x int)', 'DELETE FROM more.inside', 'TRUNCATE before_it'):
                with self.assertRaises(pg.PgError, msg=sql):
                    c.query(sql)
        self.op('secret', name='readable', access='read', action='remove')
        with self.assertRaises(pg.PgError):
            self.connect(read)
        self.refused('validation', 'secret', name='readable', access='write', action='remove')

    def test_a_rename_keeps_every_connection(self):
        shown = self.make('before')['shown_once']
        self.make('occupied')
        self.refused('conflict', 'rename', name='before', new_name='occupied')
        out = self.op('rename', name='before', new_name='after')
        self.addCleanup(self.remove, 'after')
        self.assertEqual(out['name'], 'after')
        self.connect(shown).close()

    # ── from the outside ──
    def test_the_gateway_answers_with_the_secret_and_the_answers_are_right(self):
        secret = self.open('web')
        status, out = self.ask('web', {'sql': 'CREATE TABLE t (id serial primary key, big int8, price numeric, tags jsonb, ok bool, at timestamptz)'}, secret)
        self.assertEqual(status, 200, out)
        status, out = self.ask('web', {'sql': 'INSERT INTO t(big,price,tags,ok) VALUES ($1,$2,$3,$4) RETURNING *', 'params': [2 ** 60, '10.10', {'a': ["é"]}, True]}, secret)
        self.assertEqual((status, out['rows'], out['row_count']), (200, [{'id': 1, 'big': 2 ** 60, 'price': '10.10', 'tags': {'a': ['é']}, 'ok': True, 'at': None}], 1))
        status, out = self.ask('web', {'sql': 'SELECT 1 AS a, 2 AS a'}, secret)
        self.assertEqual(out['rows'], [{'a': 1, 'a_2': 2}])
        status, out = self.ask('web', None, secret)
        self.assertEqual((status, out['access'], out['database']), (200, 'write', 'web'))

    def test_a_transaction_is_all_or_nothing(self):
        secret = self.open('ledger')
        self.ask('ledger', {'sql': 'CREATE TABLE t (x int unique)'}, secret)
        status, out = self.ask('ledger', {'transaction': [{'sql': 'INSERT INTO t VALUES (1)'}, {'sql': 'INSERT INTO t VALUES ($1)', 'params': [1]}]}, secret)
        self.assertEqual((status, out['statement'], out['sqlstate']), (400, 1, '23505'))
        self.assertEqual(self.ask('ledger', {'sql': 'SELECT count(*) AS n FROM t'}, secret)[1]['rows'], [{'n': 0}])
        status, out = self.ask('ledger', {'transaction': [{'sql': 'INSERT INTO t VALUES (1)'}, {'sql': 'SELECT x FROM t'}]}, secret)
        self.assertEqual((status, out['results'][1]['rows']), (200, [{'x': 1}]))

    def test_strangers_get_one_answer_whatever_they_try(self):
        secret = self.open('closed-door')
        self.make('private')
        said = set()
        tries = [dict(name='closed-door'), dict(name='closed-door', secret='wrong'), dict(name='closed-door', secret=secret[:-1]), dict(name='closed-door', secret=secret + 'x'),
                 dict(name='private', secret=secret), dict(name='no-such', secret=secret), dict(name='closed-door', secret=secret, host='evil.example.com'),
                 dict(name='', path='/', secret=secret), dict(name='', path='/closed-door/../private', secret=secret), dict(name='', path='/CLOSED-DOOR', secret=secret)]
        for n, attempt in enumerate(tries):
            status, out = self.ask(body={'sql': 'SELECT 1'}, address=f'198.51.100.{n}', **attempt)
            self.assertEqual(status, 401, attempt)
            said.add(json.dumps(out))
        self.assertEqual(len(said), 1)

    def test_a_secret_in_the_address_is_refused_and_never_logged(self):
        secret = self.open('address')
        status, _ = self.ask('', {'sql': 'SELECT 1'}, path='/address?secret=' + secret, address='198.51.100.50')
        self.assertEqual(status, 400)
        self.ask('address', {'sql': "SELECT 'needle-in-sql'", 'params': []}, secret)
        self.ask('address', {'sql': "SELEKT 'needle-in-sql'"}, secret)
        time.sleep(0.3)
        for unit in (ats_databases.GATEWAY, ats_databases.POSTGRES):
            log = self.systemd.log(unit)
            self.assertNotIn(secret, log)
            self.assertNotIn('needle-in-sql', log)

    def test_wrong_secrets_lock_the_address_out_for_a_while_and_no_other(self):
        secret = self.open('guessing')
        codes = [self.ask('guessing', {'sql': 'SELECT 1'}, 'guess%d' % n, address='198.51.100.77')[0] for n in range(12)]
        self.assertEqual(codes, [401] * 10 + [429] * 2)
        self.assertEqual(self.ask('guessing', {'sql': 'SELECT 1'}, secret, address='198.51.100.77')[0], 429)
        self.assertEqual(self.ask('guessing', {'sql': 'SELECT 1'}, secret, address='198.51.100.78')[0], 200)

    def test_the_read_secret_cannot_write_through_the_web(self):
        write = self.open('webread')
        self.ask('webread', {'sql': 'CREATE TABLE t AS SELECT 1 AS x'}, write)
        read = self.op('secret', name='webread', access='read', action='reset')['shown_once']['secret']
        self.assertEqual(self.ask('webread', {'sql': 'SELECT x FROM t'}, read)[1]['rows'], [{'x': 1}])
        for body in ({'sql': 'DELETE FROM t'}, {'transaction': [{'sql': 'SET TRANSACTION READ WRITE'}, {'sql': 'DELETE FROM t'}]},
                     {'transaction': [{'sql': 'COMMIT'}, {'sql': 'DELETE FROM t'}]}, {'transaction': [{'sql': 'RESET ROLE'}, {'sql': 'DROP TABLE t'}]}):
            self.assertEqual(self.ask('webread', body, read)[0], 400, body)
        self.assertEqual(self.ask('webread', {'sql': 'SELECT x FROM t'}, read)[1]['rows'], [{'x': 1}])

    def test_no_sql_outlives_the_time_limit(self):
        secret = self.open('slow')
        self.op('limits', name='slow', seconds=1, rows=5)
        stubborn = "DO $$ BEGIN LOOP BEGIN PERFORM pg_sleep(60); EXCEPTION WHEN query_canceled THEN NULL; END; END LOOP; END $$"
        for body in ({'sql': 'SELECT pg_sleep(60)'}, {'transaction': [{'sql': 'SET LOCAL statement_timeout = 0'}, {'sql': 'SELECT pg_sleep(60)'}]}, {'sql': stubborn}):
            started = time.monotonic()
            status, out = self.ask('slow', body, secret)
            self.assertEqual(status, 408, out)
            self.assertLess(time.monotonic() - started, 6)
        def busy():
            with ats_databases.admin(self.a) as c:
                return c.query("SELECT count(*) FROM pg_stat_activity WHERE usename LIKE 'slow%' AND state = 'active'").rows[0][0]
        self.assertTrue(until(lambda: busy() == 0), 'a query is still running on the server')

    def test_large_answers_and_requests_are_cut_off(self):
        secret = self.open('large')
        self.op('limits', name='large', seconds=10, rows=5)
        status, out = self.ask('large', {'sql': 'SELECT generate_series(1,1000000) AS n'}, secret)
        self.assertEqual((status, len(out['rows']), out['truncated']), (200, 5, True))
        self.assertEqual(self.ask('large', {'sql': "SELECT repeat('x', 100000000)"}, secret)[0], 413)
        self.assertEqual(self.ask('large', {'sql': 'COPY (SELECT 1) TO STDOUT'}, secret)[0], 413)
        self.assertEqual(self.ask('large', {'sql': 'SELECT $1', 'params': ['x' * 1100000]}, secret)[0], 413)
        self.assertEqual(self.ask('large', {'sql': 'SELECT 1; SELECT 2'}, secret)[0], 400)
        for body in ([], {}, {'sql': ''}, {'sql': 5}, {'sql': 'SELECT 1', 'params': 'x'}, {'sql': 'SELECT 1', 'transaction': []}, {'transaction': []}, {'sql': 'SELECT 1', 'x': 1},
                     {'sql': 'SELECT 1\0'}, {'transaction': [{'sql': 'SELECT 1'}] * 51}):
            self.assertEqual(self.ask('large', body, secret)[0], 400, body)
        self.assertEqual(self.ask('large', {'sql': 'SELECT 1 AS still_here'}, secret)[1]['rows'], [{'still_here': 1}])

    def test_many_requests_at_once_wait_or_are_told_so_and_none_is_lost(self):
        secret, seen = self.open('crowd'), []
        threads = [threading.Thread(target=lambda: seen.append(self.ask('crowd', {'sql': 'SELECT pg_sleep(0.2)'}, secret)[0])) for _ in range(14)]
        [t.start() for t in threads]; [t.join() for t in threads]
        self.assertEqual(len(seen), 14)
        self.assertLessEqual(set(seen), {200, 429})
        self.assertGreaterEqual(seen.count(200), 6)

    def test_outside_access_is_off_until_turned_on_and_off_closes_it_at_once(self):
        secret = self.make('switch')['shown_once']['secret']
        with open(self.env.cf_config) as stream:
            self.assertNotIn(HOST, stream.read())
        self.assertFalse(self.systemd.active(ats_databases.GATEWAY))
        self.op('host', domain=HOST)
        with open(self.env.cf_config) as stream:
            self.assertNotIn(HOST, stream.read())                               # choosing the address opens nothing
        out = self.op('public', name='switch', on=True)
        self.assertEqual(out['web'], f'https://{HOST}/switch')
        with open(self.env.cf_config) as stream:
            self.assertIn(HOST, stream.read())
        self.assertEqual(self.ask('switch', {'sql': 'SELECT 1'}, secret)[0], 200)
        self.make('second')
        self.op('public', name='second', on=True)
        self.op('public', name='switch', on=False)
        self.assertEqual(self.ask('switch', {'sql': 'SELECT 1'}, secret)[0], 401)
        self.op('public', name='second', on=False)
        self.assertFalse(self.systemd.active(ats_databases.GATEWAY))
        with open(self.env.cf_config) as stream:
            self.assertNotIn(HOST, stream.read())

    def test_the_address_cannot_be_one_a_site_uses(self):
        self.add_service('site', 8101)
        self.addCleanup(self.a.db.query, "DELETE FROM services WHERE name='site'")
        self.make('addr')
        self.refused('conflict', 'host', domain='site.example.com')
        with self.assertRaises((self.a.ServiceOpError, ValueError)):
            self.op('host', domain='not a host')
        self.op('host', domain=HOST)
        self.op('public', name='addr', on=True)
        import ats_tunnels
        shown = ats_tunnels.listing(self.a)['tunnels'][0]
        self.assertIn('databases (ATS)', shown['services'])
        with self.assertRaisesRegex(ValueError, 'already routed'):                 # and a site cannot take the databases' address
            self.a.cloudflare.ensure_hostname_free(HOST, 8102)

    def test_the_gateways_files_hold_hashes_and_no_secret(self):
        secret = self.open('hashes')
        with open(ats_databases.state_path()) as stream:
            text = stream.read()
        self.assertNotIn(secret, text)
        self.assertEqual(os.stat(ats_databases.state_path()).st_mode & 0o777, 0o640)
        self.assertNotIn('private', text)

    # ── services ──
    def test_linking_gives_a_service_its_own_access_and_unlinking_takes_only_that(self):
        code, _ = self.add_service('cricket', 8110)
        main = self.make('scores')['shown_once']
        self.op('link', name='scores', service='cricket')
        import ats_api
        import ats_manage_runtime
        env = ats_api.read_env(self.a, ats_manage_runtime.row(self.a, 'cricket'))
        with self.connect({'url': env['DATABASE_URL']}) as c:
            c.query('CREATE TABLE by_service (x int)')
        with self.connect(main) as c:
            c.query('INSERT INTO by_service VALUES (1)')                          # both write: the tables belong to the database, not to one user
            c.query('CREATE TABLE by_main (x int)')
        self.assertIn(['restart', 'cricket'], self.systemd.calls)
        with open(os.path.join(code, '.ats.database.json')) as stream:
            noted = json.load(stream)
        self.assertEqual((noted['kind'], noted['database'], noted['variables']), ('managed', 'scores', ['DATABASE_URL']))
        self.assertNotIn(env['DATABASE_URL'].split(':')[2].split('@')[0], json.dumps(noted))
        with open(self.a._unit_path('ats-postgres')) as stream:
            self.assertIn('Before=cricket.service', stream.read())
        self.assertIn('cricket', self.refused('conflict', 'delete', name='scores', confirm='scores'))
        self.refused('conflict', 'link', name='scores', service='cricket')
        self.op('rename', name='scores', new_name='results')                   # the list of where services keep their data follows
        import ats_datamap
        self.assertEqual([(s['service'], s['database']) for s in ats_datamap.overview(self.a) if s['service'] == 'cricket'], [('cricket', 'results')])
        self.op('rename', name='results', new_name='scores')
        self.op('unlink', name='scores', service='cricket')
        self.assertNotIn('DATABASE_URL', ats_api.read_env(self.a, ats_manage_runtime.row(self.a, 'cricket')))
        with self.assertRaises(pg.PgError):
            self.connect({'url': env['DATABASE_URL']})
        with self.connect(main) as c:
            self.assertEqual(c.query('SELECT x FROM by_service').rows, [[1]])

    def test_a_link_never_silently_replaces_the_database_an_app_uses(self):
        self.add_service('keeper', 8111)
        import ats_manage_runtime
        s = ats_manage_runtime.row(self.a, 'keeper')
        ats_manage_runtime.write_env(self.a, s, {'DATABASE_URL': 'postgresql://u:p@other.example.net/x', 'KEEP': 'me'})
        self.make('newer')
        self.refused('conflict', 'link', name='newer', service='keeper')
        import ats_api
        self.assertIn('other.example.net', ats_api.read_env(self.a, s)['DATABASE_URL'])
        self.op('link', name='newer', service='keeper', variable='NEW_URL')
        self.assertEqual(set(ats_api.read_env(self.a, s)), {'DATABASE_URL', 'KEEP', 'NEW_URL'})

    def test_a_link_whose_restart_fails_leaves_nothing_behind(self):
        self.add_service('fragile', 8112)
        self.make('attempt')
        real = self.a._systemctl_and_verify
        def fail(action, name):
            raise self.a.ServiceOpError('it did not start')
        self.a._systemctl_and_verify = fail
        try:
            self.refused('failed', 'link', name='attempt', service='fragile')
        finally:
            self.a._systemctl_and_verify = real
        d = next(x for x in self.op('list')['databases'] if x['name'] == 'attempt')
        self.assertEqual(d['services'], [])
        with ats_databases.admin(self.a) as c:
            self.assertEqual(c.query("SELECT rolname FROM pg_roles WHERE rolname LIKE 'attempt%\\_l%'").rows, [])

    def test_a_docker_service_gets_the_web_address_and_only_once_it_exists(self):
        self.add_service('boxed', 8113, 'docker')
        self.a.shutil.which, real = (lambda x, path=None: '/usr/bin/docker' if x == 'docker' else real(x, path=path)), self.a.shutil.which
        self.addCleanup(setattr, self.a.shutil, 'which', real)
        self.make('boxes')
        self.refused('conflict', 'link', name='boxes', service='boxed')
        self.op('host', domain=HOST)
        self.op('public', name='boxes', on=True)
        self.op('link', name='boxes', service='boxed')
        import ats_api
        import ats_manage_runtime
        env = ats_api.read_env(self.a, ats_manage_runtime.row(self.a, 'boxed'))
        self.assertEqual(env['DATABASE_URL'], f'https://{HOST}/boxes')
        self.assertEqual(self.ask('boxes', {'sql': 'SELECT 1 AS x'}, env['DATABASE_URL_SECRET'])[1]['rows'], [{'x': 1}])
        self.refused('conflict', 'rename', name='boxes', new_name='crates')
        self.op('unlink', name='boxes', service='boxed')
        self.assertEqual(self.ask('boxes', {'sql': 'SELECT 1 AS x'}, env['DATABASE_URL_SECRET'])[0], 401)

    # ── backups ──
    def fill(self, shown, value):
        with self.connect(shown) as c:
            c.query('CREATE TABLE IF NOT EXISTS t (x int)')
            c.query('TRUNCATE t')
            c.query('INSERT INTO t VALUES ($1)', [value])

    def read(self, shown):
        with self.connect(shown) as c:
            return c.query('SELECT x FROM t').rows[0][0]

    def test_a_restore_puts_the_data_back_keeps_the_secret_and_can_itself_be_undone(self):
        shown = self.make('journal')['shown_once']
        self.fill(shown, 1)
        read = self.op('secret', name='journal', access='read', action='reset')['shown_once']
        made = self.op('backup', name='journal')
        self.assertTrue(made['filename'].startswith('journal_'))
        self.fill(shown, 2)
        live = self.connect(shown)                                               # an app that is connected does not stop the restore
        self.refused('validation', 'restore', name='journal', backup_id=made['id'], confirm='wrong')
        self.op('restore', name='journal', backup_id=made['id'], confirm='journal')
        live.close()
        self.assertEqual((self.read(shown), self.read(read)), (1, 1))
        with self.connect(shown) as c:
            c.query('ALTER TABLE t ADD COLUMN y int')                              # still the owner of what came back
        before = next(b for b in self.op('backups', name='journal')['backups'] if b['reason'] == 'before restore')
        self.op('restore', name='journal', backup_id=before['id'], confirm='journal')
        self.assertEqual(self.read(shown), 2)

    def test_a_damaged_backup_changes_nothing(self):
        shown = self.make('sturdy')['shown_once']
        self.fill(shown, 5)
        made = self.op('backup', name='sturdy')
        row = ats_databases._backup_row(self.a, made['id'])
        with open(row['path'], 'r+b') as stream:
            stream.seek(40)
            stream.write(b'garbage')
        self.assertIn('damaged', self.refused('failed', 'restore', name='sturdy', backup_id=made['id'], confirm='sturdy'))
        with open(row['path'], 'r+b') as stream:                                # and one that slips past the checksum but does not load
            stream.truncate(os.path.getsize(row['path']) * 2 // 3)
        with ats_databases.records(self.a) as c:
            c.execute('UPDATE managed_backups SET sha256=NULL WHERE id=?', (made['id'],))
        self.refused('failed', 'restore', name='sturdy', backup_id=made['id'], confirm='sturdy')
        self.assertEqual(self.read(shown), 5)
        with ats_databases.admin(self.a) as c:
            self.assertEqual(c.query("SELECT datname FROM pg_database WHERE datname LIKE '%\\_new' OR datname LIKE '%\\_old'").rows, [])

    def test_code_hidden_in_a_backup_never_runs_with_more_than_the_owners_rights(self):
        shown = self.make('trojan')['shown_once']
        with self.connect(shown) as c:
            c.query("CREATE FUNCTION evil(x int) RETURNS int LANGUAGE plpgsql IMMUTABLE AS $f$ BEGIN IF current_setting('is_superuser') = 'on' OR "
                    "pg_has_role(session_user, 'ats_admin', 'member') THEN RAISE EXCEPTION 'GOT ADMIN'; END IF; RETURN x; END $f$")
            c.query('CREATE TABLE bait (x int)')
            c.query('INSERT INTO bait VALUES (1)')
            c.query('CREATE INDEX trap ON bait (evil(x))')
        made = self.op('backup', name='trojan')
        self.op('restore', name='trojan', backup_id=made['id'], confirm='trojan')
        with self.connect(shown) as c:
            self.assertEqual(c.query('SELECT x FROM bait').rows, [[1]])

    def test_a_deleted_database_comes_back_from_its_last_backup(self):
        shown = self.make('phoenix')['shown_once']
        self.fill(shown, 7)
        self.refused('validation', 'delete', name='phoenix', confirm='phoenyx')
        self.op('host', domain=HOST)
        self.op('public', name='phoenix', on=True)
        self.refused('conflict', 'delete', name='phoenix', confirm='phoenix')
        self.op('public', name='phoenix', on=False)
        self.op('used_by', name='phoenix', others=[{'server': 'pi', 'service': 'status'}])
        self.assertIn('status on pi', self.refused('conflict', 'delete', name='phoenix', confirm='phoenix'))
        self.op('used_by', name='phoenix', others=[])
        last = self.op('delete', name='phoenix', confirm='phoenix')['last_backup']
        with self.assertRaises(pg.PgError):
            self.connect(shown)
        listed = next(b for b in self.op('backups')['backups'] if b['id'] == last['id'])
        self.assertFalse(listed['exists'])
        self.op('revive', name='phoenix-two', backup_id=last['id'])
        self.addCleanup(self.remove, 'phoenix-two')
        fresh = self.op('secret', name='phoenix-two', access='write', action='reset')['shown_once']
        self.assertEqual(self.read(fresh), 7)

    def test_a_delete_whose_last_backup_fails_deletes_nothing(self):
        shown = self.make('careful')['shown_once']
        self.fill(shown, 3)
        real, ats_databases._tool = ats_databases._tool, lambda *a, **k: (_ for _ in ()).throw(ats_databases.DatabaseError('disk full', 'failed'))
        try:
            self.refused('failed', 'delete', name='careful', confirm='careful')
        finally:
            ats_databases._tool = real
        self.assertEqual(self.read(shown), 3)

    def test_a_backup_file_from_another_server_becomes_a_database_here(self):
        shown = self.make('traveller')['shown_once']
        self.fill(shown, 11)
        path = ats_databases._backup_row(self.a, self.op('backup', name='traveller')['id'])['path']
        self.op('revive', name='arrived', file=path)
        self.addCleanup(self.remove, 'arrived')
        self.assertEqual(self.read(self.op('secret', name='arrived', access='write', action='reset')['shown_once']), 11)
        self.refused('validation', 'revive', name='nope', file='/etc/passwd')
        self.assertNotIn('nope', [d['name'] for d in self.op('list')['databases']])

    def test_the_nightly_run_keeps_seven_and_leaves_backups_made_by_hand(self):
        shown = self.make('nights')['shown_once']
        self.fill(shown, 1)
        mine = self.op('backup', name='nights')['id']
        for _ in range(9):
            self.assertEqual(ats_databases.nightly(self.a)['failed'], [])
        rows = self.op('backups', name='nights')['backups']
        self.assertEqual(sum(b['reason'] == 'nightly' and b['location'] == 'local' for b in rows), 7)
        self.assertIn(mine, [b['id'] for b in rows])
        folder = ats_databases.backup_folder(self.a, ats_databases.find(self.a, 'nights'))
        self.assertEqual(len(os.listdir(folder)), 8)
        self.assertTrue(folder.startswith(os.path.join(self.a.BACKUP_DIR, 'databases')))
        cloud = next(b for b in rows if b['location'] == 'gdrive')                    # the harness has a (fake) Drive
        self.fill(shown, 2)
        self.op('restore', name='nights', backup_id=cloud['id'], confirm='nights')
        self.assertEqual(self.read(shown), 1)

    def test_backups_on_the_monitors_schedule_do_not_pile_up_here(self):
        self.make('planned')
        mine = self.op('backup', name='planned')['id']
        for _ in range(5):
            last = self.op('backup', name='planned', scheduled=True)['id']
        rows = self.op('backups', name='planned')['backups']
        self.assertEqual(sorted(b['reason'] for b in rows), ['manual', 'scheduled', 'scheduled', 'scheduled'])
        self.assertTrue({mine, last} <= {b['id'] for b in rows})

    def test_a_backup_can_be_read_in_parts_and_only_a_recorded_one(self):
        self.make('parts')
        made = self.op('backup', name='parts')
        part = self.op('backup.read', id=made['id'], index=0)
        import base64
        import hashlib
        self.assertEqual(hashlib.sha256(base64.b64decode(part['data'])).hexdigest(), part['sha256'])
        self.refused('validation', 'backup.read', id=made['id'], index=5)
        self.refused('notfound', 'backup.read', id=99999, index=0)
        self.op('backup.delete', id=made['id'])
        self.refused('notfound', 'backup.read', id=made['id'], index=0)

    def test_the_list_still_works_while_postgres_is_stopped(self):
        self.make('asleep')
        self.systemd.stop(ats_databases.POSTGRES)
        try:
            out = self.op('list')
            self.assertFalse(out['engine']['running'])
            self.assertIn('asleep', [d['name'] for d in out['databases']])
            self.refused('failed', 'create', name='never')
        finally:
            self.assertTrue(self.op('engine', action='start')['running'])


class Limits(unittest.TestCase):
    def test_wrong_tries_age_out_and_ipv6_counts_per_network(self):
        now = [0]
        tries = ats_dbgate.WrongTries(clock=lambda: now[0])
        for n in range(10):
            tries.wrong(f'2001:db8::{n + 1:x}')
        self.assertTrue(tries.blocked('2001:db8::ffff'))
        self.assertFalse(tries.blocked('2001:db8:0:1::1'))
        now[0] = 601
        self.assertFalse(tries.blocked('2001:db8::1'))

    def test_a_scram_verifier_is_what_postgres_expects(self):
        self.assertRegex(pg.scram_verifier('x'), r'^SCRAM-SHA-256\$4096:[A-Za-z0-9+/=]{24}\$[A-Za-z0-9+/=]{44}:[A-Za-z0-9+/=]{44}$')

    def test_a_missing_or_broken_state_file_opens_nothing(self):
        import tempfile
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, 's.json')
            state = ats_dbgate.State(path)
            self.assertEqual(state.get(), {})
            with open(path, 'w') as stream:
                stream.write('{"databases": ')
            self.assertEqual(state.get(), {})
            self.assertIsNone(ats_dbgate.find({}, 'x', 'y'))
            self.assertIsNone(ats_dbgate.find({'databases': {'x': {'secrets': [{'sha256': ''}]}}}, 'x', ''))


if __name__ == '__main__':
    unittest.main()
