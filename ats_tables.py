"""Look at the tables of a database from the Monitor, without changing anything. See docs/tables.md.

Two kinds of database: the PostgreSQL ones ATS manages, and the SQLite files of ATS's services. For both, whoever looks gets a user of
its own that cannot write, and nothing they send is ever put into SQL as text: names are looked up in the database's own catalog and
quoted, values are bound.

  PostgreSQL  a user per database that may only read it (<database>_see, in the group of the read secret). It can sign in only for the
              moment ATS does, with a password nobody else gets, and each look is a read-only transaction with a time limit. Not ATS's
              own user: a view runs the functions it is made of, as whoever looks at it.
  SQLite      a separate process, as the Linux user the file belongs to and never as root, which opens the file for reading only.

It is for people. AI sessions, API keys and connected apps have no way here: see ats_ai_access.py and the Monitor's access.py.
"""
import contextlib
import fcntl
import json
import os
import pwd
import re
import secrets
import shutil
import stat
import subprocess
import sys
import time

import ats_databases as databases
import ats_manage_runtime as runtime

pg = databases.pg
DatabaseError = databases.DatabaseError
OPS = {'tables.list', 'tables.rows'}
SECONDS = 10                      # a look that takes longer is stopped
PAGE = (1, 200, 50)
CUT, WHOLE = 300, 20000           # characters of a value in the list, and in one row that is opened
MAX_BYTES = 6 * 1024 ** 2
LOOK = '/run/ats-look'             # an empty folder; see _sqlite()
FINDS = ('has', 'is', 'empty', 'filled')
SERVICE_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,62}')


def _asked(args):
    """What is wanted, checked."""
    args = dict(args)
    known = {'database', 'service', 'file', 'schema', 'table', 'offset', 'limit', 'sort', 'descending', 'column', 'find', 'value', 'whole'}
    if set(args) - known:
        raise DatabaseError('Unknown field')
    for key in ('database', 'service', 'file', 'schema', 'table', 'sort', 'column', 'find', 'value'):
        value = args.get(key)
        if value is not None and (not isinstance(value, str) or len(value) > 1000 or '\0' in value):
            raise DatabaseError(f'{key} must be text')
    if bool(args.get('database')) == bool(args.get('service')):
        raise DatabaseError('Say which database, or which service')
    for key, bounds in (('offset', (0, 10 ** 9, 0)), ('limit', PAGE)):
        value = args.get(key, bounds[2])
        if isinstance(value, bool) or not isinstance(value, int) or not bounds[0] <= value <= bounds[1]:
            raise DatabaseError(f'{key} must be between {bounds[0]} and {bounds[1]}')
        args[key] = value
    for key in ('descending', 'whole'):
        if not isinstance(args.get(key, False), bool):
            raise DatabaseError(f'{key} must be true or false')
    if args.get('find') is not None and (args['find'] not in FINDS or not args.get('column')):
        raise DatabaseError('find must be one of: ' + ', '.join(FINDS) + ', with a column')
    if args.get('whole'):
        args['limit'] = 1
    return args


# ── PostgreSQL ──────────────────────────────────────────────────────────────
def _quoted(name):
    """Any name out of the catalog, as SQL reads it."""
    return '"' + name.replace('"', '""') + '"'


@contextlib.contextmanager
def _viewer(a, d):
    """A connection as this database's own reader. The password is gone again before the first look."""
    role, group = databases._roles(d)['see'], databases._roles(d)['ro']
    password = secrets.token_urlsafe(32)
    with open(os.path.join(a.ATS_HOME, 'tables.lock'), 'a') as stream:
        os.chmod(stream.name, 0o600)
        fcntl.flock(stream, fcntl.LOCK_EX)
        with databases.admin(a, timeout=10) as c:
            if c.query('SELECT pg_is_in_recovery()::text').rows[0][0] == 'true':
                raise DatabaseError('This server holds the second copy of the database. Look at it on the server that runs the service', 'conflict')
            if not c.query('SELECT 1 FROM pg_roles WHERE rolname = $1', [role]).rows:
                databases._run(c, f'CREATE ROLE {pg.name(role)} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION CONNECTION LIMIT 10 IN ROLE {pg.name(group)}',
                               f"ALTER ROLE {pg.name(role)} SET temp_file_limit = '256MB'")
            c.run(f'ALTER ROLE {pg.name(role)} PASSWORD {pg.literal(pg.scram_verifier(password))}')
            try:
                look = pg.Connection(databases.socket_dir(), databases.engine(a)['port'], role, d['pg'], password, timeout=10, name='ats tables',
                                     settings={'default_transaction_read_only': 'on', 'statement_timeout': str(SECONDS * 1000), 'lock_timeout': '3000',
                                               'DateStyle': 'ISO', 'IntervalStyle': 'postgres', 'bytea_output': 'hex'})
            finally:
                c.within(10)
                c.run(f'ALTER ROLE {pg.name(role)} PASSWORD NULL')
    try:
        yield look
    finally:
        look.close()


@contextlib.contextmanager
def _reading(c, seconds=SECONDS):
    c.within(seconds + 5)
    c.run(f"BEGIN READ ONLY; SET LOCAL statement_timeout = '{int(seconds * 1000)}'")
    try:
        yield
    finally:
        with contextlib.suppress(pg.PgError, pg.PgTimeout, pg.PgUnavailable, pg.PgTooLarge):
            c.within(5)
            c.run('ROLLBACK')


TABLES = """SELECT n.nspname, c.relname, c.relkind::text, c.reltuples::bigint, pg_total_relation_size(c.oid) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE c.relkind IN ('r','p','v','m') AND NOT c.relispartition AND n.nspname NOT LIKE 'pg\\_%' AND n.nspname <> 'information_schema'
 AND has_schema_privilege(n.oid, 'USAGE') AND has_table_privilege(c.oid, 'SELECT')"""
COLUMNS = """SELECT a.attname, format_type(a.atttypid, a.atttypmod), (a.atttypid = 'bytea'::regtype)::text,
 coalesce(array_position((SELECT i.indkey::int2[] FROM pg_index i WHERE i.indrelid = a.attrelid AND i.indisprimary), a.attnum), -1)
 FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = $1 AND c.relname = $2 AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum LIMIT 300"""
KIND = {'r': 'table', 'p': 'table', 'v': 'view', 'm': 'view'}


def _pg_tables(c):
    with _reading(c):
        rows = c.query(TABLES + ' ORDER BY n.nspname <> $1, 1, 2', ['public'], max_rows=1000)
    return [{'schema': s, 'name': t, 'kind': KIND[k], 'rows': n if n >= 0 and k != 'v' else None, 'bytes': b if k != 'v' else None} for s, t, k, n, b in rows.rows], rows.truncated


def _shape(name, binary, cut):
    """One column as text that is never longer than wanted, with how long it really is."""
    q = _quoted(name)
    return f'NULL::text, octet_length({q})' if binary else f'left({q}::text, {cut}), length({q}::text)'


def _pg_rows(c, ask):
    schema, table = ask.get('schema') or 'public', ask.get('table') or ''
    with _reading(c):
        found = c.query(TABLES + ' AND n.nspname = $1 AND c.relname = $2', [schema, table]).rows
        if not found:
            raise DatabaseError('There is no such table, or it was removed', 'notfound')
        columns = [{'name': n, 'type': t, 'binary': b == 'true', 'key': k >= 0, 'place': k} for n, t, b, k in c.query(COLUMNS, [schema, table]).rows]
        names = {x['name'] for x in columns}
        if not columns:
            raise DatabaseError('This table has no columns', 'notfound')
        where, values = _pg_where(ask, names)
        order = []
        if ask.get('sort'):
            if ask['sort'] not in names:
                raise DatabaseError('There is no such column to sort by', 'notfound')
            order.append(_quoted(ask['sort']) + (' DESC' if ask.get('descending') else ' ASC') + ' NULLS LAST')
        order += [_quoted(x['name']) for x in sorted((x for x in columns if x['key']), key=lambda x: x['place'])]
        cut, source = WHOLE if ask.get('whole') else CUT, f'{_quoted(schema)}.{_quoted(table)}'
        inner = f"SELECT * FROM {source}{where}{' ORDER BY ' + ', '.join(order) if order else ''} LIMIT {ask['limit'] + 1} OFFSET {ask['offset']}"
        # Cut after the page is chosen: the long values of all the other rows are never read.
        result = c.query(f"SELECT {', '.join(_shape(x['name'], x['binary'], cut) for x in columns)} FROM ({inner}) page", values, max_bytes=MAX_BYTES)
    rows = [[_cell(row[2 * i], row[2 * i + 1], x['binary'], cut) for i, x in enumerate(columns)] for row in result.rows]
    total, exact = (found[0][3] if found[0][3] >= 0 and not where else None), False
    if not where and (total is None or total < 200000):
        with contextlib.suppress(pg.PgError, pg.PgTimeout), _reading(c, 1.5):
            total, exact = c.query(f'SELECT count(*) FROM {source}').rows[0][0], True
    return {'kind': KIND[found[0][2]], 'columns': [{k: x[k] for k in ('name', 'type', 'binary', 'key')} for x in columns], 'rows': rows[:ask['limit']],
            'more': len(rows) > ask['limit'], 'total': total, 'exact': exact, 'ordered': bool(order)}


def _pg_where(ask, names):
    if not ask.get('find'):
        return '', []
    if ask['column'] not in names:
        raise DatabaseError('There is no such column to search in', 'notfound')
    q = _quoted(ask['column']) + '::text'
    return {'has': (f' WHERE position(lower($1::text) in lower({q})) > 0', [ask.get('value') or '']), 'is': (f' WHERE {q} = $1::text', [ask.get('value') or '']),
            'empty': (f" WHERE {_quoted(ask['column'])} IS NULL OR {q} = ''", []), 'filled': (f" WHERE {q} <> ''", [])}[ask['find']]


def _cell(text, length, binary, cut):
    """null, a text, or {text, length} for one that was cut, {bytes} for binary data."""
    if length is None:
        return None
    if binary:
        return {'bytes': length}
    return {'text': text, 'length': length} if length > cut else text


def _postgres(a, ask, work):
    d = databases.find(a, ask['database'])
    databases._ready(a)
    with databases.at(a, d):
        try:
            with _viewer(a, d) as c:
                return work(c)
        except pg.PgTimeout:
            raise DatabaseError(f'This took longer than {SECONDS} seconds and was stopped. Search in fewer rows, or sort by another column', 'busy') from None
        except pg.PgTooLarge:
            raise DatabaseError('These rows are too large to show together. Show fewer at a time', 'failed') from None
        except pg.PgUnavailable:
            raise DatabaseError('PostgreSQL is not running', 'failed') from None
        except pg.PgError as error:
            if error.sqlstate == '57014':
                raise DatabaseError(f'This took longer than {SECONDS} seconds and was stopped. Search in fewer rows, or sort by another column', 'busy') from None
            if error.sqlstate == '42883' and ask.get('sort'):
                raise DatabaseError(f"The column {ask['sort']} cannot be sorted", 'conflict') from None
            if error.sqlstate == '55P03':
                raise DatabaseError('The table is locked by the app right now. Try again in a moment', 'busy') from None
            raise


# ── SQLite ──────────────────────────────────────────────────────────────────
# Runs in a process of its own, as the file's owner: nothing of ATS is there, so it is complete in itself.
READER = r'''
import json, os, re, resource, sqlite3, sys, time
ask = json.load(sys.stdin)
resource.setrlimit(resource.RLIMIT_CPU, (30, 30)); resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30)); resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
def out(value): print(json.dumps(value)); sys.exit()
from urllib.parse import quote
path = ask['path']
def open_(more=''):
    c = sqlite3.connect('file:' + quote(path) + '?mode=ro' + more, uri=True, timeout=3, isolation_level=None)
    c.text_factory = lambda raw: raw.decode('utf-8', 'replace')
    c.execute('PRAGMA trusted_schema=OFF'); c.execute('PRAGMA query_only=ON'); c.execute('SELECT 1 FROM sqlite_master LIMIT 1').fetchall()
    return c
try: c = open_()
except sqlite3.OperationalError as error:
    # Write-ahead mode needs a small helper file. Where it cannot be made, the file alone is complete when no changes wait beside it.
    wal = path + '-wal'
    if 'locked' in str(error) or os.path.exists(wal) and os.path.getsize(wal): out({'error': 'The file is in use and cannot be read right now: ' + str(error), 'code': 'busy'})
    try: c = open_('&immutable=1')
    except sqlite3.Error as problem: out({'error': 'This file cannot be opened: ' + str(problem), 'code': 'failed'})
except sqlite3.Error as error: out({'error': 'This file cannot be opened: ' + str(error), 'code': 'failed'})
end = [time.monotonic() + ask['seconds']]
c.set_progress_handler(lambda: time.monotonic() > end[0], 5000)
q = lambda name: '"' + name.replace('"', '""') + '"'
try:
    tables = c.execute("SELECT name, type FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY type, name LIMIT 1001").fetchall()
    if ask['op'] == 'list':
        out({'tables': [{'schema': None, 'name': n, 'kind': k, 'rows': None, 'bytes': None} for n, k in tables[:1000]], 'truncated': len(tables) > 1000})
    kinds = dict(tables)
    if ask['table'] not in kinds: out({'error': 'There is no such table, or it was removed', 'code': 'notfound'})
    t = q(ask['table'])
    columns = [{'name': r[1], 'type': r[2].lower(), 'binary': False, 'key': r[5] > 0, 'place': r[5]} for r in c.execute('PRAGMA table_xinfo(%s)' % t) if r[6] != 1][:300]
    names = {x['name'] for x in columns}
    for field in ('sort', 'column'):
        if ask.get(field) and ask[field] not in names: out({'error': 'There is no such column', 'code': 'notfound'})
    where, values = '', []
    if ask.get('find'):
        f = 'CAST(%s AS TEXT)' % q(ask['column'])
        where, values = {'has': (' WHERE instr(lower(%s), lower(?)) > 0' % f, [ask.get('value') or '']), 'is': (' WHERE %s = ?' % f, [ask.get('value') or '']),
                         'empty': (" WHERE %s IS NULL OR %s = ''" % (q(ask['column']), f), []), 'filled': (" WHERE %s <> ''" % f, [])}[ask['find']]
    order = [q(ask['sort']) + (' DESC' if ask.get('descending') else ' ASC') + ' NULLS LAST'] if ask.get('sort') else []
    keys = [q(x['name']) for x in sorted((x for x in columns if x['key']), key=lambda x: x['place'])]
    cut = ask['cut']
    shapes = []
    for x in columns:
        n = q(x['name'])
        shapes.append("typeof(%s), CASE typeof(%s) WHEN 'blob' THEN NULL ELSE substr(CAST(%s AS TEXT), 1, %d) END, length(%s)" % (n, n, n, cut, n))
    def page(order):
        return c.execute('SELECT %s FROM (SELECT * FROM %s%s%s LIMIT ? OFFSET ?)' % (', '.join(shapes), t, where, ' ORDER BY ' + ', '.join(order) if order else ''), values + [ask['limit'] + 1, ask['offset']]).fetchall()
    rowid = not keys and kinds[ask['table']] == 'table'
    try: found = page(order + (['rowid'] if rowid else keys))
    except sqlite3.OperationalError as error:
        if not rowid or 'no such column' not in str(error): raise
        rowid, found = False, page(order)
    def cell(kind, text, length):
        if kind == 'null': return None
        if kind == 'blob': return {'bytes': length}
        return {'text': text, 'length': length} if kind == 'text' and length > cut else text
    rows = [[cell(*row[3 * i:3 * i + 3]) for i in range(len(columns))] for row in found]
    total = None
    if not where:
        end[0] = time.monotonic() + 1.5
        try: total = c.execute('SELECT count(*) FROM %s' % t).fetchone()[0]
        except sqlite3.OperationalError: pass
    out({'kind': kinds[ask['table']], 'columns': [{k: x[k] for k in ('name', 'type', 'binary', 'key')} for x in columns], 'rows': rows[:ask['limit']], 'more': len(rows) > ask['limit'],
         'total': total, 'exact': total is not None, 'ordered': bool(order or keys or rowid)})
except sqlite3.OperationalError as error:
    if 'interrupted' in str(error): out({'error': 'This took longer than %d seconds and was stopped. Search in fewer rows, or sort by another column' % ask['seconds'], 'code': 'busy'})
    out({'error': 'SQLite: ' + str(error)[:300], 'code': 'busy' if 'locked' in str(error) else 'failed'})
except sqlite3.Error as error: out({'error': 'SQLite: ' + str(error)[:300], 'code': 'failed'})
'''


def _files(a, name):
    """The SQLite files of a service: {relative name: whole path}."""
    import ats_datamap
    if not SERVICE_RE.fullmatch(name):
        raise DatabaseError('There is no service with that name', 'notfound')
    s = a.db.query('SELECT * FROM services WHERE name=?', (name,), fetch_one=True)
    if not s:
        raise DatabaseError('There is no service with that name', 'notfound')
    code, folder = runtime.paths(a, dict(s))
    record = ats_datamap.records(a).get(name) or {}
    if record.get('kind') == 'managed':
        raise DatabaseError(f"{name} uses the database {record.get('database')}. Look at that one", 'conflict')
    root = code if record.get('kind') == 'code' else folder
    root = os.path.realpath(root)
    return {leaf: os.path.join(root, leaf) for leaf, _ in (ats_datamap._sqlite_files(root) if os.path.isdir(root) else [])}


def _sqlite(a, ask, op):
    files = _files(a, ask['service'])
    if not files:
        raise DatabaseError(f"{ask['service']} has no SQLite database that ATS can find", 'notfound')
    leaf = ask.get('file') or next(iter(files))
    if leaf not in files:
        raise DatabaseError('There is no such database file, or it was removed', 'notfound')
    path = files[leaf]
    if os.path.realpath(path) != path or not stat.S_ISREG(os.lstat(path).st_mode):
        raise DatabaseError('There is no such database file, or it was removed', 'notfound')
    info = os.stat(path)
    user, group = (info.st_uid, info.st_gid) if info.st_uid else pwd.getpwnam(a.SERVICE_USER)[2:4]       # never root
    wanted = {k: ask.get(k) for k in ('table', 'offset', 'limit', 'sort', 'descending', 'column', 'find', 'value')}
    given = json.dumps(dict(wanted, op=op, path=path, seconds=SECONDS, cut=WHOLE if ask.get('whole') else CUT))
    argv = [next((x for x in ('/usr/bin/python3', '/usr/local/bin/python3') if os.path.exists(x)), sys.executable), '-I', '-S', '-c', READER]
    who = {} if os.geteuid() else {'user': user, 'group': group, 'extra_groups': []}
    if who and user != pwd.getpwnam(a.SERVICE_USER).pw_uid and shutil.which('unshare') and shutil.which('setpriv'):
        # A container's own user cannot walk the folders above its data. For this one process, and nobody else, the folder is put where it can.
        os.makedirs(LOOK, mode=0o755, exist_ok=True)
        given = json.dumps(dict(json.loads(given), path=os.path.join(LOOK, os.path.basename(path))))
        argv = ['unshare', '--mount', '--propagation', 'private', 'sh', '-c', 'mount --bind "$1" "$2" && shift 2 && exec "$@"', 'look', os.path.dirname(path), LOOK,
                'setpriv', f'--reuid={user}', f'--regid={group}', '--clear-groups', '--no-new-privs', '--inh-caps=-all', '--bounding-set=-all', *argv]
        who = {}
    try:
        done = subprocess.run(argv, input=given, capture_output=True, text=True, timeout=SECONDS + 15, cwd='/', env={'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C.UTF-8'}, **who)
        answer = json.loads(done.stdout)
    except subprocess.TimeoutExpired:
        raise DatabaseError('The file did not answer in time', 'busy') from None
    except (ValueError, OSError):
        raise DatabaseError('The file could not be read', 'failed') from None
    if answer.get('error'):
        why = answer['error']
        if not info.st_uid and 'unable to open' in why:
            why = 'This file belongs to root, and only root may read it. ATS does not open files of an app as root'
        raise DatabaseError(why, answer.get('code') or 'failed')
    return dict(answer, file=leaf, files=sorted(files))


# ── the two operations ──────────────────────────────────────────────────────
def listing(a, args):
    """The tables of a database: {engine, tables: [{schema, name, kind, rows, bytes}], files, file}. `rows` is PostgreSQL's own estimate."""
    ask = _asked(args)
    if ask.get('service'):
        return dict(_sqlite(a, ask, 'list'), engine='sqlite')
    tables, truncated = _postgres(a, ask, _pg_tables)
    return {'engine': 'postgres', 'tables': tables, 'truncated': truncated}


def rows(a, args):
    """A page of one table. A cell is null, a text, {text, length} when it was cut, or {bytes} for binary data."""
    ask = _asked(args)
    if not ask.get('table'):
        raise DatabaseError('Say which table')
    began = time.monotonic()
    answer = _sqlite(a, ask, 'rows') if ask.get('service') else _postgres(a, ask, lambda c: _pg_rows(c, ask))
    return dict(answer, offset=ask['offset'], limit=ask['limit'], ms=round((time.monotonic() - began) * 1000))


def run(a, op, args):
    try:
        return {'tables.list': listing, 'tables.rows': rows}[op](a, args)
    except DatabaseError as error:
        raise a.ServiceOpError(str(error), error.code) from None
    except pg.PgError as error:
        raise a.ServiceOpError('PostgreSQL: ' + str(error)[:300]) from None
