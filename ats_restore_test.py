"""Test restores: does a backup really come back? See docs/restore-tests.md.

A checksum only says that a file did not change since it was written. Here the newest backup of every service and of every database ATS
manages is unpacked the way a restore does it, in a place of its own, and its content is opened:

  a service     its archive is unpacked into a private folder beside the backups. Every SQLite database in it goes through SQLite's own
                integrity check, as the service user, and its tables and rows are counted. Files that the service had when the backup was
                made and that are not in it are named ("incomplete").
  a database    a PostgreSQL of its own is made for the minutes the test takes, with its own folder and socket and no port, and the dump is
                loaded there with the same users and rights as a real restore. The live PostgreSQL only learns that from the disk's work.

Nothing live is stopped, locked or written to, and what was unpacked is deleted again. The copies on Google Drive are fetched, decrypted
and tested too, once a week, because those are the ones that are left when this server is not.

Results: passed, incomplete, failed, or untested (there was no room, or the Drive did not answer). All but the first raise an alert.
"""
import asyncio
import contextlib
import fcntl
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import tempfile
import time
import zipfile

import ats_manage_runtime as runtime

EVERY = {'day': 20 * 3600, 'week': 6.8 * 86400, 'off': None}
DRIVE_EVERY = 6.8 * 86400
RETRY = 20 * 3600                         # a test that could not be done is tried again after this
BAD = ('failed', 'incomplete')            # after one of these the next backup is tested as soon as it is there, so a mended backup clears its alert
_looked = {}                              # when the Drive was last asked for copies that have never been tested: most servers have none
KEEP = 30                                 # results kept per service or database
SPARE = 200 * 1024 * 1024                 # free space a test always leaves
SCRATCH = '.ats-test-'
SIDECARS = ('-wal', '-shm', '-journal')
SAYS = {'incomplete': 'A test restore of {} found something missing', 'failed': '{} did not come back in a test restore', 'untested': '{} could not be tested'}

# Runs as the service user on the unpacked copy. Prints one JSON line.
SQLITE_CHECK = r'''
import json, os, sqlite3, sys, time
root, found, files, size, end = sys.argv[1], [], 0, 0, time.monotonic() + 600
for folder, _, names in os.walk(root):
    for leaf in names:
        path = os.path.join(folder, leaf)
        size += os.path.getsize(path)
        with open(path, "rb") as stream: head = stream.read(16)
        if head != b"SQLite format 3\0":
            files += not leaf.endswith(("-wal", "-shm", "-journal"))
            continue
        one = {"file": os.path.relpath(path, root), "ok": True, "tables": 0, "rows": 0}
        try:
            db = sqlite3.connect(path, timeout=5)
            db.execute("PRAGMA trusted_schema=OFF")
            try: problem = [r[0] for r in db.execute("PRAGMA integrity_check(3)")]
            except sqlite3.OperationalError as error:
                if "no such" not in str(error): raise
                problem, one["note"] = ["ok"], "it uses a function or collation of the app, so SQLite could not check all of it"      # the app registers those itself
            if problem != ["ok"]: one.update(ok=False, problem="; ".join(problem)[:300])
            names = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\'")]
            one["tables"] = len(names)
            db.set_progress_handler(lambda: time.monotonic() > end, 100000)
            for name in names:
                try: one["rows"] += db.execute('SELECT count(*) FROM "%s"' % name.replace('"', '""')).fetchone()[0]
                except sqlite3.OperationalError: one["counted"] = False      # a table of a module this SQLite lacks, or the time is up
            db.close()
        except Exception as error:
            one.update(ok=False, problem=str(error)[:300])
        found.append(one)
print(json.dumps({"databases": found, "files": files, "bytes": size}))
'''


class Bad(Exception):
    """The backup itself is no good."""


class Unable(Exception):
    """The test could not be done; that says nothing about the backup."""


# ── results and settings ────────────────────────────────────────────────────
def _ops():
    import ats_operations
    return ats_operations


@contextlib.contextmanager
def _db(a):
    ops = _ops()
    ops.init(a)
    with ops.connection(a) as c:
        c.execute('''CREATE TABLE IF NOT EXISTS restore_tests(id INTEGER PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, location TEXT NOT NULL,
                     backup_id INTEGER, filename TEXT, at REAL NOT NULL, seconds REAL, state TEXT NOT NULL, message TEXT, detail TEXT)''')
        c.execute('CREATE INDEX IF NOT EXISTS restore_tests_of ON restore_tests(kind,name,location,id)')
        yield c


def settings(a):
    with _db(a) as c:
        row = c.execute("SELECT value FROM ops_state WHERE key='restore_tests'").fetchone()
    value = json.loads(row['value']) if row else {}
    return {'every': value.get('every') if value.get('every') in EVERY else 'day'}


def set_settings(a, args):
    if set(args) - {'every'} or args.get('every') not in EVERY:
        raise ValueError('every must be day, week or off')
    with _db(a) as c:
        c.execute("INSERT OR REPLACE INTO ops_state(key,value) VALUES ('restore_tests',?)", (json.dumps({'every': args['every']}),))
    a.audit_log('RESTORE_TESTS_SET', 'SYSTEM', {'every': args['every']})
    return settings(a)


def _last(a, kind, name, location):
    with _db(a) as c:
        row = c.execute('SELECT * FROM restore_tests WHERE kind=? AND name=? AND location=? ORDER BY id DESC LIMIT 1', (kind, name, location)).fetchone()
    return _public(row) if row else None


def _public(row):
    row = dict(row)
    row['detail'] = json.loads(row['detail'] or '{}')
    return row


def _where(location):
    return 'the copy on Google Drive' if location == 'gdrive' else 'the backup'


def _capital(text):
    return text[:1].upper() + text[1:]


def _finish(a, kind, name, key, backup, state, message, detail, started):
    message = ' '.join(message.split())
    row = {'kind': kind, 'name': name, 'location': backup['location'], 'backup_id': backup['id'], 'filename': backup['filename'], 'at': time.time(),
           'seconds': round(time.monotonic() - started, 1), 'state': state, 'message': message[:600], 'detail': json.dumps(detail)}
    with _db(a) as c:
        row['id'] = c.execute('INSERT INTO restore_tests(%s) VALUES (%s)' % (','.join(row), ','.join('?' * len(row))), tuple(row.values())).lastrowid
        c.execute('DELETE FROM restore_tests WHERE kind=? AND name=? AND id NOT IN (SELECT id FROM restore_tests WHERE kind=? AND name=? ORDER BY id DESC LIMIT ?)',
                  (kind, name, kind, name, KEEP))
    what = _where(backup['location']) + (' of the database ' if kind == 'database' else ' of ') + name
    _ops().alert(a, key + (':drive' if backup['location'] == 'gdrive' else ''), name, 'backup',
                 _capital(SAYS.get(state, '{}').format(what) + ': ' + message)[:500], state != 'passed')
    a.audit_log('RESTORE_TEST', name, {'filename': backup['filename'], 'state': state, 'message': message[:300]})
    return _public(row)


# ── a place of its own ──────────────────────────────────────────────────────
@contextlib.contextmanager
def _one_at_a_time(a, wait=0):
    """Tests use disk and memory, so one runs at a time on a server, whoever asked for it. What a test that was cut off left is removed."""
    with open(os.path.join(a.ATS_HOME, '.restore-tests.lock'), 'a') as lock:
        deadline = time.monotonic() + wait
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise a.ServiceOpError('Another test restore is running on this server. Try again in a few minutes.', 'busy') from None
                time.sleep(1)
        for base in _bases(a):
            with contextlib.suppress(OSError):
                for leaf in os.listdir(base):
                    if leaf.startswith(SCRATCH):
                        _clear(os.path.join(base, leaf))
        yield


def _bases(a):
    import ats_databases
    data = ats_databases.engine(a).get('data')
    return [a.BACKUP_DIR] + ([os.path.dirname(data)] if data else [])


def _clear(folder):
    """Remove a test's folder, after stopping the PostgreSQL that may still run in it."""
    with contextlib.suppress(OSError, ValueError, IndexError):
        with open(os.path.join(folder, 'data', 'postmaster.pid')) as stream:
            pid = int(stream.read().split()[0])
        if os.readlink(f'/proc/{pid}/cwd') == os.path.realpath(os.path.join(folder, 'data')):          # a pid can belong to someone else by now
            os.kill(pid, 3)                                                                              # SIGQUIT: at once, nothing to save
            for _ in range(100):
                if not os.path.exists(f'/proc/{pid}'):
                    break
                time.sleep(0.1)
    shutil.rmtree(folder, ignore_errors=True)


def _room(a, folder, needed, what):
    free = a._free_bytes(folder)
    if free is not None and needed + SPARE > free:
        raise Unable(f'there is not enough free space to unpack {what} beside the live data ({_size(needed)} needed, {_size(free)} free)')


def _size(n):
    return f'{n / 1024 ** 3:.1f} GB' if n >= 1024 ** 3 else f'{max(1, round(n / 1024 ** 2))} MB'


def _count(n, one, many=None):
    return f"{n:,} {one if n == 1 else many or one + 's'}"


# ── a service's backup ──────────────────────────────────────────────────────
def made_at(filename):
    """When a backup was made, from its name (local time), or None."""
    match = re.search(r'(\d{8}_\d{6})', filename)
    try:
        return time.mktime(time.strptime(match.group(1), '%Y%m%d_%H%M%S')) if match else None
    except ValueError:
        return None


def _service_archive(a, s, b, scratch):
    """The path of a checked and, for a copy on Drive, fetched and decrypted archive."""
    import ats_api
    if b['location'] == 'local':
        try:
            path = str(ats_api.backup_path(a, b['filename']))
        except a.ServiceOpError:
            raise Bad('its file is gone from this server') from None
    else:
        r = ats_api.command(['rclone', 'copy', ats_api.remote(a, s['name'], b['filename']), scratch, '--bwlimit', a.RCLONE_BWLIMIT], timeout=3600)
        path = os.path.join(scratch, ats_api.filename(b['filename']))
        if r.returncode:
            raise Unable('Google Drive did not give it: ' + (r.stderr.strip()[-200:] or 'no details'))
        if not os.path.isfile(path):
            raise Bad('it is not on Google Drive any more')
    if b.get('checksum') and a.calculate_file_hash(path) != b['checksum']:
        raise Bad('the file changed or was damaged since it was made')
    if b.get('encrypted'):
        opened = os.path.join(scratch, 'backup.zip')
        if not a._decrypt_file(path, opened):
            raise Bad("it could not be decrypted with this server's backup key")
        if path.startswith(scratch):
            os.unlink(path)
        path = opened
    return path


def _left_out(a, s, held, made):
    """Files the service had when the backup was made, unchanged since, that are not in it. A restore would lose them."""
    import ats_datamap
    _, database = runtime.paths(a, s)
    live = [(f, os.path.join(database, f)) for f in a._backup_contents(database)[0]] if os.path.isdir(database) else []
    folder, files = ats_datamap.code_files(a, s)
    live += [(a.APP_FOLDER + '/' + f, os.path.join(folder, f)) for f in files]
    missing = []
    for name, path in live:
        if name.replace(os.sep, '/') in held or name.endswith(SIDECARS):
            continue
        with contextlib.suppress(OSError):
            if os.lstat(path).st_ctime < made - 60:           # the last change to the file or its name: it was there, like this, when the folder was read
                missing.append(name.replace(os.sep, '/'))
    return missing


def _only_files(folder):
    """The files below a folder, by name. Links and the like, which a container may have left in its volume, are removed: what comes next runs as root and must not follow them."""
    for root, folders, leaves in os.walk(folder):
        for leaf in folders + leaves:
            path = os.path.join(root, leaf)
            kind = os.lstat(path).st_mode
            if stat.S_ISREG(kind):
                yield os.path.relpath(path, folder).replace(os.sep, '/')
            elif not stat.S_ISDIR(kind):
                os.unlink(path)


def _check_service(a, s, b, newest):
    with tempfile.TemporaryDirectory(prefix=SCRATCH, dir=a.BACKUP_DIR, ignore_cleanup_errors=True) as scratch:
        shutil.chown(scratch, user=a.SERVICE_USER, group=a.SERVICE_GROUP)
        archive = _service_archive(a, s, b, scratch)
        folder = os.path.join(scratch, 'restored')
        try:
            with zipfile.ZipFile(archive) as z:
                entries = z.infolist()
                size, held = sum(x.file_size for x in entries), {x.filename for x in entries}
            _room(a, scratch, size, 'it')
            a._safe_extract_zip(archive, folder)              # the unpacking of a real restore, which also checks every file's checksum
            if s['runtime'] == 'compose':                     # the data of a Compose app is one archive inside it
                import ats_compose
                _room(a, scratch, size, 'it')
                if ats_compose.unpack(folder):
                    held = set(_only_files(folder))
        except (zipfile.BadZipFile, ValueError, EOFError, zipfile.zlib.error) as error:
            raise Bad(f'it could not be unpacked ({str(error)[:200]})') from None
        for root, _, leaves in os.walk(folder):
            shutil.chown(root, user=a.SERVICE_USER, group=a.SERVICE_GROUP)
            for leaf in leaves:
                shutil.chown(os.path.join(root, leaf), user=a.SERVICE_USER, group=a.SERVICE_GROUP)
        python = '/usr/bin/python3' if os.path.exists('/usr/bin/python3') else 'python3'
        rc, out, err = a.run_as_gaia(['nice', '-n', '10', python, '-I', '-c', SQLITE_CHECK, folder], timeout=3 * 3600, capture=True, quiet=True)
        try:
            detail = json.loads(out.strip().splitlines()[-1])
        except (ValueError, IndexError):
            raise Unable(f"its databases could not be opened ({(err or 'no details').strip().splitlines()[-1][:200] if (err or '').strip() else f'exit {rc}'})") from None
    broken = [d for d in detail['databases'] if not d['ok']]
    if broken:
        return 'failed', f"{broken[0]['file']} is damaged in it: {broken[0]['problem']}" + (f' (and {len(broken) - 1} more)' if len(broken) > 1 else ''), detail
    if not detail['databases'] and not detail['files']:
        return 'failed', 'there is nothing in it', detail
    made = made_at(b['filename'])
    detail['missing'] = _left_out(a, s, held, made) if newest and made else []
    came = _what_came(detail)
    if detail['missing']:
        n = len(detail['missing'])
        detail['missing'] = detail['missing'][:20]
        return 'incomplete', f"{_count(n, 'file')} that {'was' if n == 1 else 'were'} there when it was made {'is' if n == 1 else 'are'} not in it: " \
            + ', '.join(detail['missing'][:3]) + (', ...' if n > 3 else '') + f'. {came} came back', dict(detail, missing_count=n)
    return 'passed', came + ' came back', detail


def _what_came(detail):
    parts = []
    if detail['databases']:
        parts.append(f"{_count(len(detail['databases']), 'database')} with {_count(sum(d['tables'] for d in detail['databases']), 'table')} "
                     f"and {_count(sum(d['rows'] for d in detail['databases']), 'row')}")
    if detail.get('files'):
        parts.append(_count(detail['files'], 'other file' if detail['databases'] else 'file'))
    return ', and '.join(parts)


# ── a database's backup ─────────────────────────────────────────────────────
@contextlib.contextmanager
def _throwaway(a, needed):
    """A PostgreSQL of its own, of the version the database runs on: empty, without a port, gone at the end."""
    import ats_databases as databases
    e = databases.engine(a)
    base = os.path.dirname(e['data'])
    _room(a, base, needed, 'it')
    folder = tempfile.mkdtemp(prefix=SCRATCH, dir=base)
    socket = tempfile.mkdtemp(prefix='ats-test-')                          # a socket's path must stay short
    try:
        os.chmod(folder, 0o755)
        shutil.chown(socket, user=databases.OS_USER, group=databases.OS_USER)
        mine = {'data': os.path.join(folder, 'data'), 'socket': socket, 'bin': e['bin'], 'version': e.get('version'), 'port': e['port']}
        databases.initdb(mine)
        log = os.path.join(mine['data'], 'test.log')
        quick = {'listen_addresses': '', 'max_connections': 10, 'shared_buffers': '32MB', 'fsync': 'off', 'full_page_writes': 'off', 'synchronous_commit': 'off',
                 'wal_level': 'minimal', 'max_wal_senders': 0, 'autovacuum': 'off', 'cluster_name': 'ats-test'}
        databases._as_postgres(['nice', '-n', '10', e['bin'] + '/pg_ctl', '-D', mine['data'], '-l', log, '-w', '-t', '120', '-o',
                                ' '.join(f"-c {k}='{v}'" for k, v in quick.items()), 'start'], timeout=150)
        with databases.on(mine):
            yield mine
    except databases.DatabaseError as error:
        if str(error).startswith(('pg_restore', 'pg_dump')):
            raise
        raise Unable('a PostgreSQL to test it in could not be started: ' + str(error)[:300]) from None
    finally:
        _clear(folder)
        shutil.rmtree(socket, ignore_errors=True)


def _check_database(a, d, row):
    import ats_databases as databases
    import ats_pgwire as pg
    with databases.at(a, d) if d else contextlib.nullcontext():
        try:
            held = databases._archive(a, row)
            archive = held.__enter__()
        except databases.DatabaseError as error:
            raise (Unable if error.code == 'unreachable' else Bad)(str(error)) from None
        try:
            try:
                size = databases.size_of(a, d) if d else None
            except (databases.DatabaseError, pg.PgError, pg.PgTimeout):
                size = None
            with _throwaway(a, max(size or 0, 4 * os.path.getsize(archive)) + 64 * 1024 * 1024):
                return _load(a, archive)
        finally:
            held.__exit__(None, None, None)


def _load(a, archive):
    """Load a dump into the throwaway PostgreSQL as databases._create and a restore do it, and count what is there."""
    import ats_databases as databases
    import ats_pgwire as pg
    test = {'id': 'test', 'name': 'test', 'pg': 'ats_test'}
    q, r = pg.name, databases._roles(test)
    with databases.admin(a, timeout=60) as c:
        for role in (r['connect'], r['own'], 'ats_maintenance'):
            c.run(f'CREATE ROLE {q(role)} NOLOGIN')
        databases._login_role(c, test, r['ro'], 'read', None)
        databases._login_role(c, test, r['adm'], 'write', None)
        c.run(f"GRANT ats_maintenance TO {q(r['adm'])}")
        databases._make_empty(a, c, test, test['pg'])
    try:
        databases._load(a, test, test['pg'], archive)
    except databases.DatabaseError as error:
        raise Bad(f'it does not load into an empty PostgreSQL. {error}') from None
    tables = rows = 0
    counted, end = True, time.monotonic() + 600
    with databases.admin(a, test['pg'], timeout=600) as inside:
        for schema, table in inside.query("SELECT n.nspname::text, c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind='r' "
                                          "AND n.nspname NOT LIKE 'pg\\_%' AND n.nspname <> 'information_schema'").rows:
            tables += 1
            if time.monotonic() > end:
                counted = False
                continue
            quoted = '.'.join('"' + x.replace('"', '""') + '"' for x in (schema, table))
            rows += inside.query(f'SELECT count(*) FROM {quoted}').rows[0][0]
    detail = {'databases': [{'file': 'PostgreSQL', 'ok': True, 'tables': tables, 'rows': rows, **({} if counted else {'counted': False})}], 'files': 0}
    return 'passed', f"{_count(tables, 'table')} with {_count(rows, 'row')} came back", detail


# ── running them ────────────────────────────────────────────────────────────
def _test(a, kind, name, key, backup, check):
    started, detail = time.monotonic(), {}
    try:
        state, message, detail = check()
    except Bad as error:
        state, message = 'failed', str(error)
    except Unable as error:
        state, message = 'untested', str(error)
    except Exception as error:                            # a full disk, a missing program: nothing known about the backup, and never silent
        a.logger.exception(f'[{name}] Test restore')
        state, message = 'untested', a.redact_repo_url(f'{type(error).__name__}: {error}')[:400]
    return _finish(a, kind, name, key, backup, state, message, detail, started)


def newest(a, s, location='local'):
    """A service's newest backup in one place, by the time in its name."""
    rows = [dict(r) for r in a.db.query('SELECT * FROM backups WHERE service_name=? AND location=?', (s['name'], location), fetch_all=True) or []]
    return max(rows, key=lambda b: (made_at(b['filename']) or 0, b['id']), default=None)


def test_service(a, s, b):
    latest = newest(a, s, b['location'])
    return _test(a, 'service', s['name'], s['name'] + ':restore', b, lambda: _check_service(a, s, b, bool(latest) and latest['id'] == b['id']))


def test_database(a, row):
    import ats_databases as databases
    found = databases._rows(a, 'SELECT * FROM managed_databases WHERE id=?', (row['database_id'],))
    return _test(a, 'database', row['name'], 'database:' + str(row['database_id']) + ':restore', row, lambda: _check_database(a, found[0] if found else None, row))


def _newest_dump(a, d, location):
    import ats_databases as databases
    rows = databases._rows(a, 'SELECT * FROM managed_backups WHERE database_id=? AND location=? AND reason<>? ORDER BY created DESC, id DESC LIMIT 1', (d['id'], location, 'test copy'))
    return rows[0] if rows else None


def _things(a):
    """(kind, name, record) of everything here that has backups of its own. Test copies have none."""
    import ats_databases as databases
    import ats_move
    import ats_previews
    copies = ats_previews.copies(a)
    throwaway = {x for r in copies.values() for x in json.loads(r['databases'])}
    for s in a.db.query('SELECT * FROM services ORDER BY name', fetch_all=True) or []:
        s = dict(s)
        if s['name'] not in copies and not ats_move.asleep(a, s['name']) and (s.get('database_mode') or 'local') != 'remote':
            yield 'service', s['name'], s
    if databases.engine(a).get('port'):
        for d in databases._rows(a, 'SELECT * FROM managed_databases ORDER BY name'):
            if d['id'] not in throwaway and not ats_move.asleep(a, d['name'], 'databases'):
                yield 'database', d['name'], d


def due(a, now=None):
    """What is to be tested now: [(kind, record, location)]. A new backup after a bad one does not wait for its turn."""
    now, wait = now or time.time(), EVERY[settings(a)['every']]
    if wait is None:
        return []
    found = []
    for kind, name, record in _things(a):
        latest = newest(a, record) if kind == 'service' else _newest_dump(a, record, 'local')
        last = _last(a, kind, name, 'local')
        if latest and (not last or (last['backup_id'] != latest['id'] or last['state'] == 'untested') and (now - last['at'] >= wait or last['state'] in BAD)):
            found.append((kind, record, 'local'))
        last = _last(a, kind, name, 'gdrive')
        copy = (newest(a, record, 'gdrive') if kind == 'service' else _newest_dump(a, record, 'gdrive')) if last and last['state'] in BAD else None
        if copy and copy['id'] != last['backup_id'] or now - (last['at'] if last else _looked.get((kind, name), 0)) >= (RETRY if not last or last['state'] == 'untested' else DRIVE_EVERY):
            _looked[kind, name] = now
            found.append((kind, record, 'gdrive'))
    if any(x[2] == 'gdrive' for x in found) and a.drive_problem():
        found = [x for x in found if x[2] != 'gdrive']
    return found


def run_due(a):
    """Test what is due, one at a time. Called by the daemon."""
    import ats_api
    import ats_oplog
    made = []
    work = due(a)
    if not work:
        return made
    try:
        with _one_at_a_time(a):
            for kind, record, location in work:
                if kind == 'service' and location == 'gdrive':
                    ats_api.sync_drive_inventory(a, record['name'])
                backup = newest(a, record, location) if kind == 'service' else _newest_dump(a, record, location)
                if not backup:
                    continue
                op = 'backups.verify' if kind == 'service' else 'databases.backup.test'
                with ats_oplog.operation(a, op, record['name'], actor=ats_oplog.SCHEDULE):
                    made.append(test_service(a, record, backup) if kind == 'service' else test_database(a, backup))
    except a.ServiceOpError as error:
        if error.code != 'busy':
            raise
    return made


async def worker(a):
    await asyncio.sleep(180)                              # a server that just started has other things to do
    while True:
        try:
            await asyncio.to_thread(run_due, a)
        except Exception:
            a.logger.exception('Test restores failed')
        await asyncio.sleep(600)


# ── for the Monitor ─────────────────────────────────────────────────────────
def overview(a, args):
    """What is backed up here, when that was last tested and how it went."""
    chosen = args.get('name')
    out = []
    for kind, name, record in _things(a):
        if chosen and (kind, name) != ('service', chosen):
            continue
        latest = newest(a, record) if kind == 'service' else _newest_dump(a, record, 'local')
        made = (made_at(latest['filename']) if kind == 'service' else latest['created']) if latest else None
        out.append({'kind': kind, 'name': name, 'newest': {'id': latest['id'], 'filename': latest['filename'], 'at': made} if latest else None,
                    'local': _last(a, kind, name, 'local'), 'gdrive': _last(a, kind, name, 'gdrive')})
    key = a._read_key_file()                              # only which key it is, so that the Monitor can say whether it was kept elsewhere
    import ats_offsite
    return {'settings': settings(a), 'tests': out, 'key': ats_offsite.key_id(key) if key else None}


def verify(a, args):
    """Test one backup of a service now (the op was a check of the archive only until now; a caller that reads restore_tested sees the difference)."""
    import ats_api
    s, b = runtime.row(a, args.get('name', '')), ats_api.find_backup(a, args)
    if b['service_name'] != s['name']:
        raise ValueError('Choose a backup belonging to this service')
    with _one_at_a_time(a, wait=600):
        result = runtime.step(a, 'restore_test', lambda: test_service(a, s, b))
    if result['state'] == 'passed' and b['location'] == 'local':
        _ops().mark_verified(a, s['name'], b['id'])
    return dict(result, kind='restore_test', restore_tested=True, verified_at=result['at'])


def verify_database(a, args):
    import ats_databases as databases
    row = databases._backup_row(a, args.get('id'))
    with _one_at_a_time(a, wait=600):
        return runtime.step(a, 'restore_test', lambda: test_database(a, row))
