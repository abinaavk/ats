"""Getting back at backups that are not on this server: the keys that open the copies on Google Drive, and backups that the Monitor kept and
hands back. See docs/restore-tests.md.

Keys. What ATS uploads is encrypted with this server's own key (.backup_key in ATS's folder). When the server is gone, so is that key, so
the Monitor can show it once to be kept somewhere else. A new server takes it with backups.key.add: as its own key when it has none yet,
otherwise beside it, only to open older copies.

Backups from the Monitor. The Monitor fetched, decrypted and checked one of its uploads and gave this server a ticket for it. This server asks
for it part by part over its signed connection to the Monitor, checks the whole against its SHA-256, and lists it with its own local
backups. Nothing is restored by that: it is then a backup like any other.
"""
import base64
import contextlib
import hashlib
import json
import os
import re
import secrets
import time

import ats_cluster as cluster
import ats_manage_runtime as runtime

BACKUP_PATH = '/agent/v1/backup'
KEY_RE = re.compile(r'[0-9a-f]{64}')
TICKET_RE = re.compile(r'[0-9a-f]{32}')
DUMP_RE = re.compile(r'([a-z][a-z0-9_-]{0,39})_\d{8}_\d{6}_[0-9a-f]{4}\.dump')
MAX_BACKUP = 20 * 1024 ** 3
STARTS = (b'PK', b'PGDMP')                # a ZIP archive, a PostgreSQL dump


# ── keys ────────────────────────────────────────────────────────────────────
def key_id(key):
    return hashlib.sha256(key.encode()).hexdigest()[:8]


def older_keys(a):
    """Files of keys that were added here only to open what another server, or this one before it was set up again, encrypted."""
    folder, leaf = os.path.split(a.ENCRYPTION_KEY_FILE)
    with contextlib.suppress(OSError):
        return [os.path.join(folder, x) for x in sorted(os.listdir(folder)) if re.fullmatch(re.escape(leaf) + r'\.[0-9a-f]{8}', x)]
    return []


def opens(path):
    """Is this what a backup looks like inside? OpenSSL cannot always tell a wrong key from the right one."""
    with open(path, 'rb') as stream:
        return stream.read(5).startswith(STARTS)


def show_key(a, args):
    """This server's key, for the owner to keep somewhere else. Made now when there is none yet, so that it can be kept before it is needed."""
    key = a._get_or_create_key()
    if not key:
        raise a.ServiceOpError('The backup key could not be read or made')
    a.audit_log('BACKUP_KEY_SHOWN', 'SYSTEM', {'id': key_id(key)})
    return {'key': key, 'id': key_id(key), 'older': [x[-8:] for x in older_keys(a)], 'drive': not a.drive_problem()}


def add_key(a, args):
    key = re.sub(r'\s', '', str(args.get('key') or '')).lower()
    if not KEY_RE.fullmatch(key):
        raise ValueError('A backup key is 64 characters long, 0 to 9 and a to f')
    own = a._read_key_file()
    if own == key:
        return {'id': key_id(key), 'used_for': 'everything'}
    path = a.ENCRYPTION_KEY_FILE if not own else a.ENCRYPTION_KEY_FILE + '.' + key_id(key)
    runtime.atomic(path, key, 0o600)
    a.audit_log('BACKUP_KEY_ADDED', 'SYSTEM', {'id': key_id(key)})
    return {'id': key_id(key), 'used_for': 'older copies' if own else 'everything'}


# ── a backup from the Monitor ───────────────────────────────────────────────
def _ask(a, ticket, index):
    import ats_agent
    store = cluster.Store()
    for attempt in range(6):
        try:
            return ats_agent.ask(store, BACKUP_PATH, {'kind': 'backup', 'ticket': ticket, 'index': index}, 120)
        except ats_agent.Refused as error:
            raise a.ServiceOpError(str(error), 'conflict') from None
        except ats_agent.AgentError as error:
            if attempt == 5:
                raise a.ServiceOpError(str(error), 'unreachable') from None
            time.sleep(min(20, 2 ** attempt))


def _take(a, ticket, folder, name):
    """Fetch what a ticket stands for into `folder`. Returns (path of an unnamed file, its name, size, SHA-256). name(filename) refuses a wrong one."""
    if not isinstance(ticket, str) or not TICKET_RE.fullmatch(ticket):
        raise ValueError('Invalid ticket')
    os.makedirs(folder, mode=0o700, exist_ok=True)
    path = os.path.join(folder, '.ats-fetch-' + secrets.token_hex(6))
    digest, index, parts, size = hashlib.sha256(), 0, 1, 0
    try:
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as out:
            while index < parts:
                part = _ask(a, ticket, index)
                if index == 0:
                    filename, parts, total, expected = part.get('filename'), part.get('parts'), part.get('size'), part.get('sha256')
                    if not isinstance(parts, int) or not 1 <= parts <= 20000 or not isinstance(total, int) or not 0 < total <= MAX_BACKUP or not re.fullmatch('[0-9a-f]{64}', str(expected)):
                        raise a.ServiceOpError("The Monitor's answer could not be read")
                    name(filename)
                    free = a._free_bytes(folder)
                    if free is not None and total + 100 * 1024 ** 2 > free:
                        raise a.ServiceOpError(f'There is no room for it: it is {total // 1024 ** 2} MB and {free // 1024 ** 2} MB is free', 'conflict')
                chunk = base64.b64decode(part.get('data') or '', validate=True)
                out.write(chunk)
                digest.update(chunk)
                size += len(chunk)
                index += 1
        if digest.hexdigest() != expected or size != total:
            raise a.ServiceOpError('What arrived does not match its checksum, so it was not kept')
        if not opens(path):
            raise a.ServiceOpError('That is not a backup made by ATS')
        return path, filename, size, expected
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(path)
        raise


def _place(path, final, sha256, a):
    """Give a fetched file its name. The same backup may still be here; another file of that name is never replaced."""
    if os.path.lexists(final):
        same = os.path.isfile(final) and not os.path.islink(final) and a.calculate_file_hash(final) == sha256
        os.unlink(path)
        if not same:
            raise a.ServiceOpError('There is already another file with the name of this backup here', 'conflict')
    else:
        os.rename(path, final)


def fetch(a, args):
    """A service's backup from the Monitor, into the service's own list."""
    import ats_api
    import ats_restore_test
    s = runtime.row(a, args.get('name', ''))

    def right(filename):
        if not ats_api.filename(filename).startswith(s['name'] + '_db_') or not filename.endswith('.zip'):
            raise a.ServiceOpError(f"That backup is not of {s['name']}", 'conflict')
    path, filename, size, sha256 = runtime.step(a, 'fetch_backup', lambda: _take(a, args.get('ticket'), a.BACKUP_DIR, right))
    final = os.path.join(a.BACKUP_DIR, filename)
    _place(path, final, sha256, a)
    a.db.query("DELETE FROM backups WHERE service_name=? AND filename=? AND location='local'", (s['name'], filename))
    made = ats_restore_test.made_at(filename) or time.time()
    runtime.sql(a, 'INSERT INTO backups(service_name,filename,size_bytes,checksum,local_path,timestamp) VALUES (?,?,?,?,?,?)',
                (s['name'], filename, size, sha256, final, time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(made))))
    a.audit_log('BACKUP_FETCHED', s['name'], {'filename': filename})
    return {'name': s['name'], 'filename': filename, 'size_bytes': size, 'location': 'local'}


def fetch_database(a, args):
    """A database's backup from the Monitor. It can then be restored, or brought back as a new database when this server never had it."""
    import ats_databases as databases
    folder = args.get('pg')
    if not isinstance(folder, str) or not databases.PG_RE.fullmatch(folder):
        raise databases.DatabaseError('Invalid database')

    def right(filename):
        if not isinstance(filename, str) or not DUMP_RE.fullmatch(filename):
            raise a.ServiceOpError('That is not the backup of a database', 'conflict')
    target = os.path.join(a.BACKUP_DIR, 'databases', folder)
    os.makedirs(os.path.dirname(target), mode=0o700, exist_ok=True)
    path, filename, size, sha256 = runtime.step(a, 'fetch_backup', lambda: _take(a, args.get('ticket'), target, right))
    final = os.path.join(target, filename)
    _place(path, final, sha256, a)
    owner = databases._rows(a, 'SELECT id FROM managed_databases WHERE pg=?', (folder,))
    row = {'database_id': owner[0]['id'] if owner else None, 'name': DUMP_RE.fullmatch(filename).group(1), 'pg': folder, 'filename': filename, 'location': 'local',
           'path': final, 'size': size, 'sha256': sha256, 'reason': 'from the Monitor', 'created': time.mktime(time.strptime(re.search(r'_(\d{8}_\d{6})_', filename).group(1), '%Y%m%d_%H%M%S'))}
    with databases.records(a) as c:
        c.execute("DELETE FROM managed_backups WHERE filename=? AND location='local'", (filename,))
        row['id'] = c.execute('INSERT INTO managed_backups(%s) VALUES (%s)' % (','.join(row), ','.join('?' * len(row))), tuple(row.values())).lastrowid
    a.audit_log('DATABASE_BACKUP_FETCHED', row['name'], {'filename': filename})
    return {'id': row['id'], 'name': row['name'], 'filename': filename, 'size_bytes': size, 'here': bool(owner)}


OPS = {'backups.key': show_key, 'backups.key.add': add_key, 'backups.fetch': fetch}
