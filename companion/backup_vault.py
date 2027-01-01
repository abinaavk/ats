"""Uploads made by the Monitor (central_backups.py, mode "monitor"): encrypted before they leave, listed, checked, and handed back to a server.

Encryption   every upload is encrypted with this Monitor's own backup key, in the same format ATS uses for Google Drive, so one openssl
             command opens it without any Monitor: openssl enc -d -aes-256-cbc -pbkdf2 -in FILE.enc -out FILE -pass file:KEY. The key is
             in the Monitor's registry (beside the servers' keys). Uploads from before this are not encrypted and go on working.
Keys         whoever loses the key loses the uploads, so the page asks the owner to keep it somewhere else, together with the keys of
             the servers that upload to Google Drive themselves. A new Monitor is given the old key to open older uploads.
Checks       once a week the newest upload of each service and database is fetched back, decrypted and compared with what the server made.
Giving back  an upload, also of a server that no longer exists, goes to a server the owner chooses. The Monitor fetches and opens it and
             gives that server a ticket; the server asks for the parts itself over its signed connection (/agent/v1/backup), and lists it
             with its own backups. Restoring it is then the same as for any other backup.
"""
import base64
import contextlib
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
import zipfile
from pathlib import Path

KEY_RE = re.compile(r'[0-9a-f]{64}')
PART = 2 * 1024 * 1024
CHECK_EVERY = 6.8 * 86400
SILENT = 15 * 60                # a hand-over nobody has worked on for this long was cut off
SERVICE_FILE = r'()_(?:db_)?(\d{8}_\d{6})(?:_\d+)?\.zip(\.enc)?'         # after the service's name, which is also its folder's
DUMP_FILE = re.compile(r'([a-z][a-z0-9_-]{0,39})_(\d{8}_\d{6})_[0-9a-f]{4}\.dump(\.enc)?')
TABLES = '''
  CREATE TABLE IF NOT EXISTS backup_uploads(path TEXT PRIMARY KEY, at REAL NOT NULL, server_id TEXT, sha256 TEXT NOT NULL, size INTEGER NOT NULL, key_id TEXT);
  CREATE TABLE IF NOT EXISTS backup_checks(folder TEXT PRIMARY KEY, at REAL NOT NULL, path TEXT NOT NULL, state TEXT NOT NULL, message TEXT);
  CREATE TABLE IF NOT EXISTS backup_returns(id INTEGER PRIMARY KEY, at REAL NOT NULL, changed REAL NOT NULL, path TEXT NOT NULL, server_id TEXT NOT NULL,
    state TEXT NOT NULL, message TEXT, ticket TEXT UNIQUE, file TEXT, filename TEXT, size INTEGER, sha256 TEXT);
'''


def _cb():
    import central_backups
    return central_backups


# ── keys ────────────────────────────────────────────────────────────────────
def key_id(key):
    return hashlib.sha256(key.encode()).hexdigest()[:8]


def _keys(store):
    value = store.kv_get('backup_keys')
    if isinstance(value, dict) and KEY_RE.fullmatch(str(value.get('current'))):
        return dict({'older': [], 'saved': {}}, **value)
    with store.db() as db:                       # the website and the control service may both be first: one key wins, before anything is encrypted
        db.execute('INSERT OR IGNORE INTO kv(key,value) VALUES(?,?)', ('backup_keys', json.dumps({'current': secrets.token_hex(32), 'older': [], 'saved': {}})))
    return store.kv_get('backup_keys')


def about_keys(store):
    """What the page may show without asking for the keys themselves."""
    held = _keys(store)
    return {'id': key_id(held['current']), 'older': [key_id(k) for k in held['older']], 'saved': held['saved']}


def show_keys(store):
    """The keys to keep: this Monitor's, and that of every server that answers. Never written down anywhere on the way."""
    out = [{'who': 'This Monitor', 'of': 'monitor', 'id': key_id(_keys(store)['current']), 'key': _keys(store)['current']}]
    for server in store.servers():
        if not server['paired']:
            continue
        try:
            data = _cb()._call(server, 'POST', '/api/manage/backups/key', {}, timeout=30)
            if not KEY_RE.fullmatch(str(data.get('key'))):
                raise _cb().BackupError('update ATS on it first')
            out.append({'who': server['name'], 'of': server['id'], 'id': key_id(data['key']), 'key': data['key']})
        except (_cb().BackupError, ValueError, KeyError) as exc:          # TransportError is a ValueError
            out.append({'who': server['name'], 'of': server['id'], 'error': str(exc)[:200]})
    return out


def keys_saved(store, which):
    """The owner says these keys are kept somewhere else. `which`: {"monitor" or a server's id: key id}."""
    if not isinstance(which, dict) or len(which) > 200 or any(not re.fullmatch('monitor|[0-9a-f]{32}', str(k)) or not re.fullmatch('[0-9a-f]{8}', str(v)) for k, v in which.items()):
        raise ValueError('Unknown keys')
    held = _keys(store)
    store.kv_set('backup_keys', dict(held, saved=dict(held['saved'], **which)))
    return about_keys(store)


def add_key(store, key, server_id=None):
    """A key from before: of a Monitor that is gone (here), or of a server that is gone (on the server that takes its place)."""
    key = re.sub(r'\s', '', key).lower() if isinstance(key, str) else ''
    if not KEY_RE.fullmatch(key):
        raise ValueError('A recovery key is 64 characters long, 0 to 9 and a to f')
    if server_id:
        return _cb()._call(store.server(server_id), 'POST', '/api/manage/backups/key', {'key': key}, timeout=30)
    held = _keys(store)
    with store.db() as db:
        used = db.execute('SELECT 1 FROM backup_uploads WHERE key_id=?', (key_id(held['current']),)).fetchone()
    if key != held['current']:
        if used:
            held['older'] = [k for k in held['older'] if k != key] + [key]
        else:                                    # a Monitor that was set up again goes on with the key that is already kept
            held = dict(held, current=key, older=[k for k in held['older'] if k != key], saved=dict(held['saved'], monitor=key_id(key)))
        store.kv_set('backup_keys', held)
    return {'id': key_id(key), 'used_for': 'older copies' if key != held['current'] else 'everything'}


def _openssl(key, source, target, *more):
    try:
        r = subprocess.run(['openssl', 'enc', *more, '-aes-256-cbc', '-pbkdf2', '-in', str(source), '-out', str(target), '-pass', 'stdin'],
                           input=key + '\n', capture_output=True, text=True, timeout=3600)
        return r.returncode == 0 and os.path.getsize(target) > 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def seal(store, source, target):
    if not _openssl(_keys(store)['current'], source, target, '-salt'):
        raise _cb().BackupError('The backup could not be encrypted, so it was not uploaded')


def _looks_right(path):
    with open(path, 'rb') as stream:
        return stream.read(5).startswith((b'PK', b'PGDMP'))


def unseal(store, source, target):
    held = _keys(store)
    for key in [held['current'], *held['older']]:
        if _openssl(key, source, target, '-d') and _looks_right(target):          # a wrong key gets past OpenSSL 1 time in 256
            return
    raise _cb().BackupError("None of this Monitor's recovery keys opens it. Add the key it was made with.")


# ── what is there ───────────────────────────────────────────────────────────
def remember(store, path, server_id, local, sealed):
    digest = hashlib.sha256()
    with open(local, 'rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    with store.db() as db:
        db.execute('INSERT OR REPLACE INTO backup_uploads(path,at,server_id,sha256,size,key_id) VALUES(?,?,?,?,?,?)',
                   (path, time.time(), server_id, digest.hexdigest(), os.path.getsize(local), key_id(_keys(store)['current']) if sealed else None))


def forget(store, path):
    with store.db() as db:
        db.execute('DELETE FROM backup_uploads WHERE path=?', (path,))


def describe(path):
    """{server, kind, name, filename, made, encrypted} of an upload's path below the remote, or None when it is not one of ours."""
    parts = path.split('/')
    if len(parts) == 4 and parts[1] == 'databases':
        match, kind = DUMP_FILE.fullmatch(parts[3]), 'database'
        if not match or not re.fullmatch(r'[a-z][a-z0-9_]{0,45}', parts[2]):
            return None
    elif len(parts) == 3:
        match, kind = re.fullmatch(re.escape(parts[1]) + SERVICE_FILE, parts[2]), 'service'
        if not match or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', parts[1]):
            return None
    else:
        return None
    return {'path': path, 'server': parts[0], 'kind': kind, 'name': match.group(1) if kind == 'database' else parts[1], 'pg': parts[2] if kind == 'database' else None,
            'filename': parts[-1], 'made': match.group(2), 'encrypted': bool(match.group(3))}


def uploads(store):
    """Everything this Monitor's remote holds, newest first, also of servers and services that are gone."""
    remote = _cb().settings(store)['remote']
    if not remote:
        return []
    try:
        listed = json.loads(_cb()._rclone('lsjson', '--recursive', '--files-only', '--no-mimetype', remote, timeout=300) or '[]')
    except _cb().BackupError as exc:
        if 'not found' in str(exc):
            return []                            # nothing was uploaded yet: the folder is not there
        raise
    found = []
    for item in listed:
        one = describe(str(item.get('Path', ''))) if isinstance(item, dict) else None
        if one:
            found.append(dict(one, size=item.get('Size') if isinstance(item.get('Size'), int) else None))
    return sorted(found, key=lambda u: u['made'], reverse=True)


def open_upload(store, path, folder):
    """Fetch an upload into `folder`, decrypt it, and make sure it is what was uploaded. Returns (file, name without .enc, SHA-256, was it compared?)."""
    one = describe(path)
    remote = _cb().settings(store)['remote']
    if not one or not remote:
        raise ValueError('Choose one of the listed backups')
    arrived = Path(folder) / 'arrived'
    _cb()._rclone('copyto', f'{remote}/{path}', str(arrived))
    if not arrived.is_file():
        raise _cb().BackupError('The storage did not give it')
    opened = Path(folder) / 'opened'
    if one['encrypted']:
        unseal(store, arrived, opened)
        arrived.unlink()
    else:
        arrived.rename(opened)
    digest = hashlib.sha256()
    with open(opened, 'rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    with store.db() as db:
        known = db.execute('SELECT sha256 FROM backup_uploads WHERE path=?', (path,)).fetchone()
    if known and known['sha256'] != digest.hexdigest():
        raise _cb().BackupError('It is not the same any more as what was uploaded')
    if not known:                                # from before these were written down, or by another Monitor
        try:
            if one['kind'] == 'service':
                with zipfile.ZipFile(opened) as z:
                    if z.testzip():
                        raise zipfile.BadZipFile
            elif not _looks_right(opened):
                raise zipfile.BadZipFile
        except (zipfile.BadZipFile, EOFError, OSError, ValueError):
            raise _cb().BackupError('It is damaged') from None
    return opened, one['filename'].removesuffix('.enc'), digest.hexdigest(), bool(known)


@contextlib.contextmanager
def _room(name):
    Path(_cb().STAGING).mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(prefix=name, dir=_cb().STAGING) as tmp:
        yield tmp


# ── checks ──────────────────────────────────────────────────────────────────
def checks(store):
    with store.db() as db:
        return {r['folder']: dict(r) for r in db.execute('SELECT * FROM backup_checks')}


def check_due(store, now=None):
    """The newest upload of each folder this Monitor still uploads to, when it was not checked for a week."""
    now, done = now or time.time(), checks(store)
    with store.db() as db:
        rows = [dict(r) for r in db.execute('SELECT path, MAX(at) AS at FROM backup_uploads GROUP BY rtrim(path, replace(path, \'/\', \'\')) ORDER BY at DESC')]
    return [r['path'] for r in rows if now - r['at'] < 32 * 86400 and now - done.get(r['path'].rsplit('/', 1)[0], {'at': 0})['at'] >= CHECK_EVERY]


def check(store, path):
    """Fetch one upload back and open it. A failure goes to the alert channels."""
    state, message = 'passed', 'It came back, opened and was the same as what the server made'
    try:
        with _room('check-') as tmp:
            if not open_upload(store, path, tmp)[3]:
                message = 'It came back and opened'
    except (_cb().BackupError, ValueError, OSError) as exc:
        state, message = 'failed', str(exc)[:400]
    with store.db() as db:
        db.execute('INSERT OR REPLACE INTO backup_checks(folder,at,path,state,message) VALUES(?,?,?,?,?)', (path.rsplit('/', 1)[0], time.time(), path, state, message))
    if state == 'failed':
        with contextlib.suppress(Exception):
            import ats_notify
            ats_notify.send(ats_notify.load(store), 'An uploaded backup is no good', f'{path}: {message}', 'warn')
    return state


# ── giving one back ─────────────────────────────────────────────────────────
def returns(store):
    names = {s['id']: s['name'] for s in store.servers()}
    with store.db() as db:
        db.execute("UPDATE backup_returns SET state='failed', message='It was cut off. Try again.' WHERE state='running' AND changed<?", (time.time() - SILENT,))
        rows = [dict(r) for r in db.execute('SELECT id,at,path,server_id,state,message FROM backup_returns ORDER BY id DESC LIMIT 10')]
    return [dict(r, server_name=names.get(r['server_id']), **{k: (describe(r['path']) or {}).get(k) for k in ('kind', 'name', 'made')}) for r in rows]


def _say(store, ident, message, state='running', **more):
    values = dict(more, message=message[:500], state=state, changed=time.time())
    with store.db() as db:
        db.execute('UPDATE backup_returns SET %s WHERE id=?' % ','.join(k + '=?' for k in values), (*values.values(), ident))


def give_back(store, path, server_id, start=True):
    """Put one upload into a server's own list of backups. Returns the row's id; the work goes on by itself."""
    one, server = describe(path) if isinstance(path, str) else None, store.server(server_id)
    if not one:
        raise ValueError('Choose one of the listed backups')
    with store.db() as db:
        if db.execute("SELECT 1 FROM backup_returns WHERE state='running' AND path=? AND server_id=? AND changed>=?", (path, server_id, time.time() - SILENT)).fetchone():
            raise ValueError('That backup is already on its way to this server')
        ident = db.execute("INSERT INTO backup_returns(at,changed,path,server_id,state,message) VALUES(?,?,?,?,'running','Getting it from the storage')",
                           (time.time(), time.time(), path, server_id)).lastrowid
    work = lambda: _give(store, ident, one, server)
    if start:
        threading.Thread(target=work, daemon=True).start()
    else:
        work()
    return ident


def _give(store, ident, one, server):
    cb = _cb()
    try:
        with _room('return-') as tmp:
            file, filename, sha256, _ = open_upload(store, one['path'], tmp)
            ticket = secrets.token_hex(16)
            _say(store, ident, f"Sending it to {server['name']}", ticket=ticket, file=str(file), filename=filename, size=file.stat().st_size, sha256=sha256)
            if one['kind'] == 'database':
                started = cb._call(server, 'POST', '/api/manage/databases/backups/fetch', {'pg': one['pg'], 'ticket': ticket})
            else:
                started = cb._call(server, 'POST', '/api/manage/backups/fetch', {'name': one['name'], 'ticket': ticket})
            made = cb._wait_job(server, started.get('job_id'), 'the hand-over')
        where = f"{server['name']} has it now. " + (
            'Restore it on the Databases page, under the database.' if made.get('here') else 'On the Databases page, press "Bring back a backup" to make a database of it.') if one['kind'] == 'database' \
            else f"{server['name']} has it now. Open {one['name']} on that server, then Backups, and press Restore."
        _say(store, ident, where, 'done', ticket=None, file=None)
    except (cb.BackupError, ValueError, KeyError, OSError) as exc:
        _say(store, ident, str(exc) or type(exc).__name__, 'failed', ticket=None, file=None)
    except BaseException:
        _say(store, ident, 'It failed unexpectedly. The log of the Monitor says why.', 'failed', ticket=None, file=None)
        raise


def part(store, server, data):
    """/agent/v1/backup: one part of the upload this very server was given a ticket for."""
    ticket, index = data.get('ticket'), data.get('index')
    if data.get('kind') != 'backup' or not re.fullmatch('[0-9a-f]{32}', str(ticket)) or isinstance(index, bool) or not isinstance(index, int) or index < 0:
        return {'ok': False, 'error': 'Invalid request'}
    with store.db() as db:
        row = db.execute("SELECT * FROM backup_returns WHERE ticket=? AND server_id=? AND state='running'", (ticket, server['id'])).fetchone()
    parts = max(1, -(-row['size'] // PART)) if row else 0
    if not row or index >= parts:
        return {'ok': False, 'error': 'The Monitor is not handing over such a backup. Start again there.'}
    try:
        with open(row['file'], 'rb') as stream:
            stream.seek(index * PART)
            chunk = stream.read(PART)
    except OSError:
        return {'ok': False, 'error': 'The Monitor no longer has that file. Start again there.'}
    _say(store, row['id'], f"Sending it to {server['name']}" + (f', {100 * index // parts}%' if parts > 1 else ''))
    return {'ok': True, 'filename': row['filename'], 'size': row['size'], 'parts': parts, 'index': index, 'sha256': row['sha256'] if index == 0 else None,
            'data': base64.b64encode(chunk).decode()}


def clear_up():
    """What a Monitor that was stopped in the middle left in its staging folder. At the start of the control service."""
    folder = Path(_cb().STAGING)
    for old in folder.iterdir() if folder.is_dir() else ():
        if old.name.startswith(('check-', 'backup-')) or old.name.startswith('return-') and time.time() - old.stat().st_mtime > 86400:
            shutil.rmtree(old, ignore_errors=True)
