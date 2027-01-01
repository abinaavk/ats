"""Backups for every server, run from the Monitor.

Each server, and optionally each service on it, gets a plan: how often, how many copies to keep, and where the upload runs.

  mode "server"   the server makes the backup and uploads it with its own rclone remote (ATS's Google Drive backup), as
                  before; the Monitor only starts it on schedule.
  mode "monitor"  the server makes the backup, the Monitor copies it off the server in 2 MiB parts over the signed channel,
                  checks its SHA-256, encrypts it, and uploads it with the Monitor's own rclone remote. Servers need no rclone or
                  storage keys. Files go to <remote>/<server name>/<service>/<backup file>.enc, and only the newest `retain` are kept.
                  backup_vault.py has the keys, the weekly check of what was uploaded, and the way back to a server.

A plan's service is one service name or "*" for every service on that server. A service whose database lives on another host
(database_mode "remote") is skipped: ATS does not back those up.

Databases that ATS manages (the Databases page) are backed up on their own, never inside a service's backup: "*" covers all of
the server's, a service's plan covers the ones it is linked to. They go to <remote>/<server name>/databases/<database>/. A service
whose data is all in such a database has nothing left of its own to back up, so it is not asked for a backup, and nothing is
backed up twice.

The Monitor's rclone remote is set up once, as the Monitor's user:
    sudo -u ats-monitor rclone config --config /var/lib/ats-monitor/rclone.conf
then named here (Settings → Git, Cloudflare & backups), for example "gdrive:ats-backups".

Runs in control mode: the API below, and worker() in the control service (monitor_cli.py control).
"""
import asyncio
import base64
import hashlib
import os
import re
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from flask import Blueprint, jsonify, request

import backup_vault
import cluster_support
import outbox
import security

bp = Blueprint('central_backups', __name__, url_prefix='/api/central-backups')

RCLONE = os.environ.get('MONITOR_RCLONE', 'rclone')
RCLONE_CONFIG = os.environ.get('MONITOR_RCLONE_CONFIG', '/var/lib/ats-monitor/rclone.conf')
# In a container the command runs through Docker; its image says so.
RCLONE_SETUP = os.environ.get('MONITOR_RCLONE_SETUP') or f'sudo -u ats-monitor rclone config --config {RCLONE_CONFIG}'
STAGING = os.environ.get('MONITOR_BACKUP_STAGING', '/var/lib/ats-monitor/staging')
REMOTE_RE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}:[A-Za-z0-9_./ -]{0,200}')
SERVICE_RE = re.compile(r'\*|[A-Za-z0-9_-]{1,64}')
FILE_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,254}')
DUMP_RE = re.compile(r'[a-z][a-z0-9_-]{0,39}_(\d{8}_\d{6}_[0-9a-f]{4})\.dump(?:\.enc)?')      # a managed database's backup, and its time
DATABASE_RE = re.compile(r'[a-z][a-z0-9_-]{0,39}')
PG_RE = re.compile(r'[a-z][a-z0-9_]{0,45}')
SAFE = re.compile(r'[^A-Za-z0-9_.-]+')
MODES = ('server', 'monitor')
JOB_WAIT = 30 * 60
MAX_BACKUP = 20 * 1024 * 1024 * 1024
_active = set()


class BackupError(Exception):
    pass


# ── storage ─────────────────────────────────────────────────────────────────
def _store():
    if not cluster_support.CONTROL:
        return None
    store = cluster_support.registry()
    node = store.node()
    if not node or node.get('role') != 'monitor':
        return None
    with store.db() as db:
        db.executescript('''
          CREATE TABLE IF NOT EXISTS backup_plans(server_id TEXT NOT NULL, service TEXT NOT NULL, mode TEXT NOT NULL,
            interval_hours INTEGER NOT NULL, retain INTEGER NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
            next_run REAL NOT NULL DEFAULT 0, last_run REAL, last_error TEXT, PRIMARY KEY(server_id, service));
          CREATE TABLE IF NOT EXISTS backup_runs(id INTEGER PRIMARY KEY, at REAL NOT NULL, server_id TEXT NOT NULL, service TEXT NOT NULL,
            mode TEXT NOT NULL, state TEXT NOT NULL, filename TEXT, size INTEGER, message TEXT);
        ''' + backup_vault.TABLES)
    return store


def settings(store):
    value = store.kv_get('central_backups') or {}
    return {'remote': value.get('remote') if isinstance(value, dict) else None}


def set_remote(store, remote):
    remote = (remote or '').strip() if isinstance(remote, str) else ''
    if remote and (not REMOTE_RE.fullmatch(remote) or '..' in remote.split(':', 1)[1].split('/')):
        raise ValueError('Name an rclone remote and folder, like gdrive:ats-backups')
    store.kv_set('central_backups', {'remote': remote.rstrip('/') or None})
    return settings(store)


def plans(store):
    with store.db() as db:
        rows = [dict(r) for r in db.execute('SELECT * FROM backup_plans ORDER BY server_id, service')]
    names = {s['id']: s['name'] for s in store.servers()}
    for r in rows:
        r['server_name'] = names.get(r['server_id'])
    return rows


def set_plan(store, server_id, service, mode, interval_hours, retain, enabled=True):
    store.server(server_id)
    if not isinstance(service, str) or not SERVICE_RE.fullmatch(service):
        raise ValueError('Choose a service, or * for all services')
    if mode not in MODES:
        raise ValueError('mode is server (the server uploads) or monitor (the Monitor uploads)')
    for value, lo, hi, label in ((interval_hours, 1, 720, 'interval_hours'), (retain, 1, 100, 'retain')):
        if isinstance(value, bool) or not isinstance(value, int) or not lo <= value <= hi:
            raise ValueError(f'{label} must be between {lo} and {hi}')
    if mode == 'monitor' and not settings(store)['remote']:
        raise ValueError('Set the Monitor\'s rclone remote first')
    with store.db() as db:
        db.execute('''INSERT INTO backup_plans(server_id,service,mode,interval_hours,retain,enabled,next_run) VALUES(?,?,?,?,?,?,?)
                      ON CONFLICT(server_id,service) DO UPDATE SET mode=excluded.mode, interval_hours=excluded.interval_hours,
                      retain=excluded.retain, enabled=excluded.enabled''',
                   (server_id, service, mode, interval_hours, retain, int(bool(enabled)), time.time() + interval_hours * 3600))
    return plans(store)


def remove_plan(store, server_id, service):
    with store.db() as db:
        if db.execute('DELETE FROM backup_plans WHERE server_id=? AND service=?', (server_id, service)).rowcount != 1:
            raise ValueError('No such plan')
    return plans(store)


def runs(store, limit=50):
    with store.db() as db:
        return [dict(r) for r in db.execute('SELECT * FROM backup_runs ORDER BY id DESC LIMIT ?', (limit,))]


def _record(store, server_id, service, mode, state, filename=None, size=None, message=None):
    with store.db() as db:
        db.execute('INSERT INTO backup_runs(at,server_id,service,mode,state,filename,size,message) VALUES(?,?,?,?,?,?,?,?)',
                   (time.time(), server_id, service, mode, state, filename, size, (message or '')[:500] or None))
        db.execute('DELETE FROM backup_runs WHERE id NOT IN (SELECT id FROM backup_runs ORDER BY id DESC LIMIT 1000)')


# ── talking to a server ─────────────────────────────────────────────────────
def _call(server, method, path, body=None, timeout=None):
    reply = outbox.call(server, method, path, body, timeout)
    data = reply.get('body') if isinstance(reply, dict) else None
    status = reply.get('status') if isinstance(reply, dict) else None
    if not isinstance(data, dict) or status not in (200, 202) or data.get('ok') is False:
        message = (data or {}).get('error') if isinstance(data, dict) else None
        raise BackupError(f"{server['name']}: {message or ('update ATS on it first' if status == 404 else f'HTTP {status}')}")
    return data.get('data') if isinstance(data.get('data'), dict) else {}


def _services(server):
    data = _call(server, 'GET', '/api/manage/services')
    return [s for s in data.get('services') or [] if isinstance(s, dict) and SERVICE_RE.fullmatch(str(s.get('name', ''))) and s.get('name') != '*'
            and not s.get('test_copy_of')]                 # a test copy holds the live site's data, which is backed up


def _data(server):
    """The databases ATS manages on a server, and what each of its services has of its own to back up. A server whose ATS or
    Monitor is from before managed databases has none, which is no error."""
    reply = cluster_support.remote(server, {'kind': 'http', 'method': 'GET', 'path': '/api/manage/databases', 'body': None}, timeout=120)
    body = reply.get('body') if isinstance(reply, dict) else None
    if isinstance(reply, dict) and (reply.get('status') == 404 or isinstance(body, dict) and body.get('code') == 'unsupported'):
        return [], {}
    if not isinstance(body, dict) or reply.get('status') != 200 or not isinstance(body.get('data'), dict):
        raise BackupError(f"{server['name']}: its databases could not be listed ({str((body or {}).get('error') if isinstance(body, dict) else 'no answer')[:200]})")
    found = [d for d in body['data'].get('databases') or [] if isinstance(d, dict) and DATABASE_RE.fullmatch(str(d.get('name'))) and PG_RE.fullmatch(str(d.get('pg')))]
    return found, {s.get('service'): s.get('own_backup') is not False for s in body['data'].get('services') or [] if isinstance(s, dict)}


def _make_backup(server, service, upload, sleep=time.sleep, clock=time.monotonic, *, database=False):
    if database:
        started = _call(server, 'POST', f'/api/manage/databases/db/{service}/backup', {'gdrive': upload, 'scheduled': True})
    else:
        started = _call(server, 'POST', '/api/manage/backups', {'name': service, 'gdrive': upload})
    made = _wait_job(server, started.get('job_id'), 'the backup', sleep, clock)
    if not FILE_RE.fullmatch(str(made.get('filename', ''))):
        raise BackupError(f"{server['name']}: the backup finished without a file name")
    return made


def _wait_job(server, job, what, sleep=time.sleep, clock=time.monotonic):
    """What a job on a server came to: its data, or BackupError with the server's own reason."""
    if not isinstance(job, str) or not re.fullmatch(r'[A-Za-z0-9_-]{8,64}', job):
        raise BackupError(f"{server['name']}: no job was started for {what}")
    deadline = clock() + JOB_WAIT
    while clock() < deadline:
        sleep(2)
        data = _call(server, 'GET', f'/api/manage/jobs/{job}?since=999999999')
        result = data.get('result') if isinstance(data.get('result'), dict) else {}
        if data.get('status') == 'done':
            return result.get('data') if isinstance(result.get('data'), dict) else {}        # a job's result is {"ok": true, "data": {...}}
        if data.get('status') == 'failed':
            raise BackupError(f"{server['name']}: {str(result.get('error') or what + ' failed')[:300]}")
    raise BackupError(f"{server['name']}: {what} took longer than {JOB_WAIT // 60} minutes")


def _pull(server, filename, dest, database_backup=None):
    """Copy a backup off the server in parts. Returns its size; raises BackupError if it does not match its SHA-256."""
    where = f'/api/manage/databases/backups/part?id={database_backup}' if database_backup else f'/api/manage/backups/part?filename={filename}'
    index, parts, expected, digest, size = 0, 1, None, hashlib.sha256(), 0
    with open(dest, 'wb') as out:
        while index < parts:
            part = _call(server, 'GET', f'{where}&index={index}', timeout=120)
            if index == 0:
                parts, expected, total = part.get('parts'), part.get('sha256'), part.get('size')
                if not isinstance(parts, int) or not 1 <= parts <= 20000 or not isinstance(total, int) or not 0 < total <= MAX_BACKUP \
                        or not re.fullmatch('[0-9a-f]{64}', str(expected)):
                    raise BackupError(f"{server['name']}: the backup's size or checksum could not be read")
            if part.get('index') != index or part.get('filename') != filename:
                raise BackupError(f"{server['name']}: the server sent the wrong part")
            chunk = base64.b64decode(part.get('data') or '', validate=True)
            out.write(chunk)
            digest.update(chunk)
            size += len(chunk)
            index += 1
    if digest.hexdigest() != expected or size != total:
        raise BackupError(f"{server['name']}: the copied backup does not match its checksum")
    return size


def _rclone(*args, timeout=3600):
    argv = [RCLONE, '--config', RCLONE_CONFIG, *args]
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        raise BackupError('rclone is not installed on the Monitor') from None
    except subprocess.TimeoutExpired:
        raise BackupError('rclone took too long') from None
    if r.returncode:
        raise BackupError('rclone failed: ' + ((r.stderr or '').strip().splitlines() or ['no details'])[-1][:300])
    return r.stdout


def _age(filename):
    """What to sort a managed database's backups by: their time, since the name in front changes when the database is renamed."""
    return DUMP_RE.fullmatch(filename).group(1)


def _upload(store, server, service, local, filename, retain, database=False):
    """Encrypt and upload one backup, and delete what is past the number to keep. Returns the folder it went to."""
    remote, below = settings(store)['remote'], f"{SAFE.sub('-', server['name'])}/{service}"
    folder, sealed = f'{remote}/{below}', Path(str(local) + '.enc')
    backup_vault.seal(store, local, sealed)
    _rclone('copyto', str(sealed), f'{folder}/{filename}.enc')
    backup_vault.remember(store, f'{below}/{filename}.enc', server['id'], local, True)
    listed = [line.strip() for line in _rclone('lsf', '--files-only', folder, timeout=300).splitlines()]
    if database:
        listed = sorted((n for n in listed if DUMP_RE.fullmatch(n)), key=_age)
    else:
        listed = sorted(n for n in listed if FILE_RE.fullmatch(n) and n.startswith(service))
    # ATS names backups <service>_<YYYYmmdd_HHMMSS>..., so name order is age order, encrypted or not.
    for old in listed[:-retain] if retain else []:
        _rclone('deletefile', f'{folder}/{old}', timeout=300)
        backup_vault.forget(store, f'{below}/{old}')
    return folder


def _prune_uploads(store, server, service, retain, latest):
    """Keep the newest `retain` uploads this plan made on the server's own Drive. Backups uploaded by hand are never touched."""
    with store.db() as db:
        mine = {r['filename'] for r in db.execute("SELECT filename FROM backup_runs WHERE server_id=? AND service=? AND mode='server' AND state='done'",
                                                  (server['id'], service))} | {latest}
    listed = _call(server, 'GET', '/api/manage/backups?name=' + service, timeout=120).get('backups') or []
    uploads = sorted((b for b in listed if isinstance(b, dict) and b.get('location') == 'gdrive' and b.get('filename') in mine),
                     key=lambda b: b['filename'])                        # <service>_db_<YYYYmmdd_HHMMSS>...: name order is age order
    for old in uploads[:-retain]:
        _call(server, 'DELETE', '/api/manage/backups', {'id': old['id']}, timeout=300)


def backup_service(store, server, service, mode, retain):
    """One backup of one service. Returns the run record's message."""
    if mode == 'server':
        result = _make_backup(server, service, upload=True)
        message = 'Uploaded by the server'
        try:
            _prune_uploads(store, server, service, retain, result['filename'])
        except (BackupError, ValueError, KeyError, cluster_support.TransportError) as exc:
            message += f'; older uploads were not removed ({str(exc)[:200]})'
        return result.get('filename'), result.get('size_bytes'), message
    if not settings(store)['remote']:
        raise BackupError('The Monitor has no rclone remote set')
    result = _make_backup(server, service, upload=False)
    Path(STAGING).mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(prefix='backup-', dir=STAGING) as tmp:
        local = Path(tmp) / result['filename']
        size = _pull(server, result['filename'], local)
        folder = _upload(store, server, service, local, result['filename'], retain)
    return result['filename'], size, f'Uploaded to {folder}'


def backup_database(store, server, d, mode, retain):
    """One backup of one database that ATS manages. Same shape as backup_service."""
    made = _make_backup(server, d['name'], upload=mode == 'server', database=True)
    if not DUMP_RE.fullmatch(made['filename']):
        raise BackupError(f"{server['name']}: the backup finished with an unexpected file name")
    if mode == 'server':
        message = 'Uploaded by the server'
        try:
            listed = _call(server, 'GET', '/api/manage/databases/backups?name=' + d['name'], timeout=150).get('backups') or []
            uploads = sorted((b for b in listed if isinstance(b, dict) and b.get('location') == 'gdrive' and b.get('reason') == 'scheduled'
                              and DUMP_RE.fullmatch(str(b.get('filename')))), key=lambda b: _age(b['filename']))
            for old in uploads[:-retain]:
                _call(server, 'DELETE', '/api/manage/databases/backups', {'id': old['id']}, timeout=300)
        except (BackupError, ValueError, KeyError, cluster_support.TransportError) as exc:
            message += f'; older uploads were not removed ({str(exc)[:200]})'
        return made['filename'], made.get('size_bytes'), message
    if not settings(store)['remote']:
        raise BackupError('The Monitor has no rclone remote set')
    if isinstance(made.get('id'), bool) or not isinstance(made.get('id'), int):
        raise BackupError(f"{server['name']}: the backup finished without its number")
    Path(STAGING).mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(prefix='backup-', dir=STAGING) as tmp:
        local = Path(tmp) / made['filename']
        size = _pull(server, made['filename'], local, database_backup=made['id'])
        folder = _upload(store, server, 'databases/' + d['pg'], local, made['filename'], retain, database=True)
    return made['filename'], size, f'Uploaded to {folder}'


def run_plan(store, plan):
    """Back up what a plan covers. Never raises; every service gets a run record."""
    key = (plan['server_id'], plan['service'])
    if key in _active:
        return
    _active.add(key)
    errors = []
    try:
        try:
            server = store.server(plan['server_id'])
            try:
                databases, own = _data(server)
            except (BackupError, cluster_support.TransportError) as exc:         # the services are still backed up
                databases, own = [], {}
                errors.append(str(exc))
                _record(store, plan['server_id'], 'databases', plan['mode'], 'failed', message=str(exc))
            if plan['service'] == '*':
                services = [s['name'] for s in _services(server) if (s.get('database_mode') or 'local') != 'remote']
            else:
                services = [plan['service']]
                databases = [d for d in databases if any(isinstance(s, dict) and s.get('name') == plan['service'] for s in d.get('services') or [])]
            # A linked service with no files of its own is covered by its database. One with nothing at all is still asked for a
            # backup, so its failure shows instead of passing in silence.
            linked = {s.get('name') for d in databases for s in d.get('services') or [] if isinstance(s, dict)}
            services = [s for s in services if own.get(s, True) or s not in linked]
        except (BackupError, ValueError, cluster_support.TransportError) as exc:
            errors.append(str(exc))
            _record(store, plan['server_id'], plan['service'], plan['mode'], 'failed', message=str(exc))
            services = databases = []
        work = [(s, backup_service, s) for s in services] + [('databases/' + d['name'], backup_database, d) for d in databases]
        for service, back_up, item in work:
            try:
                filename, size, message = back_up(store, server, item, plan['mode'], plan['retain'])
                _record(store, server['id'], service, plan['mode'], 'done', filename, size, message)
            except (BackupError, ValueError, OSError, cluster_support.TransportError) as exc:
                errors.append(f'{service}: {exc}')
                _record(store, server['id'], service, plan['mode'], 'failed', message=str(exc))
        with store.db() as db:
            db.execute('UPDATE backup_plans SET last_run=?, last_error=?, next_run=? WHERE server_id=? AND service=?',
                       (time.time(), '; '.join(errors)[:500] or None, time.time() + plan['interval_hours'] * 3600, *key))
        if errors:
            try:
                import ats_notify
                ats_notify.send(ats_notify.load(store), 'Backup failed', '; '.join(errors)[:500], 'warn')
            except Exception:
                pass
    finally:
        _active.discard(key)


def due(store, now=None):
    now = now or time.time()
    return [p for p in plans(store) if p['enabled'] and p['next_run'] <= now]


async def worker(store=None, interval=60):
    """In the control service: run due plans, one at a time."""
    store = store or _store()
    if store is None:
        return
    await asyncio.to_thread(backup_vault.clear_up)
    while True:
        for plan in due(store):
            await asyncio.to_thread(run_plan, store, plan)
        for path in await asyncio.to_thread(backup_vault.check_due, store):
            await asyncio.to_thread(backup_vault.check, store, path)
        await asyncio.sleep(interval)


# ── API ─────────────────────────────────────────────────────────────────────
@bp.before_request
def _guard():
    if request.method != 'GET' and (request.headers.get('X-Requested-With') != 'ats-monitor' or not security.same_origin()):
        return jsonify(ok=False, error='missing X-Requested-With header', code='forbidden'), 403
    if request.content_length and request.content_length > 4096:
        return jsonify(ok=False, error='request body too large', code='validation'), 413
    if _store() is None:
        return jsonify(ok=False, error='Backups for all servers need the Monitor in control mode', code='unsupported'), 409


def _json(allowed):
    data = request.get_json(silent=True, force=True) if request.data else {}
    if not isinstance(data, dict) or set(data) - set(allowed):
        raise ValueError('Unknown field')
    return data


@bp.errorhandler(ValueError)
def _bad(error):
    return jsonify(ok=False, error=str(error), code='validation'), 400


@bp.get('')
def overview():
    store = _store()
    names = {s['id']: s['name'] for s in store.servers()}
    recent = [dict(r, server_name=names.get(r['server_id'])) for r in runs(store)]
    return jsonify(ok=True, data={'settings': settings(store), 'plans': plans(store), 'runs': recent, 'keys': backup_vault.about_keys(store),
                                  'checks': sorted(backup_vault.checks(store).values(), key=lambda c: c['folder']), 'returns': backup_vault.returns(store),
                                  'rclone_config': RCLONE_CONFIG, 'rclone_setup': RCLONE_SETUP, 'servers': [{'id': s['id'], 'name': s['name']} for s in store.servers() if s['paired']]})


@bp.put('/settings')
def put_settings():
    store = _store()
    value = set_remote(store, _json({'remote'}).get('remote'))
    security.record('central_backup_remote', value['remote'] or 'cleared')
    return jsonify(ok=True, data=value)


@bp.put('/plans')
def put_plan():
    d = _json({'server_id', 'service', 'mode', 'interval_hours', 'retain', 'enabled'})
    store = _store()
    rows = set_plan(store, d.get('server_id'), d.get('service') or '*', d.get('mode'), d.get('interval_hours'), d.get('retain'), d.get('enabled', True))
    security.record('central_backup_plan', '%s %s %s' % (store.server(d['server_id'])['name'], d.get('service') or '*', d.get('mode')))
    return jsonify(ok=True, data=rows)


@bp.delete('/plans')
def delete_plan():
    d = _json({'server_id', 'service'})
    return jsonify(ok=True, data=remove_plan(_store(), d.get('server_id'), d.get('service')))


@bp.post('/run')
def run_now():
    d = _json({'server_id', 'service'})
    store = _store()
    match = [p for p in plans(store) if p['server_id'] == d.get('server_id') and p['service'] == d.get('service')]
    if not match:
        raise ValueError('No such plan')
    threading.Thread(target=run_plan, args=(store, match[0]), daemon=True).start()
    return jsonify(ok=True, data={'started': True}), 202


@bp.errorhandler(BackupError)
def _no_luck(error):
    return jsonify(ok=False, error=str(error), code='failed'), 502


@bp.post('/keys')
def show_keys():
    """The recovery keys, to be kept somewhere else. Administrators only, like everything here; every look is written down."""
    _json(())
    found = backup_vault.show_keys(_store())
    security.record('backup_keys_shown', ', '.join(k['who'] for k in found if 'key' in k))
    return jsonify(ok=True, data={'keys': found})


@bp.post('/keys/saved')
def keys_saved():
    return jsonify(ok=True, data=backup_vault.keys_saved(_store(), _json({'keys'}).get('keys')))


@bp.post('/keys/add')
def add_key():
    d = _json({'key', 'server_id'})
    done = backup_vault.add_key(_store(), d.get('key'), d.get('server_id') or None)
    security.record('backup_key_added', str(done.get('id')))
    return jsonify(ok=True, data=done)


@bp.get('/uploads')
def list_uploads():
    return jsonify(ok=True, data={'uploads': backup_vault.uploads(_store())})


@bp.post('/uploads/return')
def return_upload():
    d = _json({'path', 'server_id'})
    store = _store()
    ident = backup_vault.give_back(store, d.get('path'), d.get('server_id'))
    security.record('backup_returned', f"{d['path']} to {store.server(d['server_id'])['name']}")
    return jsonify(ok=True, data={'id': ident}), 202
