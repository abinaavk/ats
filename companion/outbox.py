"""The Monitor's side of a job (docs/jobs.md): every change for a server is written down here before it is sent, under one id that a server
never carries out twice.

  forward()   a change asked for in the browser or through the API: sent now, or kept until its server is connected
  view()      how a job stands: from its server when that answers, else what is known here
  run()       the same for the Monitor's own work (load balancing, backups), which keeps its own plan and is not written down here
  work()      the background part: sends what waited, asks for results nobody was there to receive

In control mode only. A Monitor beside its ATS (the older way) has its jobs in the same place as the work.
"""
import contextlib
import json
import logging
import os
import re
import secrets
import threading
import time

import cluster_support
from cluster_support import TransportError

log = logging.getLogger('monitor.jobs')
JOB = re.compile(r'[0-9a-f]{16}')
JOB_PATH = re.compile(r'/api/manage/jobs(?:/([0-9a-f]{16})(/confirm)?)?')
DAY, HOUR = 86400, 3600
KEEP = 7 * DAY
ASK_AGAIN = 600                 # a job that waited longer than this and deletes or overwrites something needs another yes
COLLECT = 15                    # seconds a connected server has to fetch a job; it normally takes a fraction of one
ANSWER = 50                     # seconds the browser waits; a server answers within 45, with the id of the job if it takes longer
SENDING = 110                   # a request to a server never lasts longer: a job still "sending" then was cut off with this Monitor
OPEN = ('sending', 'waiting', 'confirm', 'running')
NOT_SENT = {'unavailable', 'dns', 'refused', 'tls'}                 # the request did not reach the server
REFUSED = {'auth', 'clock', 'disabled', 'blocked', 'route'}        # nor did it here, and waiting changes nothing
MAX_REPLY = 256 * 1024
MOMENTARY = re.compile(r'/(action|restart)$')                      # start, stop, restart: nobody wants it hours later
# Looks something up although it is a POST, some of them every few seconds: asked as before, never a job. Its answer can hold a site's data
# or a tunnel's secret, which a job would write to disk.
LOOKS = re.compile(r'/api/manage/(repo/inspect|tables/(list|rows)|backups/key|cloudflare/dns/check|cloudflare/accounts/check|cloudflare/accounts/[0-9a-f]+/refresh|'
                   r'balance/(check|credentials|status)|move/(check|room|status|read)|copy/(check|room|reach|status|auto))')
OVERWRITES = [(m, re.compile(p)) for m, p in (
    ('DELETE', r'.*'), ('POST', r'/api/manage/services/[^/]+/(redeploy|rollback|logs/clear)'), ('POST', r'/api/manage/backups/restore'),
    ('PUT', r'/api/manage/cloudflare/config'), ('POST', r'/api/manage/cloudflare/restore'), ('POST', r'/api/manage/databases/(db/[^/]+/(restore|secret|rewind)|revive)'),
    ('POST', r'/api/manage/cloudflare/sync'))]
SECRET_OPS = {'databases.create', 'databases.secret'}
_kick = threading.Event()
_ready, _busy = set(), set()


class Unfinished(ValueError):
    """The job may still be running on its server. Ask later with look()."""


def new_id():
    return secrets.token_hex(8)


def table(store):
    if store.path not in _ready:
        with store.db() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS outbox(id TEXT PRIMARY KEY, server_id TEXT NOT NULL, method TEXT NOT NULL, path TEXT NOT NULL,
                body TEXT, who TEXT NOT NULL, kind TEXT, name TEXT NOT NULL, op TEXT NOT NULL, state TEXT NOT NULL, created REAL NOT NULL, until REAL NOT NULL,
                changed REAL NOT NULL, asked REAL NOT NULL DEFAULT 0, yes INTEGER NOT NULL DEFAULT 0, arrived INTEGER NOT NULL DEFAULT 0, remote TEXT,
                status INTEGER, reply TEXT, note TEXT)''')
            db.execute('CREATE INDEX IF NOT EXISTS outbox_state ON outbox(state)')
        _ready.add(store.path)
    return store


def _get(store, job):
    with table(store).db() as db:
        row = db.execute('SELECT * FROM outbox WHERE id=?', (job,)).fetchone()
    return dict(row) if row else None


def _set(store, job, only=None, **values):
    """Change a job, only while it is in one of the states `only`. True if it was."""
    values = dict(values, changed=time.time())
    where = f" AND state IN ({','.join('?' * len(only))})" if only else ''
    with table(store).db() as db:
        return db.execute(f"UPDATE outbox SET {','.join(k + '=?' for k in values)} WHERE id=?{where}", (*values.values(), job, *(only or ()))).rowcount == 1


# ── what a request is about ─────────────────────────────────────────────────
OPS = [(m, re.compile(p), kind, op) for m, p, kind, op in (
    ('POST', r'/api/manage/services', 'service', 'services.deploy'),
    ('DELETE', r'/api/manage/services/([^/]+)', 'service', 'services.delete'),
    ('PATCH', r'/api/manage/services/([^/]+)', 'service', 'services.config.set'),
    ('POST', r'/api/manage/services/([^/]+)/redeploy', 'service', 'services.redeploy'),
    ('POST', r'/api/manage/services/([^/]+)/build', 'service', 'services.build'),
    ('PUT', r'/api/manage/services/([^/]+)/private', 'service', 'private.set'),
    ('POST', r'/api/manage/services/([^/]+)/tests', 'service', 'preview.create'),
    ('PATCH', r'/api/manage/services/([^/]+)/tests/[^/]+', 'service', 'preview.extend'),
    ('DELETE', r'/api/manage/services/([^/]+)/tests/[^/]+', 'service', 'preview.delete'),
    ('POST', r'/api/manage/services/([^/]+)/tests/[^/]+/update', 'service', 'preview.update'),
    ('POST', r'/api/manage/services/([^/]+)/background', 'service', 'background.save'),
    ('PATCH', r'/api/manage/services/([^/]+)/background/[^/]+', 'service', 'background.save'),
    ('DELETE', r'/api/manage/services/([^/]+)/background/[^/]+', 'service', 'background.delete'),
    ('POST', r'/api/manage/services/([^/]+)/background/[^/]+/action', 'service', 'background.action'),
    ('POST', r'/api/manage/services/([^/]+)/action', 'service', 'services.action'),
    ('POST', r'/api/manage/services/([^/]+)/rollback', 'service', 'deployments.rollback'),
    ('POST', r'/api/manage/services/([^/]+)/webhook/test', 'service', 'webhook.test'),
    ('POST', r'/api/manage/services/([^/]+)/webhook', 'service', 'webhook.set'),
    ('POST', r'/api/manage/services/([^/]+)/logs/clear', 'service', 'services.logs.clear'),
    ('PUT', r'/api/manage/services/([^/]+)/operations', 'service', 'operations.set'),
    ('POST', r'/api/manage/backups', 'service', 'backups.create'),
    ('POST', r'/api/manage/backups/restore', 'service', 'backups.restore'),
    ('POST', r'/api/manage/backups/verify', 'service', 'backups.verify'),
    ('POST', r'/api/manage/backups/fetch', 'service', 'backups.fetch'),
    ('PUT', r'/api/manage/backups/tests', None, 'backups.tests.set'),
    ('DELETE', r'/api/manage/backups', None, 'backups.delete'),
    ('POST', r'/api/manage/databases/setup', None, 'databases.setup'),
    ('POST', r'/api/manage/databases/engine', None, 'databases.engine'),
    ('PUT', r'/api/manage/databases/address', None, 'databases.host'),
    ('POST', r'/api/manage/databases/db', 'database', 'databases.create'),
    ('PATCH', r'/api/manage/databases/db/([^/]+)', 'database', 'databases.rename'),
    ('DELETE', r'/api/manage/databases/db/([^/]+)', 'database', 'databases.delete'),
    ('DELETE', r'/api/manage/databases/db/([^/]+)/links/[^/]+', 'database', 'databases.unlink'),
    ('POST', r'/api/manage/databases/db/([^/]+)/links', 'database', 'databases.link'),
    ('PUT', r'/api/manage/databases/db/([^/]+)/used-by', 'database', 'databases.used_by'),
    ('POST', r'/api/manage/databases/db/([^/]+)/(secret|backup|restore|rewind)', 'database', 'databases.{}'),
    ('PUT', r'/api/manage/databases/rewind', None, 'databases.rewind.set'),
    ('PUT', r'/api/manage/docker/space', None, 'docker.tidy.set'),
    ('PUT', r'/api/manage/soon', None, 'soon.set'),
    ('POST', r'/api/manage/store/apps', 'service', 'store.install'),
    ('POST', r'/api/manage/store/installed/([^/]+)/update', 'service', 'store.update'),
    ('PUT', r'/api/manage/store/installed/([^/]+)/folders', 'service', 'store.folders'),
    ('POST', r'/api/manage/linux/updates/(check|install|restart)', None, 'linux.updates.{}'),
    ('POST', r'/api/manage/docker/space/clear', None, 'docker.tidy'),
    ('PUT', r'/api/manage/databases/db/([^/]+)/(limits|public)', 'database', 'databases.{}'),
    ('POST', r'/api/manage/databases/backups/(test|fetch)', None, 'databases.backup.{}'),
    ('DELETE', r'/api/manage/databases/backups', None, 'databases.backup.delete'),
    ('POST', r'/api/manage/databases/revive', 'database', 'databases.revive'),
    ('PUT', r'/api/manage/databases/where/([^/]+)', 'service', 'databases.where.set'),
    ('POST', r'/api/manage/ats/update', None, 'ats.update.server'),
    ('POST', r'/api/manage/dependencies/install', None, 'system.install'),
    ('PUT', r'/api/manage/cloudflare/config', None, 'cloudflare.config.set'),
    ('POST', r'/api/manage/cloudflare/restore', None, 'cloudflare.config.restore'),
    ('POST', r'/api/manage/cloudflare/([a-z]+)', None, 'cloudflare.{}'),
    ('POST', r'/api/manage/tunnels', None, 'tunnels.create'),
    ('POST', r'/api/manage/tunnels/setup', None, 'tunnels.setup'),
    ('DELETE', r'/api/manage/tunnels/([^/]+)', None, 'tunnels.delete'),
    ('POST', r'/api/manage/tunnels/([^/]+)/move', None, 'tunnels.routes.move'),
    ('POST', r'/api/manage/tunnels/([^/]+)/([a-z]+)', None, 'tunnels.{}'),
    ('POST', r'/api/docker/images/pull', None, 'docker.pull'),
    ('DELETE', r'/api/manage/cloudflare/accounts/([^/]+)', None, 'cloudflare.account.remove'),
    ('PUT', r'/api/manage/settings', None, 'settings.set'),
    ('POST', r'/api/docker/containers', None, 'docker.run'),
    ('POST', r'/api/docker/containers/([^/]+)/([a-z]+)', None, 'docker.{}'),
    ('DELETE', r'/api/docker/containers/([^/]+)', None, 'docker.rm'),
    ('DELETE', r'/api/docker/images/([^/]+)', None, 'docker.rmi'),
    ('DELETE', r'/api/docker/volumes/([^/]+)', None, 'docker.volume'),
    ('DELETE', r'/api/docker/networks/([^/]+)', None, 'docker.network'))]


def about(method, path, body):
    """(kind, name, operation) of a request, as ATS names them: 'service', 'database', or None for the server itself."""
    path, body = path.split('?')[0], body if isinstance(body, dict) else {}
    for m, pattern, kind, op in OPS:
        found = pattern.fullmatch(path) if m == method else None
        if found:
            parts = found.groups()
            name = parts[0] if len(parts) > op.count('{}') else next((str(body[k]) for k in ('name', 'image', 'filename') if isinstance(body.get(k), str)), 'server')
            return kind, name[:80], op.format(parts[-1] if parts else '')
    parts = [x for x in path.split('/')[3:] if x]
    return None, (parts[-1] if len(parts) > 1 else 'server')[:80], '.'.join([x for x in path.split('/')[2:4]] + [method.lower()])


def overwrites(method, path):
    path = path.split('?')[0]
    return any(m == method and p.fullmatch(path) for m, p in OVERWRITES)


# ── talking to a server ─────────────────────────────────────────────────────
def knows_jobs(store, server):
    """Does its ATS take jobs with an id? Said by its agent, or seen in an earlier answer of one that is reached through its tunnel."""
    return bool(store.kv_get('jobs:' + server['id']))


def said(store, sid, jobs):
    """What a server says of itself each time it asks for work: an update, or an older adapter, can change it."""
    if bool(store.kv_get('jobs:' + sid)) != jobs:
        store.kv_set('jobs:' + sid, jobs)


def connected(store, server):
    import ats_cluster
    return bool(server['connected'] and server['secret'] and (server.get('domain') or ats_cluster.connected_by_agent(server, store)))


def _send(store, server, job, until, method, path, body, timeout=None, collect=None):
    reply = cluster_support.remote(server, {'kind': 'http', 'method': method, 'path': path, 'body': body, 'job': job, 'until': until}, timeout=timeout, **({'collect': collect} if collect else {}))
    if reply.get('job') == job:
        said(store, server['id'], True)
    return reply


def _read(server, path, timeout=30):
    quick = {'collect': min(COLLECT, 5)} if cluster_support.CONTROL else {}             # a page waits for this: no point in 30 s of silence
    return cluster_support.remote(server, {'kind': 'http', 'method': 'GET', 'path': path, 'body': None}, timeout=timeout, **quick)


def look(server, job, since=999999999, timeout=30):
    """What the server says of a job: {'state', 'result', 'steps', ...}, or None if it has no such job. TransportError when it cannot be asked."""
    reply = _read(server, f'/api/manage/jobs/{job}?since={int(since)}', timeout)
    body = reply.get('body') if isinstance(reply.get('body'), dict) else {}
    if reply.get('status') == 404:
        return None
    if reply.get('status') != 200 or not isinstance(body.get('data'), dict):
        raise TransportError(f"{server['name']}: {str(body.get('error') or reply.get('status'))[:200]}", 'failed')
    return dict(body['data'], state=body['data'].get('status'))


def _final(data):
    """A finished job as the answer its request would have had."""
    result = data.get('result') or {}
    if result.get('ok'):
        return {'status': 200, 'body': {'ok': True, 'data': result.get('data') or {}}}
    return {'status': 500, 'body': {'ok': False, 'code': result.get('code') or 'failed', 'error': str(result.get('error') or 'The job failed')}}


def call(server, method, path, body=None, timeout=None):
    """remote() for the Monitor's own work: a change is a job, so a lost answer is looked up instead of taken for a failure."""
    if method == 'GET' or LOOKS.fullmatch(path) or not cluster_support.CONTROL:
        return cluster_support.remote(server, {'kind': 'http', 'method': method, 'path': path, 'body': body}, timeout=timeout)
    return run(cluster_support.Store(), server, method, path, body, timeout=max(timeout or 0, 300))


def run(store, server, method, path, body=None, *, job=None, timeout=65, until=None):
    """A change on a server for the Monitor's own work: what cluster_support.remote answers. A lost answer is looked up, and the request is
    sent again only if it never arrived. Unfinished when that takes longer than `timeout`; call it again with the same `job`."""
    job, until, end = job or new_id(), until or time.time() + DAY, time.monotonic() + timeout
    pause, lost = 0.5, None
    while True:
        left = end - time.monotonic()
        if left <= 0:
            raise Unfinished(f"{server['name']} has not answered yet. The work may still be going on there.") from lost
        try:
            if lost is None:
                reply = _send(store, server, job, until, method, path, body, timeout=max(5, min(90, left)))
                if reply.get('status') != 202 or not ((reply.get('body') or {}).get('data') or {}).get('pending'):
                    return reply
                lost = True
            else:
                data = look(server, job, timeout=max(5, min(30, left)))
                if data is None:
                    lost = None
                    continue
                if data['state'] in ('done', 'failed'):
                    return _final(data)
        except TransportError as error:
            if lost is None and (error.code in NOT_SENT | REFUSED or not knows_jobs(store, server)):
                raise
            lost = error
        time.sleep(min(pause, max(0, end - time.monotonic())))
        pause = min(pause * 1.5, 5)


# ── changes asked for by people, keys and apps ──────────────────────────────
def _shown(row, server, **more):
    """A job nobody can say more about than what is written here, in the form ATS describes one."""
    state = row['state']
    if state == 'sending':                       # one that waited still does, until its server has taken it
        state = 'waiting' if row['note'] and not row['arrived'] else 'running'
    reply = json.loads(row['reply']) if row['reply'] else None
    result = None
    if state in ('done', 'failed', 'cancelled', 'expired'):
        ok = state == 'done'
        body = reply if isinstance(reply, dict) else {}
        data = body.get('data', {k: v for k, v in body.items() if k != 'ok'})
        result = {'ok': True, 'data': data} if ok else {'ok': False, 'code': body.get('code') or ('failed' if state == 'failed' else state), 'error': body.get('error') or row['note'] or 'The job failed'}
    return dict({'id': row['id'], 'job_id': row['id'], 'server_id': row['server_id'], 'op': row['op'], 'name': row['name'], 'status': state, 'started': _iso(row['created']),
                 'finished': _iso(row['changed']) if result else None, 'expires': _iso(row['until']) if state in ('waiting', 'confirm') else None, 'steps': [], 'result': result,
                 'connected': state != 'waiting' and connected_now(server), 'note': row['note']}, **more)


def connected_now(server):
    try:
        return connected(cluster_support.Store(), server)
    except Exception:
        return False


def _iso(at):
    return time.strftime('%Y-%m-%dT%H:%M:%S+00:00', time.gmtime(at))


def _pending(row, server, status=202):
    return {'status': status, 'pending': True, 'body': {'ok': True, 'data': dict(_shown(row, server), pending=True)}}


def _offline(server, row):
    return f"{server['name']} is not connected. This is done when it is back" + (', if you say yes again then.' if overwrites(row['method'], row['path']) else '.')


def forward(store, server, method, path, body, job, who, again=False, asked=None):
    """Send a change: {'status', 'body'} for whoever asked. `asked` is the request as it came in, which is what is kept: `body` can
    hold a GitHub token or settings the asker may not see. `again`: the background part sends a job that waited."""
    row = _get(store, job)
    if row and (row['server_id'], row['method'], row['path']) != (server['id'], method, path):
        return {'status': 409, 'body': {'ok': False, 'code': 'conflict', 'error': 'That job id belongs to another request.'}}
    if row and not again:
        return _repeat(row, server)
    now = time.time()
    if not row:
        kind, name, op = about(method, path, body)
        until = now + (HOUR if MOMENTARY.search(path.split('?')[0]) and (body or {}).get('action') not in ('update', 'rebuild', 'reinstall_deps') else DAY)
        with table(store).db() as db:
            new = db.execute('INSERT OR IGNORE INTO outbox(id,server_id,method,path,body,who,kind,name,op,state,created,until,changed) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
                             (job, server['id'], method, path, json.dumps(body if asked is None else asked), json.dumps(who), kind, name, op, 'sending', now, until, now)).rowcount
        row = _get(store, job)
        if not new:
            return _repeat(row, server)
        with store.db() as db:
            earlier = db.execute("SELECT 1 FROM outbox WHERE server_id=? AND id<>? AND (state='waiting' OR state='sending' AND note IS NOT NULL)", (server['id'], job)).fetchone()
        if earlier:        # or an older setting would be put back over this one
            _set(store, job, ('sending',), state='waiting', note='Changes asked for before this one are done first. It follows by itself.')
            _kick.set()
            return _pending(_get(store, job), server)
    try:
        reply = _send(store, server, job, row['until'], method, path, body, timeout=ANSWER, collect=COLLECT)
    except TransportError as error:
        return _not_answered(store, server, row, error)
    except Exception:
        _set(store, job, ('sending',), state='failed', body=None, note='It could not be sent.')
        raise
    return _answered(store, server, row, reply)


def _repeat(row, server):
    """The same request once more: how the first one stands."""
    if row['status'] and row['reply'] and row['state'] in ('done', 'failed'):
        return {'status': row['status'], 'body': json.loads(row['reply'])}
    return _pending(row, server)


def _answered(store, server, row, reply):
    status, body = reply.get('status'), reply.get('body') if isinstance(reply.get('body'), dict) else {}
    data = body.get('data') if isinstance(body.get('data'), dict) else {}
    if status == 202 and data.get('job_id'):
        _set(store, row['id'], ('sending',), state='running', arrived=1, body=None, note=None, op=str(data.get('op') or row['op'])[:80], name=str(data.get('name') or row['name'])[:80],
             remote=data['job_id'] if data['job_id'] != row['id'] else None)
        return reply
    ok = isinstance(status, int) and status < 400 and body.get('ok') is not False
    kept = {'ok': True, 'data': {'shown_once': True}} if ok and row['op'] in SECRET_OPS else body
    text = json.dumps(kept)
    _set(store, row['id'], ('sending',), state='done' if ok else 'failed', arrived=1, body=None, note=None, status=status,
         reply=text if len(text) <= MAX_REPLY else json.dumps({'ok': ok, 'data': {}}))
    return reply


def _not_answered(store, server, row, error):
    job = row['id']
    if error.code in REFUSED:
        _set(store, job, ('sending',), state='failed', body=None, note=str(error)[:300])
        raise error
    if error.code in NOT_SENT and not row['arrived']:
        note = _offline(server, row)
        _set(store, job, ('sending',), state='waiting', note=note)
        return _pending(_get(store, job), server)
    if knows_jobs(store, server):
        # It may have arrived. Its server knows, and is asked as soon as it answers again.
        if error.code in ('adapter', 'failed'):
            try:
                if look(server, job) is None:
                    raise error
            except TransportError:
                _set(store, job, ('sending',), state='failed', body=None, note=str(error)[:300])
                raise error from None
        _set(store, job, ('sending',), state='running', note=f"The connection to {server['name']} was lost. The work goes on there, and its result is fetched when it is back.")
        return _pending(_get(store, job), server)
    _set(store, job, ('sending',), state='failed', body=None, note=str(error)[:300])
    raise error


def _settle(store, row, data):
    """Keep the end of a job, so that it can be read while its server is away."""
    final = _final(data)
    if data.get('state') == 'done' and row['op'] in SECRET_OPS:
        final['body']['data'] = {'shown_once': True}
    text = json.dumps(final['body'])
    _set(store, row['id'], ('running', 'sending'), state=data['state'], arrived=1, body=None, note=None, status=final['status'],
         reply=text if len(text) <= MAX_REPLY else json.dumps({'ok': data['state'] == 'done', 'data': {}}))


def _missing(store, row, server):
    """The server is there and has no such job: it never arrived, or it was forgotten long after its end."""
    if row['arrived'] or not row['body'] or row['remote']:
        _set(store, row['id'], ('running',), state='failed', body=None, note=f"{server['name']} no longer has this job, so its result is not known.")
    elif time.time() > row['until']:
        _set(store, row['id'], ('running',), state='expired', body=None, note='It never reached the server, and it was asked for too long ago to do it now.')
    else:
        _set(store, row['id'], ('running',), state='waiting', note='It did not reach the server the first time, so it is sent again.')
        _kick.set()


def view(store, server, job, since=0):
    """How a job stands, for the page: ATS's own description plus 'connected', or None for a job this Monitor did not write down."""
    row = _get(store, job)
    if not row or row['server_id'] != server['id']:
        return None
    if row['state'] in ('waiting', 'confirm', 'cancelled', 'expired', 'sending'):
        return dict(_shown(row, server), lines=[], next=since)
    if connected(store, server) and (row['arrived'] or row['state'] == 'running'):
        try:
            data = look(server, row['remote'] or job, since)
            if data:
                if row['state'] == 'running':
                    if data['state'] in ('done', 'failed'):
                        _settle(store, row, data)
                    elif not row['arrived']:
                        _set(store, job, ('running',), arrived=1, body=None, note=None)
                return dict({k: v for k, v in data.items() if k != 'state'}, id=job, connected=True)
            if row['state'] == 'running':
                _missing(store, row, server)
                row = _get(store, job)
        except TransportError:
            pass
    shown = dict(_shown(row, server), lines=[], next=since)
    if row['state'] == 'running':
        shown.update(connected=False, note=row['note'] or f"{server['name']} is not connected. The work goes on there, and its result is fetched when it is back.")
    return shown


def rows(store, server_id, limit=30):
    with table(store).db() as db:
        return [dict(r) for r in db.execute('SELECT * FROM outbox WHERE server_id=? ORDER BY created DESC LIMIT ?', (server_id, limit))]


def listing(store, server):
    """The server's own list of jobs with what only this Monitor knows; just the latter while the server is away."""
    mine = {r['id']: r for r in rows(store, server['id'])}
    theirs, asked = [], False
    if connected(store, server):
        try:
            reply = _read(server, '/api/manage/jobs')
            theirs, asked = ((reply.get('body') or {}).get('data') or {}).get('jobs') or [], reply.get('status') == 200
        except TransportError:
            pass
    seen = {j.get('id') for j in theirs} | {r['id'] for r in mine.values() if r['remote'] in {j.get('id') for j in theirs}}
    keep = ('id', 'server_id', 'op', 'name', 'status', 'started', 'finished', 'connected', 'note')
    extra = [{k: v for k, v in _shown(r, server).items() if k in keep} for r in mine.values() if r['id'] not in seen and not (asked and r['arrived'] and r['state'] == 'running') and (r['state'] in OPEN or r['state'] in ('cancelled', 'expired'))]
    return {'jobs': sorted(theirs + extra, key=lambda j: j.get('started') or '', reverse=True)[:40], 'connected': asked}


def asked_by(job):
    """The account that asked for a job, or None: only it, or an administrator, may take it back or say yes to it again."""
    if not cluster_support.CONTROL:
        return None
    row = _get(cluster_support.Store(), job)
    return json.loads(row['who'])['account'] if row else None


def cancel(store, server, job):
    row = _get(store, job)
    if row and _set(store, job, ('waiting', 'confirm'), state='cancelled', body=None, note='Cancelled before it was sent. Nothing was changed.'):
        return {'status': 200, 'body': {'ok': True, 'data': {'cancelled': True}}}
    if row and row['state'] not in ('running', 'sending'):
        return {'status': 409, 'body': {'ok': False, 'code': 'conflict', 'error': 'It is over already.'}}
    return cluster_support.remote(server, {'kind': 'http', 'method': 'DELETE', 'path': '/api/manage/jobs/' + (row and row['remote'] or job), 'body': None})


def confirm(store, job):
    if _set(store, job, ('confirm',), state='waiting', yes=1, note=None):
        _kick.set()
        return {'status': 200, 'body': {'ok': True, 'data': {'confirmed': True}}}
    return {'status': 409, 'body': {'ok': False, 'code': 'conflict', 'error': 'It does not wait for a yes.'}}


def handle(store, server, method, path, body, original=None):
    """A request of the page or the API for a joined server: its answer, or None for an ordinary read, which has nothing to do with jobs."""
    from flask import g, request
    found = JOB_PATH.fullmatch(request.path)
    if found:
        job, yes = found.groups()
        if method == 'GET' and not job:
            return {'status': 200, 'body': {'ok': True, 'data': listing(store, server)}}
        if method == 'GET':
            since = request.args.get('since', '0')
            data = view(store, server, job, int(since) if since.isdigit() and len(since) < 10 else 0)
            return {'status': 200, 'body': {'ok': True, 'data': data}} if data else None
        if method == 'DELETE' and job:
            return cancel(store, server, job)
        if method == 'POST' and yes:
            return confirm(store, job)
        return None
    if method == 'GET' or LOOKS.fullmatch(request.path):
        return None
    asked = request.headers.get('X-ATS-Job') or new_id()
    if not JOB.fullmatch(asked):
        return {'status': 400, 'body': {'ok': False, 'code': 'validation', 'error': 'X-ATS-Job must be 16 hex characters'}}
    who = {'account': g.account['id'], 'key': g.who.key['id'] if g.who.key else None, 'via': g.who.via}
    reply = forward(store, server, method, path, body, asked, who, request.environ.get('ats.job') == asked, original)
    g.pending = reply.get('pending', False)
    return reply


# ── the background part ─────────────────────────────────────────────────────
def _who(db, saved):
    """The person, key or app a job is for, with what they may do now; None if they are gone, turned off or ended."""
    import access
    import accounts
    import api_keys
    account = accounts.active(db, saved['account'])
    if not account or not saved.get('key'):
        return access.Who(account, via=saved.get('via') or 'web') if account else None
    key = api_keys.find(db, saved['key'])
    return access.Who(account, via=saved.get('via') or 'api', key=key) if key and api_keys.enabled(db) and api_keys.usable(db, key) else None


def redeliver(app, store, row):
    """Make the request of a job that waited once more, as the one who asked for it, through every check there is."""
    import security
    from werkzeug.test import EnvironBuilder
    if not _set(store, row['id'], ('waiting',), state='sending'):
        return
    with app.app_context(), security.database() as db:
        who = _who(db, json.loads(row['who']))
    if not who:
        _set(store, row['id'], ('sending',), state='failed', body=None, note='The account or key that asked for this may no longer be used, so it was not done.')
        return
    body = json.loads(row['body']) if row['body'] else None
    builder = EnvironBuilder(path=row['path'], method=row['method'], json=body, base_url=os.environ.get('MONITOR_PUBLIC_URL', '').strip().rstrip('/') or 'https://monitor.invalid',
                             headers={'X-Requested-With': 'ats-monitor', 'X-ATS-Target': row['server_id'], 'X-ATS-Job': row['id'], 'User-Agent': 'ATS Monitor (a job that waited)'})
    try:
        environ = builder.get_environ()
    finally:
        builder.close()
    environ.update({'ats.principal': who, 'ats.job': row['id'], 'REMOTE_ADDR': '127.0.0.1'})
    with app.app_context(), app.request_context(environ):
        try:
            response = app.full_dispatch_request()
        except Exception as error:
            response = app.make_response(app.handle_exception(error))
        answer = response.get_json(silent=True) or {}
    # Refused before it got as far as forward(): not allowed any more, or the server was taken off the list.
    _set(store, row['id'], ('sending',), state='failed', body=None, note=('Not done: ' + str(answer.get('error') or f'HTTP {response.status_code}'))[:300])


def step(app, store):
    """One round. Returns the seconds until the next one."""
    now = time.time()
    with table(store).db() as db:
        db.execute("UPDATE outbox SET state='expired',body=NULL,changed=?,note='It waited too long, so it was not done.' WHERE state IN ('waiting','confirm') AND until<?", (now, now))
        db.execute("UPDATE outbox SET state='running',changed=? WHERE state='sending' AND changed<?", (now, now - SENDING))
        db.execute("DELETE FROM outbox WHERE state NOT IN ('sending','waiting','confirm','running') AND changed<?", (now - KEEP,))
        open_ = [dict(r) for r in db.execute("SELECT * FROM outbox WHERE state IN ('waiting','running') ORDER BY created")]
    for sid in {row['server_id'] for row in open_} - _busy:
        try:
            server = store.server(sid)
        except ValueError:
            server = None
        mine = [row for row in open_ if row['server_id'] == sid]
        if not server:
            for row in mine:
                _set(store, row['id'], ('waiting', 'running'), state='failed', body=None, note='Its server is no longer in this Monitor.')
        elif connected(store, server):
            _busy.add(sid)                       # each server on its own: a slow one does not keep the others waiting
            threading.Thread(target=_look_after, args=(app, store, server, mine), daemon=True).start()
    return 3 if open_ else 10


def _look_after(app, store, server, open_):
    """The open jobs of one connected server, in the order they were asked for."""
    held = False
    try:
        for row in open_:
            now = time.time()
            if row['state'] == 'waiting':
                if held:                         # one that came before could not be sent: keep the order
                    continue
                if now - row['created'] > ASK_AGAIN and not row['yes'] and overwrites(row['method'], row['path']):
                    _set(store, row['id'], ('waiting',), state='confirm', note=f"{server['name']} is back. This waited since {_iso(row['created'])[11:16]} UTC and deletes or overwrites something. Do it now?")
                    continue
                redeliver(app, store, row)
                held = (_get(store, row['id']) or {}).get('state') == 'waiting'
            elif now - max(row['asked'], row['changed']) > 15:
                _set_asked(store, row['id'], now)
                try:
                    data = look(server, row['remote'] or row['id'])
                except TransportError:
                    continue
                if data is None:
                    _missing(store, row, server)
                elif data['state'] in ('done', 'failed'):
                    _settle(store, row, data)
                elif not row['arrived']:
                    _set(store, row['id'], ('running',), arrived=1, body=None)
    except Exception:
        log.exception('Looking after the jobs of a server failed')
    finally:
        _busy.discard(server['id'])


def _set_asked(store, job, now):
    with store.db() as db:
        db.execute('UPDATE outbox SET asked=? WHERE id=?', (now, job))


def work(app, stop=None):
    """Runs in the web process (gunicorn.conf.py), because a job that waited goes through the same checks as a request."""
    store = cluster_support.Store()
    with contextlib.suppress(Exception), table(store).db() as db:            # sent by this Monitor's last run, which did not hear the answer
        db.execute("UPDATE outbox SET state='running' WHERE state='sending'")
    while not (stop and stop.is_set()):
        pause = 10
        try:
            if (store.node() or {}).get('role') == 'monitor':
                pause = step(app, store)
        except Exception:
            log.exception('Looking after the jobs failed')
        _kick.wait(pause)
        _kick.clear()
