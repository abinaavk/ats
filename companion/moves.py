"""Moving a site to another server, run from the Monitor (Settings > Move a site).

You choose a site and the server it should go to. The new server's ATS then does the whole move as one job (ats_move.py there and
docs/moving.md in ATS): it copies code, settings, files and databases while the site runs, stops it on the old server for the last
changes, checks its own copy and takes over. The job goes on when this Monitor or a browser is away. The Monitor
  offer     tells the old server which other server may ask it for which services, before anything else;
  pass on   carries the new server's questions to the old one (POST /agent/v1/move), for that move only and never to a browser: the
            answers hold the site's settings and data. They go through in memory and are not saved or logged here;
  follow    starts the job, looks how it goes, starts it again when it was cut off, and once the site runs on the new server moves
            what this Monitor keeps for it: its push address, its backup plan, and what people may do with it;
  end       deletes the old copy when a person asks for it and types the name. Until then "Move back" brings everything back,
            with what was saved since.

Control mode only, like load balancing (balance.py), whose way of talking to a server this uses.
"""
import asyncio
import contextlib
import json
import os
import re
import secrets
import sqlite3
import threading
import time

from flask import Blueprint, jsonify, request

import balance
import cluster_support
import manage_api
import security

bp = Blueprint('moves', __name__, url_prefix='/api/moves')
remote_bp = Blueprint('moves_remote', __name__, url_prefix='/api/manage/move')

MOVE_RE = re.compile(r'[0-9a-f]{16}')
SERVICE_RE = balance.SERVICE_RE
JOB_OPS = {'work': 'move.work', 'take': 'move.take', 'finish': 'move.finish', 'settle': 'move.settle', 'cancel': 'move.cancel', 'force': 'move.force'}
NOW_OPS = {'check': 'move.check', 'room': 'move.room.check', 'offer': 'move.offer', 'ask': 'move.ask', 'read': 'move.read', 'status': 'move.status'}
ACTS = ('release', 'resume', 'done')                       # questions that change something on the old server
QUESTIONS = ('state', 'describe', 'credentials', 'files', 'parts', 'blocks', 'digest', 'backups') + ACTS
LOOK = 4                      # seconds between looks at a move that is going on
RETRY = 60
TRIES = 5                     # times a move that was cut off is started again without a person
LOG_LINES = 60
MoveError = balance.BalanceError
ERRORS = (MoveError, ValueError, cluster_support.TransportError)
try:                          # with jobs (docs/jobs.md): a server that has not answered yet is no failure either
    from outbox import Unfinished
    LOST = (cluster_support.TransportError, Unfinished)
except ImportError:
    LOST = (cluster_support.TransportError,)
STEPS = (('start', 'Preparing'), ('services', 'Code and settings'), ('copy', 'Copying while the site runs'), ('last', 'Short stop: copying the last changes'), ('opening', 'Taking over'))
_busy, _busy_lock = set(), threading.Lock()


# ── on each server: the private adapter only ───────────────────────────────
@remote_bp.errorhandler(manage_api.ApiError)
def _remote_error(error):
    return manage_api._on_api_error(error)


@remote_bp.post('/<op>')
def remote_op(op):
    """One move.* operation of this server's ATS, for the Monitor's signed request only (see balance.remote_op): the answers hold data."""
    if os.environ.get('ATS_MONITOR_HEADLESS') != '1' or op not in {**JOB_OPS, **NOW_OPS}:
        return jsonify(ok=False, error='Not found', code='notfound'), 404
    args = manage_api._body()
    if op in JOB_OPS:
        names = args.get('names')
        name = manage_api._name(names[0] if isinstance(names, list) and names else args.pop('service', None))
        return manage_api._job_accepted(manage_api.start_job(JOB_OPS[op], name, args), JOB_OPS[op], name)
    return manage_api._sync(NOW_OPS[op], args, 170 if op in ('ask', 'read') else 55)


# ── storage ────────────────────────────────────────────────────────────────
def _store():
    store = balance._store()
    if store is not None:
        with store.db() as db:
            db.execute('CREATE TABLE IF NOT EXISTS service_moves(id TEXT PRIMARY KEY, data TEXT NOT NULL)')
    return store


def moves(store):
    with store.db() as db:
        return sorted((json.loads(r['data']) for r in db.execute('SELECT data FROM service_moves')), key=lambda m: -m['created'])


def move(store, ident):
    if isinstance(ident, str) and MOVE_RE.fullmatch(ident):
        with store.db() as db:
            row = db.execute('SELECT data FROM service_moves WHERE id=?', (ident,)).fetchone()
        if row:
            return json.loads(row['data'])
    raise ValueError('No such move')


@contextlib.contextmanager
def change(store, ident):
    with store.db() as db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT data FROM service_moves WHERE id=?', (ident,)).fetchone()
        if row is None:
            raise ValueError('No such move')
        value = json.loads(row['data'])
        yield value
        db.execute('UPDATE service_moves SET data=? WHERE id=?', (json.dumps(value), ident))


def put(store, ident, text=None, level='info', **values):
    with change(store, ident) as m:
        m.update(values)
        if text:
            m['log'] = (m.get('log') or [])[-(LOG_LINES - 1):] + [{'at': time.time(), 'text': str(text)[:600], 'level': level}]


def forget(store, ident):
    with store.db() as db:
        db.execute('DELETE FROM service_moves WHERE id=?', (ident,))


# ── talking to a server ─────────────────────────────────────────────────────
def _question(server, method, path, body, timeout):
    """balance._call for a question that changes nothing on the server."""
    reply = cluster_support.remote(server, {'kind': 'http', 'method': method, 'path': path, 'body': body}, timeout=timeout)
    data, status = reply.get('body'), reply.get('status')
    if not isinstance(data, dict) or status not in (200, 202) or data.get('ok') is False:
        message = data.get('error') if isinstance(data, dict) else None
        if message == 'Unsupported operation':
            message = 'its ATS cannot move sites yet. Update that server first (Overview > Update)'
        raise MoveError(f"{server['name']}: {message or f'HTTP {status}'}")
    return data.get('data') if isinstance(data.get('data'), dict) else {}


def _op(server, op, args, timeout=None):
    """One operation. A job op returns the job's id; the caller looks how it went."""
    try:
        # What only looks is asked as it is. What changes something goes the way of every change, which looks a lost answer up.
        call = _question if op in ('check', 'room', 'read', 'status') else balance._call
        data = call(server, 'POST', '/api/manage/move/' + op, args, timeout)
    except cluster_support.TransportError as error:
        if 'adapter failed' in str(error):
            raise MoveError(f"{server['name']}: its ATS cannot move sites yet. Update that server first (Overview > Update).") from None
        raise
    except MoveError as error:
        if 'load balancing yet' in str(error):
            raise MoveError(str(error).replace('does not know load balancing yet', 'cannot move sites yet')) from None
        raise
    return data


def _job(server, op, args):
    return balance._finish(server, _op(server, op, args))


def _status(server, ident):
    return next((x for x in _op(server, 'status', {}, 60).get('moves') or [] if x.get('id') == ident), None)


# ── the new server's questions ──────────────────────────────────────────────
def answer(store, caller, data):
    """What a server asks about a move it takes part in, given to the old server. Returns the reply for ats_agent.move_request."""
    ident, what, args = data.get('id'), data.get('what'), data.get('args')
    if what == 'copy.judge':
        import copies
        import copies_judge
        return copies_judge.answer(copies._store(), caller, data)
    if what == 'copy.who':
        import copies
        return copies.who(copies._store(), caller, data)
    try:
        m = move(store, ident)
    except ValueError:
        m = None
    if not m or m['to'] != caller['id'] or m['state'] in ('offering', 'cancelled'):
        return {'ok': True, 'result': {'ok': False, 'code': 'notfound', 'error': 'The Monitor does not know this move'}}
    if not isinstance(args, dict) or (what != 'work' and what not in QUESTIONS):
        return {'ok': True, 'result': {'ok': False, 'code': 'validation', 'error': 'Unknown question'}}
    old = store.server(m['from'])
    body = dict(args, id=ident, **{'from': caller['id']})
    timeout = data.get('timeout')
    timeout = min(max(timeout, 5), 170) if isinstance(timeout, int) and not isinstance(timeout, bool) else 60
    if what == 'work':
        op, body = 'work', dict(body, service=m['names'][0])
    else:
        op, body = 'ask' if what in ACTS else 'read', dict(body, what=what)
    try:
        reply = cluster_support.remote(old, {'kind': 'http', 'method': 'POST', 'path': '/api/manage/move/' + op, 'body': body}, timeout=timeout)
    except (cluster_support.TransportError, ValueError):
        return {'ok': True, 'result': {'unreachable': True}}
    value = reply.get('body') if isinstance(reply, dict) else None
    if not isinstance(value, dict):
        return {'ok': True, 'result': {'unreachable': True}}
    if reply.get('status') not in (200, 202) or value.get('ok') is False:
        return {'ok': True, 'result': {'ok': False, 'code': value.get('code') or 'failed', 'error': str(value.get('error') or f"HTTP {reply.get('status')}")[:900]}}
    return {'ok': True, 'result': {'ok': True, 'data': value.get('data')}}


# ── following a move ────────────────────────────────────────────────────────
def _follow_site(store, m, there, here):
    """What this Monitor keeps for a site goes with it: where pushes go, its backup plan, what people may do with it."""
    tables = {'routes': "UPDATE OR IGNORE routes SET server_id=? WHERE server_id=? AND service=?",
              'backup_plans': "UPDATE OR REPLACE backup_plans SET server_id=? WHERE server_id=? AND service=?"}
    with store.db() as db:
        db.execute('BEGIN IMMEDIATE')
        known = {r['name'] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        for table, statement in tables.items():
            if table in known:
                for name in m['names']:
                    db.execute(statement, (here, there, name))
    path = os.environ.get('ATS_SECURITY_DB') or os.path.join(os.path.dirname(os.path.abspath(__file__)), 'instance', 'security.sqlite3')
    if os.path.isfile(path):
        with contextlib.closing(sqlite3.connect(path, timeout=15)) as db, db:
            for kind, names in (('service', m['names']), ('database', m.get('databases') or [])):
                for name in names:
                    db.execute('UPDATE OR REPLACE grants SET server_id=? WHERE server_id=? AND kind=? AND name=?', (here, there, kind, name))
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='api_keys'").fetchone():
                return
            went = {('service', x) for x in m['names']} | {('database', x) for x in m.get('databases') or []}
            for ident, text in db.execute('SELECT id, scope FROM api_keys WHERE scope IS NOT NULL AND revoked_at IS NULL').fetchall():
                scope = json.loads(text)                        # a key that was limited to the site goes on reaching it, and nothing more
                new = [dict(x, server=here) if x['server'] == there and (x['kind'], x['name']) in went else x for x in scope]
                if new != scope:
                    db.execute('UPDATE api_keys SET scope=? WHERE id=?', (json.dumps([x for i, x in enumerate(new) if x not in new[:i]]), ident))


def _start(store, m, new):
    data = _op(new, 'take', {'id': m['id'], 'names': m['names'], 'from': {'id': m['from'], 'name': _names(store).get(m['from'], 'the old server')}, 'about': m['about']})
    put(store, m['id'], job=data.get('job_id'), started=time.time())


def _log_of(server, m):
    """The newest lines of the job on the new server, for the page."""
    if not m.get('job'):
        return None
    data = balance._call(server, 'GET', f"/api/manage/jobs/{m['job']}?since=0", timeout=60)
    lines = [str(x['m'])[:300] for x in data.get('lines') or [] if isinstance(x, dict) and x.get('t') == 'log' and x.get('m')]
    return {'status': data.get('status'), 'lines': lines[-8:], 'error': ((data.get('result') or {}).get('error') if isinstance(data.get('result'), dict) else None)}


def _moving(store, m):
    old, new = store.server(m['from']), store.server(m['to'])
    ident = m['id']
    if not m.get('offered'):
        _op(old, 'offer', {'id': ident, 'names': m['names'], 'to': {'id': new['id'], 'name': new['name']}}, 60)
        put(store, ident, offered=True)
        _start(store, move(store, ident), new)
        return
    seen, job = _status(new, ident), None
    with contextlib.suppress(MoveError):
        job = _log_of(new, m)
    put(store, ident, seen=seen, job_state=job, seen_at=time.time())
    if seen and seen['state'] == 'open' and seen.get('phase') == 'done':
        _follow_site(store, m, old['id'], new['id'])
        put(store, ident, f"{m['service']} runs on {new['name']} now. The copy on {old['name']} is switched off", state='moved', error=None, away=seen.get('away'),
            notes=seen.get('notes') or [], moved=time.time())
        for other in moves(store):                              # a move back: the move it undoes is history
            if other['id'] == m.get('undoes'):
                forget(store, other['id'])
        balance._alert(store, 'A site was moved', f"{m['service']} runs on {new['name']} now", 'recovered')
        return
    running = job and job['status'] in ('running', 'queued')
    if running:
        return
    if seen and seen['state'] in ('taking', 'trial') and not seen.get('stopped'):
        return
    if seen and seen['state'] in ('releasing', 'open'):
        return                                                  # its ATS goes on with this by itself, and says so on the page
    again = (seen or {}).get('again') or (seen or {}).get('stopped') or (seen is None and (not job or not job.get('error')))
    if again and (m.get('tries') or 0) < TRIES:
        put(store, ident, 'It was cut off. Starting it again', 'warn', tries=(m.get('tries') or 0) + 1)
        _start(store, m, new)
        return
    error = (seen or {}).get('error') or (job or {}).get('error') or 'It did not start on the new server'
    put(store, ident, error, 'warn', state='failed', error=error)
    balance._alert(store, 'A site was not moved', f"{m['service']} still runs on {old['name']}: {error}", 'warn')


def _finishing(store, m):
    old, new = store.server(m['from']), store.server(m['to'])
    if not m.get('deleted'):
        put(store, m['id'], f"Deleting the old copy on {old['name']}")
        _job(old, 'finish', {'id': m['id'], 'confirm': m['names'][0], 'service': m['names'][0]})
        put(store, m['id'], deleted=True)
    _job(new, 'settle', {'id': m['id'], 'service': m['names'][0]})
    forget(store, m['id'])


def _cancelling(store, m):
    new = store.server(m['to'])
    if _status(new, m['id']):
        _job(new, 'cancel', {'id': m['id'], 'service': m['names'][0]})
    _job(store.server(m['from']), 'cancel', {'id': m['id'], 'service': m['names'][0]})
    forget(store, m['id'])


def _forcing(store, m):
    _job(store.server(m['to']), 'force', {'id': m['id'], 'confirm': m['names'][0], 'service': m['names'][0]})
    put(store, m['id'], state='moving')


WORK = {'moving': _moving, 'deleting': _finishing, 'cancelling': _cancelling, 'forcing': _forcing}


def work(store, ident):
    """The next thing for one move. Never raises: what fails is written on the move, and what has to happen is tried again."""
    m = move(store, ident)
    try:
        WORK[m['state']](store, m)
        with contextlib.suppress(ValueError):
            put(store, ident, unseen=None, looked=time.time())
    except LOST as error:                                       # the work goes on without us
        put(store, ident, unseen=str(error)[:300], looked=time.time() + (LOOK if m['state'] == 'moving' else RETRY))
    except ERRORS as error:
        text = balance._error_text(error)
        if 'already running' in text:
            put(store, ident, looked=time.time() + 10)
        elif m['state'] == 'moving':
            put(store, ident, text, 'warn', state='failed', error=text)
        else:
            put(store, ident, text, 'warn', state={'deleting': 'moved', 'cancelling': 'failed', 'forcing': 'moving'}[m['state']], error=text, looked=time.time())
    except sqlite3.OperationalError as error:                  # the disk or another process kept the registry busy: nothing happened yet
        print('Moving a site:', error, flush=True)
    except Exception as error:
        print('Moving a site:', type(error).__name__, flush=True)
        put(store, ident, looked=time.time() + RETRY)


def work_once(store, ident):
    with _busy_lock:
        if ident in _busy:
            return
        _busy.add(ident)
    try:
        with contextlib.suppress(ValueError):
            work(store, ident)
    finally:
        with _busy_lock:
            _busy.discard(ident)


async def worker(store=None, interval=2):
    store = store or _store()
    if store is None:
        return
    running, beat = set(), 0
    while True:
        try:
            now = time.time()
            if now - beat > 30:
                store.kv_set('moves_worker', now)
                beat = now
            for m in moves(store):
                if m['state'] in WORK and m['id'] not in _busy and now - (m.get('looked') or 0) >= LOOK:
                    task = asyncio.create_task(asyncio.to_thread(work_once, store, m['id']))
                    running.add(task)
                    task.add_done_callback(running.discard)
        except Exception as error:
            print('Moving sites:', type(error).__name__, flush=True)
        await asyncio.sleep(interval)


# ── API for the browser ─────────────────────────────────────────────────────
@bp.before_request
def _guard():
    return balance._guard()


@bp.errorhandler(ValueError)
def _bad(error):
    return balance._bad(error)


@bp.errorhandler(MoveError)
@bp.errorhandler(cluster_support.TransportError)
def _failed(error):
    return balance._failed(error)


def _names(store):
    return balance._names(store)


def public(m, names):
    seen, job = m.get('seen') or {}, m.get('job_state') or {}
    order = [k for k, _ in STEPS]
    at = order.index(seen.get('phase')) if seen.get('phase') in order else len(order) if m['state'] in ('moved', 'deleting') else 0
    waiting = seen.get('state') == 'releasing'
    return {'id': m['id'], 'service': m['service'], 'names': m['names'], 'databases': m.get('databases') or [], 'domain': m.get('domain'), 'state': m['state'],
            'from': {'id': m['from'], 'name': names.get(m['from']) or 'Removed server'}, 'to': {'id': m['to'], 'name': names.get(m['to']) or 'Removed server'},
            'steps': [{'text': text, 'state': 'done' if i < at else 'now' if i == at and m['state'] == 'moving' else 'later'} for i, (_, text) in enumerate(STEPS)],
            'lines': job.get('lines') or [], 'error': m.get('error'), 'unseen': m.get('unseen'), 'notes': m.get('notes') or [], 'away': m.get('away'), 'created': m['created'],
            'waiting': waiting and m['state'] == 'moving' and time.time() - (m.get('started') or 0) > 120, 'log': (m.get('log') or [])[::-1][:12]}


@bp.get('')
def overview():
    store = _store()
    beat, listed = store.kv_get('moves_worker'), moves(store)
    undone = {m.get('undoes') for m in listed}
    return jsonify(ok=True, data={'moves': [public(m, _names(store)) for m in listed if m['id'] not in undone],
                                  'servers': [{'id': s['id'], 'name': s['name']} for s in store.servers() if s['paired'] and not s['local']],
                                  'working': isinstance(beat, (int, float)) and time.time() - beat < 180})


def no_line(store, server, purpose):
    """Why this server cannot ask the other one anything, or None. Its questions go over the connection it opens to this Monitor; a
    server added with an address and a pairing file answers this Monitor, but has no such connection until it joins."""
    import ats_cluster
    import public_url
    if ats_cluster.connected_by_agent(server, store):
        return None
    if not store.agent_seen(server['id'])[0]:
        return (f"{server['name']} was added by its address, and {purpose} also needs its own connection to this Monitor. In the ATS folder on {server['name']} run "
                f"`sudo python3 app.py server join --monitor {public_url.base()}` and restart its ATS. It needs no code and changes nothing else.")
    return f"{server['name']} is not connected to this Monitor right now. Check that its ATS is running."


def _look(store, old, new, service):
    """What a move would do and what stands in its way, asked of both servers. Changes nothing."""
    about = _op(old, 'check', {'name': service})
    problems = [f"{old['name']}: {p}" for p in about.get('problems') or []]
    problems += [f"{new['name']}: {p}" for p in _op(new, 'room', {'about': about}).get('problems') or []]
    problems += filter(None, [no_line(store, new, 'a move')])
    busy = {n for m in moves(store) if m['state'] not in ('moved',) for n in m['names'] if {m['from'], m['to']} & {old['id'], new['id']}}
    problems += [f'{n} is already being moved' for n in about['names'] if n in busy]
    return about, [str(p)[:500] for p in problems][:12]


def _servers(store, d):
    old, new = store.server(d.get('from')), store.server(d.get('to'))
    if old['id'] == new['id']:
        raise ValueError('Choose another server than the one it runs on')
    if any(s['local'] or not s['secret'] for s in (old, new)):
        raise ValueError('Choose servers that have joined this Monitor')
    return old, new


@bp.get('/check')
def check():
    store = _store()
    old, new = _servers(store, request.args)
    about, problems = _look(store, old, new, balance._service(request.args.get('service')))
    return jsonify(ok=True, data={'names': about['names'], 'databases': about.get('databases') or [], 'size': about.get('size'), 'notes': [str(n)[:500] for n in about.get('notes') or []],
                                  'problems': problems, 'domain': about.get('domain')})


def _create(store, old, new, service, undoes=None):
    about, problems = _look(store, old, new, service)
    if problems:
        raise ValueError(' '.join(problems))
    value = {'id': secrets.token_hex(8), 'service': service, 'names': about['names'], 'databases': about.get('databases') or [], 'domain': about.get('domain'), 'about': about,
             'from': old['id'], 'to': new['id'], 'created': time.time(), 'state': 'moving', 'log': [], 'undoes': undoes}
    with store.db() as db:
        db.execute('INSERT INTO service_moves(id,data) VALUES(?,?)', (value['id'], json.dumps(value)))
    security.record('move_started', f"{service}: {old['name']} → {new['name']}")
    return value


@bp.post('')
def create():
    d = balance._json({'service', 'from', 'to'})
    store = _store()
    old, new = _servers(store, d)
    return jsonify(ok=True, data=public(_create(store, old, new, balance._service(d.get('service'))), _names(store))), 202


@bp.post('/<ident>/action')
def action(ident):
    d = balance._json({'action', 'confirm'})
    store, act = _store(), d.get('action')
    m = move(store, ident)
    if any(x.get('undoes') == ident for x in moves(store)):
        raise ValueError(f"{m['service']} is being moved back")
    if act in ('delete', 'force') and d.get('confirm') != m['service']:
        raise ValueError(f"Type {m['service']} to confirm")
    if act == 'back':
        if m['state'] != 'moved':
            raise ValueError('Only a site that was moved can be moved back')
        value = _create(store, store.server(m['to']), store.server(m['from']), m['service'], ident)
        return jsonify(ok=True, data=public(value, _names(store))), 202
    wanted = {'delete': ('moved', 'deleting'), 'cancel': ('failed', 'cancelling'), 'retry': ('failed', 'moving'), 'force': ('moving', 'forcing')}
    if act not in wanted:
        raise ValueError('action must be retry, cancel, back, delete or force')
    before, after = wanted[act]
    with change(store, ident) as now:
        if act == 'retry' and now['state'] == 'moved' and now.get('notes'):
            before = 'moved'
        if now['state'] != before or (act == 'force' and (now.get('seen') or {}).get('state') != 'releasing'):
            raise ValueError('That is not possible right now. Reload the page')
        now.update(state=after, error=None, looked=0, tries=0, unseen=None)
        if act == 'retry':
            now.update(offered=False, notes=[])
    security.record('move_' + {'delete': 'old_copy_deleted', 'cancel': 'cancelled', 'retry': 'retried', 'force': 'forced'}[act], m['service'])
    return jsonify(ok=True, data=public(move(store, ident), _names(store)))
