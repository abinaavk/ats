"""Live copies of sites on a second server, run from the Monitor (Settings > Load balancing).

A site with its databases runs on one server, the primary. A second server, the secondary, follows it: each write to a PostgreSQL
database made by ATS at once, files and SQLite every minute. The two servers do that between themselves, over an encrypted line of
their own (ats_copies.py there and docs/live-copies.md in ATS), so it goes on while this Monitor is away. The Monitor
  introduces  the two servers to each other: each gets the other's certificate and addresses, and a tunnel address when they
              cannot reach each other directly;
  starts      the copy, changes places when a person asks for it, and lets the secondary take over when a person says that the
              primary is gone;
  remembers   who is primary, with a number that only goes up. A server that was away asks for it (copy.who) before it runs anything.
              Before a takeover this is written down first;
  watches     both, and tells when a copy is not in step.

Control mode only. Talks to servers like moves.py.
"""
import asyncio
import contextlib
import json
import os
import re
import secrets
import threading
import time

from flask import Blueprint, jsonify, request

import balance
import cluster_support
import manage_api
import moves
import security

bp = Blueprint('copies', __name__, url_prefix='/api/copies')
remote_bp = Blueprint('copies_remote', __name__, url_prefix='/api/manage/copy')

JOB_OPS = {'host': 'copy.host', 'create': 'copy.create', 'switch': 'copy.switch', 'takeover': 'copy.takeover', 'stop': 'copy.stop', 'alone': 'copy.alone', 'aside': 'copy.aside.delete'}
NOW_OPS = {'check': 'copy.check', 'room': 'copy.room.check', 'link': 'copy.link', 'peer': 'copy.peer', 'reach': 'copy.reach.check', 'offer': 'copy.offer', 'mode': 'copy.mode', 'status': 'copy.status'}
LOOKS = ('check', 'room', 'reach', 'status')
LOOK = 8                      # seconds between looks at a set
BEHIND = 180                  # seconds out of step before somebody is told
CopyError, ERRORS, LOST = moves.MoveError, moves.ERRORS, moves.LOST
_busy, _busy_lock = set(), threading.Lock()


# ── on each server: the private adapter only ───────────────────────────────
@remote_bp.errorhandler(manage_api.ApiError)
def _remote_error(error):
    return manage_api._on_api_error(error)


@remote_bp.post('/<op>')
def remote_op(op):
    """One copy.* operation of this server's ATS, for the Monitor's signed request only (see balance.remote_op)."""
    if os.environ.get('ATS_MONITOR_HEADLESS') != '1' or op not in {**JOB_OPS, **NOW_OPS}:
        return jsonify(ok=False, error='Not found', code='notfound'), 404
    args = manage_api._body()
    if op in JOB_OPS:
        name = manage_api._name(args.pop('service', None))
        return manage_api._job_accepted(manage_api.start_job(JOB_OPS[op], name, args), JOB_OPS[op], name)
    return manage_api._sync(NOW_OPS[op], args, 150 if op == 'reach' else 55)


# ── storage ────────────────────────────────────────────────────────────────
def _store():
    store = balance._store()
    if store is not None:
        with store.db() as db:
            db.execute('CREATE TABLE IF NOT EXISTS service_copies(id TEXT PRIMARY KEY, data TEXT NOT NULL)')
    return store


def sets(store):
    with store.db() as db:
        return sorted((json.loads(r['data']) for r in db.execute('SELECT data FROM service_copies')), key=lambda s: s['service'])


def find(store, ident):
    if isinstance(ident, str) and moves.MOVE_RE.fullmatch(ident):
        with store.db() as db:
            row = db.execute('SELECT data FROM service_copies WHERE id=?', (ident,)).fetchone()
        if row:
            return json.loads(row['data'])
    raise ValueError('No such live copy')


@contextlib.contextmanager
def change(store, ident):
    with store.db() as db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT data FROM service_copies WHERE id=?', (ident,)).fetchone()
        if row is None:
            raise ValueError('No such live copy')
        value = json.loads(row['data'])
        yield value
        db.execute('UPDATE service_copies SET data=? WHERE id=?', (json.dumps(value), ident))


def put(store, ident, text=None, level='info', **values):
    with change(store, ident) as s:
        s.update(values)
        if text:
            s['log'] = (s.get('log') or [])[-59:] + [{'at': time.time(), 'text': str(text)[:600], 'level': level}]


def forget(store, ident):
    with store.db() as db:
        db.execute('DELETE FROM service_copies WHERE id=?', (ident,))


def who(store, caller, data):
    """A server of the set asks who is primary. Said before it runs anything after having been away."""
    try:
        s = find(store, data.get('id'))
    except ValueError:
        s = None
    if not s or caller['id'] not in (s['primary'], s['secondary']):
        return {'ok': True, 'result': {'ok': False, 'code': 'notfound', 'error': 'The Monitor does not know this live copy'}}
    return {'ok': True, 'result': {'ok': True, 'data': {'primary': s['primary'], 'epoch': s['epoch']}}}


# ── talking to a server ─────────────────────────────────────────────────────
def _op(server, op, args, timeout=None):
    try:
        call = moves._question if op in LOOKS else balance._call
        return call(server, 'POST', '/api/manage/copy/' + op, args, timeout)
    except cluster_support.TransportError as error:
        if 'adapter failed' in str(error):
            raise CopyError(f"{server['name']}: its ATS cannot keep live copies yet. Update that server first (Overview > Update).") from None
        raise
    except CopyError as error:
        for old in ('does not know load balancing yet', 'cannot move sites yet'):
            if old in str(error):
                raise CopyError(str(error).replace(old, 'cannot keep live copies yet')) from None
        raise


def _job(server, op, s, **args):
    return balance._finish(server, _op(server, op, dict(args, id=s['id'], service=s['service'])))


def _seen(server, ident):
    return next((x for x in _op(server, 'status', {}, 40).get('sets') or [] if x.get('id') == ident), None)


# ── setting one up ──────────────────────────────────────────────────────────
def _introduce(store, s, one, two):
    """Each server learns how to reach the other and how to recognize it. Directly when they are near each other; otherwise the one
    that cannot be reached gets an address through a tunnel of its own."""
    told = {x['id']: _op(x, 'link', {}, 55) for x in (one, two)}

    def tell(to, about):
        given = told[about['id']]
        _op(to, 'peer', {'peer': {'id': about['id'], 'name': about['name']}, 'cert': given['cert'], 'addresses': given.get('addresses') or [], 'host': given.get('host')}, 55)
    tell(one, two)
    tell(two, one)
    ways = {}
    for near, far in ((two, one), (one, two)):
        found = _op(near, 'reach', {'peer': far['id']}, 150)
        if not found.get('ok') and not told[far['id']].get('host'):
            put(store, s['id'], f"{near['name']} cannot reach {far['name']} directly. Making an address for it through a Cloudflare tunnel of its own")
            told[far['id']]['host'] = _job(far, 'host', s).get('host')
            tell(near, far)
            for _ in range(6):                                # a new name takes a moment to be known everywhere
                found = _op(near, 'reach', {'peer': far['id']}, 150)
                if found.get('ok'):
                    break
                time.sleep(5)
        if not found.get('ok'):
            raise CopyError(f"{near['name']} cannot reach {far['name']}: {str(found.get('error') or 'no answer')[:200]}")
        ways[near['id']] = {'way': found.get('way'), 'ms': found.get('ms')}
    put(store, s['id'], ways=ways)


def _making(store, s):
    first, second = store.server(s['primary']), store.server(s['secondary'])
    ident = s['id']
    if not s.get('introduced'):
        put(store, ident, f"Connecting {first['name']} and {second['name']}")
        _introduce(store, s, first, second)
        put(store, ident, introduced=True)
    if not s.get('offered'):
        _op(first, 'offer', {'id': ident, 'names': s['names'], 'to': {'id': second['id'], 'name': second['name']}, 'mode': s['mode']}, 55)
        put(store, ident, offered=True)
    if not s.get('job'):
        data = _op(second, 'create', {'id': ident, 'service': s['service'], 'names': s['names'], 'from': {'id': first['id'], 'name': first['name']}, 'mode': s['mode'], 'about': s['about']})
        put(store, ident, f"Copying to {second['name']}", job=data.get('job_id'), started=time.time())
        return
    job = moves._log_of(second, s)
    put(store, ident, job_state=job)
    if job['status'] in ('running', 'queued'):
        return
    seen = _seen(second, ident)
    if seen and seen['state'] == 'on':
        put(store, ident, f"{second['name']} has a live copy now", state='on', error=None, made=time.time(), looked=0)
        balance._alert(store, 'A site has a live copy', f"{s['service']} on {first['name']} is now copied to {second['name']} as it changes", 'recovered')
        return
    if (job.get('error') or '').startswith('ats process ended') and (s.get('tries') or 0) < moves.TRIES:
        put(store, ident, 'It was cut off. Going on with it', 'warn', tries=(s.get('tries') or 0) + 1, job=None)
        return
    raise CopyError(job.get('error') or (seen or {}).get('error') or 'The copy could not be made')


# ── looking after one ───────────────────────────────────────────────────────
def _watching(store, s):
    """See how both are. Their word on who is primary counts when its number is higher: they change places between themselves."""
    seen, now = dict(s.get('seen') or {}), time.time()
    for sid in (s['primary'], s['secondary']):
        try:
            found = _seen(store.server(sid), s['id'])
            seen[sid] = {'at': now, 'set': found}
        except ERRORS as error:
            seen[sid] = dict(seen.get(sid) or {}, error=balance._error_text(error)[:300])
    with change(store, s['id']) as x:
        before = x['primary']
        for sid, value in seen.items():
            found = value.get('set')
            if found and value.get('at') == now and found['role'] == 'primary' and found['epoch'] > x['epoch'] and sid in (x['primary'], x['secondary']):
                x.update(primary=sid, secondary=x['secondary'] if sid == x['primary'] else x['primary'], epoch=found['epoch'])
        x.update(seen=seen)
        moved = x['primary'] != before
        s = dict(x)
    if moved:
        _follow(store, s, before)
    _tell(store, s, now)


def _follow(store, s, before):
    """What this Monitor keeps for the site is the new primary's now."""
    moves._follow_site(store, {'names': s['names'], 'databases': s.get('databases') or []}, before, s['primary'])
    names = moves._names(store)
    put(store, s['id'], f"{names.get(s['primary'])} is the primary now")
    balance._alert(store, 'A site changed servers', f"{s['service']} runs on {names.get(s['primary'])} now", 'recovered')


def condition(s, now=None):
    """(state, words) of a set that is on, from what was seen last. States: ok, busy, warn, down."""
    now = now or time.time()
    first, second = ((s.get('seen') or {}).get(s[k]) or {} for k in ('primary', 'secondary'))
    one, two = first.get('set') or {}, second.get('set') or {}
    if first.get('error') or not one:
        return 'down', 'The primary does not answer the Monitor'
    if one.get('waiting'):
        return 'down', 'The primary waits until it knows that the other server did not take over'
    if one.get('role') != 'primary':
        return 'busy', 'The two servers are changing places'
    if second.get('error') or not two:
        return 'warn', 'The second server does not answer the Monitor'
    if two.get('reseed'):
        return 'busy', 'The database is being copied anew'
    if two.get('error'):
        return 'warn', two['error']
    if one.get('port') and not one.get('in_step'):
        return 'busy', 'The copy is catching up'
    if now - (two.get('files_at') or 0) > 900:
        return 'warn', 'The files were not copied for a while'
    return 'ok', 'In step'


def _tell(store, s, now):
    state, words = condition(s, now)
    names = moves._names(store)
    if state == 'ok':
        if s.get('told'):
            put(store, s['id'], 'In step again', told=None, trouble=None)
            balance._alert(store, 'A live copy is in step again', f"{s['service']}: {names.get(s['secondary'])} has everything {names.get(s['primary'])} has", 'recovered')
        elif s.get('trouble'):
            put(store, s['id'], trouble=None)
        return
    since = (s.get('trouble') or {}).get('since') or now
    if not s.get('trouble'):
        put(store, s['id'], trouble={'since': now})
    if now - since > (BEHIND if state != 'down' else 30) and not s.get('told'):
        put(store, s['id'], words, 'warn', told=now)
        balance._alert(store, 'A live copy needs a look', f"{s['service']}: {words}", 'error' if state == 'down' else 'warn')


# ── what a person asked for ─────────────────────────────────────────────────
def _switching(store, s):
    first, second = store.server(s['primary']), store.server(s['secondary'])
    if not s.get('move'):
        put(store, s['id'], f"Making {second['name']} the primary", move=secrets.token_hex(8))
        s = find(store, s['id'])
    try:
        done = _job(second, 'switch', s, move=s['move'])
    finally:
        with contextlib.suppress(ValueError, *ERRORS):
            _watching(store, find(store, s['id']))
    put(store, s['id'], f"{second['name']} took over from {first['name']}", state='on', move=None, error=None, away=done.get('away'))


def _taking(store, s):
    """The primary is gone, a person says. The record first: the old primary asks for it before it runs anything again."""
    second = store.server(s['secondary'])
    epoch = s.get('taking') or max([s['epoch']] + [((v.get('set') or {}).get('epoch') or 0) for v in (s.get('seen') or {}).values()]) + 1
    before = s['primary']
    with change(store, s['id']) as x:
        x.update(taking=epoch, primary=s['secondary'], secondary=before, epoch=epoch)
    try:
        _job(second, 'takeover', s, confirm=s['service'])
    except CopyError:                                          # it said no: everything is as before
        with change(store, s['id']) as x:
            x.update(primary=before, secondary=second['id'], epoch=s['epoch'], taking=None)
        raise
    put(store, s['id'], state='on', taking=None, error=None)
    _follow(store, find(store, s['id']), before)


def _stopping(store, s):
    first, second = store.server(s['primary']), store.server(s['secondary'])
    if not s.get('gone'):
        try:
            _job(second, 'stop', s)
            put(store, s['id'], gone=True)
        except LOST:
            if not s.get('without'):
                raise CopyError(f"{second['name']} does not answer, so its copy cannot be deleted. Wait until it is back, or stop without it") from None
    _job(first, 'stop', s)
    if s.get('without') and not s.get('gone'):
        put(store, s['id'], f"The site runs on {first['name']} alone. The copy on {second['name']} is deleted when that server is back", state='leftover', looked=time.time())
        return
    forget(store, s['id'])


def _leftover(store, s):
    _job(store.server(s['secondary']), 'stop', s)
    forget(store, s['id'])


WORK = {'making': _making, 'on': _watching, 'switching': _switching, 'taking': _taking, 'stopping': _stopping, 'leftover': _leftover}
BACK = {'making': 'failed', 'switching': 'on', 'taking': 'on', 'stopping': 'on'}


def work(store, ident):
    """The next thing for one set. Never raises."""
    s = find(store, ident)
    try:
        WORK[s['state']](store, s)
        with contextlib.suppress(ValueError):
            put(store, ident, unseen=None, looked=time.time())
    except LOST as error:
        put(store, ident, unseen=str(error)[:300], looked=time.time() + (0 if s['state'] == 'making' else 60 if s['state'] == 'leftover' else 10))
    except ERRORS as error:
        text = balance._error_text(error)
        if s['state'] == 'leftover':
            put(store, ident, looked=time.time() + 60)
        elif 'already running' in text or 'right now' in text and s['state'] == 'making':
            put(store, ident, looked=time.time() + 5)
        else:
            put(store, ident, text, 'warn', state=BACK.get(s['state'], s['state']), error=text, move=None, looked=time.time())
    except Exception as error:
        print('Live copies:', type(error).__name__, flush=True)
        put(store, ident, looked=time.time() + 60)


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
                store.kv_set('copies_worker', now)
                beat = now
            for s in sets(store):
                if s['state'] in WORK and s['id'] not in _busy and now - (s.get('looked') or 0) >= (LOOK if s['state'] == 'on' else 3):
                    task = asyncio.create_task(asyncio.to_thread(work_once, store, s['id']))
                    running.add(task)
                    task.add_done_callback(running.discard)
        except Exception as error:
            print('Live copies:', type(error).__name__, flush=True)
        await asyncio.sleep(interval)


# ── API for the browser ─────────────────────────────────────────────────────
@bp.before_request
def _guard():
    return balance._guard()


@bp.errorhandler(ValueError)
def _bad(error):
    return balance._bad(error)


@bp.errorhandler(CopyError)
@bp.errorhandler(cluster_support.TransportError)
def _failed(error):
    return balance._failed(error)


def public(s, names):
    seen = s.get('seen') or {}
    server = lambda sid: {'id': sid, 'name': names.get(sid) or 'Removed server'}

    def side(sid):
        value = seen.get(sid) or {}
        x = value.get('set') or {}
        flow, line = x.get('now') or {}, x.get('line') or {}
        return dict(server(sid), answers=bool(x) and not value.get('error'), role=x.get('role'), at=value.get('at'), in_step=x.get('in_step'), waiting=bool(x.get('waiting')), files_at=x.get('files_at'),
                    behind=flow.get('behind'), lag=flow.get('lag'), way=line.get('way'), kept=(x.get('kept') or {}).get('at'), error=value.get('error') or x.get('error'))
    state, words = condition(s) if s['state'] == 'on' and seen else ('busy', '')
    first = (seen.get(s['primary']) or {})
    return {'id': s['id'], 'service': s['service'], 'names': s['names'], 'databases': s.get('databases') or [], 'domain': s.get('domain'), 'state': s['state'], 'mode': s['mode'],
            'condition': state, 'words': words, 'primary': side(s['primary']), 'secondary': side(s['secondary']), 'error': s.get('error'), 'unseen': s.get('unseen'), 'away': s.get('away'),
            'gone': s['state'] == 'on' and bool(first.get('error')) and time.time() - (first.get('at') or 0) > 20, 'lines': (s.get('job_state') or {}).get('lines') or [], 'files': s.get('files') or [],
            'log': (s.get('log') or [])[::-1][:12], 'unanswered': bool((seen.get(s['secondary']) or {}).get('error'))}


@bp.get('')
def overview():
    store = _store()
    beat = store.kv_get('copies_worker')
    names = moves._names(store)
    return jsonify(ok=True, data={'sets': [public(s, names) for s in sets(store) if s['state'] != 'leftover'], 'servers': [{'id': s['id'], 'name': s['name']} for s in store.servers() if s['paired'] and not s['local']],
                                  'working': isinstance(beat, (int, float)) and time.time() - beat < 180})


def _look(store, first, second, service):
    about = _op(first, 'check', {'name': service})
    problems = [f"{first['name']}: {p}" for p in about.get('problems') or []]
    problems += [f"{second['name']}: {p}" for p in _op(second, 'room', {'about': about}).get('problems') or []]
    taken = {n for s in sets(store) if s['state'] != 'leftover' for n in s['names'] if {s['primary'], s['secondary']} & {first['id'], second['id']}}
    taken |= {n for m in moves.moves(moves._store()) if m['state'] != 'moved' for n in m['names'] if {m['from'], m['to']} & {first['id'], second['id']}}
    problems += [f'{n} is being moved or has a live copy already' for n in about['names'] if n in taken]
    return about, [str(p)[:500] for p in problems][:12]


@bp.get('/check')
def check():
    store = _store()
    first, second = moves._servers(store, request.args)
    about, problems = _look(store, first, second, balance._service(request.args.get('service')))
    return jsonify(ok=True, data={'names': about['names'], 'databases': about.get('databases') or [], 'files': about.get('files') or [], 'size': about.get('size'),
                                  'notes': [str(n)[:500] for n in about.get('notes') or []], 'problems': problems, 'domain': about.get('domain')})


@bp.post('')
def create():
    d = balance._json({'service', 'from', 'to', 'mode'})
    store = _store()
    first, second = moves._servers(store, d)
    service, mode = balance._service(d.get('service')), d.get('mode') or 'safe'
    if mode not in ('safe', 'fast'):
        raise ValueError('mode must be safe or fast')
    about, problems = _look(store, first, second, service)
    if problems:
        raise ValueError(' '.join(problems))
    ident = about.get('set')                                  # its databases have a PostgreSQL of their own from an earlier copy
    ident = ident if isinstance(ident, str) and moves.MOVE_RE.fullmatch(ident) else secrets.token_hex(8)
    value = {'id': ident, 'service': service, 'names': about['names'], 'databases': about.get('databases') or [], 'files': about.get('files') or [], 'domain': about.get('domain'), 'about': about, 'mode': mode,
             'primary': first['id'], 'secondary': second['id'], 'epoch': about.get('epoch') or 1, 'created': time.time(), 'state': 'making', 'log': []}
    with store.db() as db:
        db.execute('INSERT INTO service_copies(id,data) VALUES(?,?)', (ident, json.dumps(value)))
    security.record('live_copy_started', f"{service}: {first['name']} → {second['name']}")
    return jsonify(ok=True, data=public(value, moves._names(store))), 202


@bp.post('/<ident>/action')
def action(ident):
    d = balance._json({'action', 'confirm', 'mode', 'server', 'without'})
    store, act = _store(), d.get('action')
    s = find(store, ident)
    if act in ('takeover', 'alone', 'aside') and d.get('confirm') != s['service']:
        raise ValueError(f"Type {s['service']} to confirm")
    if act == 'mode':
        if s['state'] != 'on' or d.get('mode') not in ('safe', 'fast'):
            raise ValueError('mode must be safe or fast, once the copy is complete')
        _op(store.server(s['primary']), 'mode', {'id': ident, 'mode': d['mode']}, 55)
        put(store, ident, f"{'Safe' if d['mode'] == 'safe' else 'Fast'} mode", mode=d['mode'])
    elif act in ('alone', 'aside'):
        server = store.server(s['primary'] if act == 'alone' else d.get('server'))
        if server['id'] not in (s['primary'], s['secondary']):
            raise ValueError('That server has no part in this')
        _job(server, act, s, confirm=s['service'])
        put(store, ident, looked=0)
    else:
        after = {'switch': 'switching', 'takeover': 'taking', 'stop': 'stopping', 'retry': 'making'}.get(act)
        if not after:
            raise ValueError('action must be switch, takeover, mode, stop, retry, alone or aside')
        with change(store, ident) as x:
            if x['state'] not in {'retry': ('failed',), 'stop': ('on', 'failed')}.get(act, ('on',)):
                raise ValueError('That is not possible right now. Reload the page')
            x.update(state=after, error=None, looked=0, tries=0, unseen=None, job=None, move=None, without=bool(d.get('without')))
            if act == 'retry':
                x.update(introduced=False, offered=False)
    security.record('live_copy_' + act, s['service'])
    return jsonify(ok=True, data=public(find(store, ident), moves._names(store)))
