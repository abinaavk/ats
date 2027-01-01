"""Load balancing for sites on several servers, run from the Monitor (Settings > Load balancing).

You choose a site, the server it runs on (its main server) and the servers that get a copy. The control service then sets it up
and keeps it right; every server's own ATS decides from its own checks whether its copy takes visitors (ats_balance.py in ATS,
docs/load-balancing.md there), so nothing here has to be up for a failing copy to be taken out.

What the control service does, one site at a time:
  set up    main server: a tunnel of its own for the site. Each copy: the tunnel's files, a deploy with the main server's settings,
            then the exact commit the main server runs, then it is opened to visitors.
  watch     every half minute: health, version and settings of every copy. Each server is told how many others are healthy.
  follow    a push updates the main server as before. Once the main server is healthy on a new commit, the copies are brought to that
            commit one after the other. Each commit is tried once per copy.
  remove    take the copy out, delete it (backed up first when it holds files), then a new tunnel secret for everyone who stays.

The tunnel's secret goes main server -> Monitor -> new server over the signed channel, in memory: it is not saved, logged or sent
to a browser here. A browser cannot ask a server for it either (see `remote_bp` and servers_api.selected_target).

Control mode only: in the older mode the registry belongs to a server, not to the Monitor.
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

import cluster_support
import outbox
import manage_api
import security

bp = Blueprint('balance', __name__, url_prefix='/api/balance')
remote_bp = Blueprint('balance_remote', __name__, url_prefix='/api/manage/balance')

SERVICE_RE = re.compile(r'[A-Za-z0-9_-]{1,64}')
GROUP_RE = re.compile(r'[0-9a-f]{12}')
JOB_RE = re.compile(r'[A-Za-z0-9_-]{8,64}')
COMMIT_RE = re.compile(r'[0-9a-f]{40,64}')
WATCH = 30                    # seconds between looks at a site whose set-up is finished
RETRY = 60                    # seconds before a step that has to happen is tried again
UNREACHABLE = 3               # looks in a row without an answer before someone is told
JOB_WAIT = 40 * 60
LOG_LINES = 60
JOB_OPS = ('start', 'open', 'sync', 'rekey')                              # may take longer than one request
NOW_OPS = ('check', 'credentials', 'join', 'pause', 'resume', 'status', 'leave', 'stop')
BUILD = ('build_command', 'start_command', 'static_dir', 'app_server')                 # how it is built and started
COPIED = ('runtime', 'branch', 'workers', 'max_memory_mb', 'cpu_quota', 'container_port', 'entrypoint') + BUILD
_busy, _busy_lock = set(), threading.Lock()


class BalanceError(Exception):
    pass


# ── on each server: the private adapter only ───────────────────────────────
@remote_bp.errorhandler(manage_api.ApiError)
def _remote_error(error):
    return manage_api._on_api_error(error)


@remote_bp.post('/<op>')
def remote_op(op):
    """One balance.* operation of this server's ATS. Only the Monitor's signed request, handled by the private adapter
    (remote_host.py), gets here: these answers can hold the tunnel's secret, so a signed-in browser must not."""
    if os.environ.get('ATS_MONITOR_HEADLESS') != '1' or op not in JOB_OPS + NOW_OPS:
        return jsonify(ok=False, error='Not found', code='notfound'), 404
    args = manage_api._body()
    if op in JOB_OPS:
        name = manage_api._name(args.get('name'))
        return manage_api._job_accepted(manage_api.start_job('balance.' + op, name, args), 'balance.' + op, name)
    return manage_api._sync('balance.' + op, args, 55)


# ── storage ────────────────────────────────────────────────────────────────
def _store():
    if not cluster_support.CONTROL:
        return None
    store = cluster_support.registry()
    node = store.node()
    if not node or node.get('role') != 'monitor':
        return None
    with store.db() as db:
        db.execute('CREATE TABLE IF NOT EXISTS balance_groups(id TEXT PRIMARY KEY, data TEXT NOT NULL)')
    return store


def groups(store):
    with store.db() as db:
        return sorted((json.loads(r['data']) for r in db.execute('SELECT data FROM balance_groups')), key=lambda g: (g['service'], g['created']))


def group(store, ident):
    if not isinstance(ident, str) or not GROUP_RE.fullmatch(ident):
        raise ValueError('No such load-balanced site')
    with store.db() as db:
        row = db.execute('SELECT data FROM balance_groups WHERE id=?', (ident,)).fetchone()
    if row is None:
        raise ValueError('No such load-balanced site')
    return json.loads(row['data'])


@contextlib.contextmanager
def change(store, ident):
    """Edit one site's record; the web workers and the control service both do, so each edit is one transaction."""
    with store.db() as db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT data FROM balance_groups WHERE id=?', (ident,)).fetchone()
        if row is None:
            raise ValueError('No such load-balanced site')
        value = json.loads(row['data'])
        yield value
        db.execute('UPDATE balance_groups SET data=? WHERE id=?', (json.dumps(value), ident))


def note(store, ident, server, text, level='info'):
    with contextlib.suppress(ValueError), change(store, ident) as g:
        g['log'] = (g.get('log') or [])[-(LOG_LINES - 1):] + [{'at': time.time(), 'server': server, 'text': str(text)[:400], 'level': level}]


def set_server(store, ident, sid, **values):
    with contextlib.suppress(ValueError), change(store, ident) as g:
        if sid in g['servers']:
            g['servers'][sid].update(values)


# ── talking to a server ─────────────────────────────────────────────────────
def _call(server, method, path, body=None, timeout=None):
    reply = outbox.call(server, method, path, body, timeout)
    data = reply.get('body') if isinstance(reply, dict) else None
    status = reply.get('status') if isinstance(reply, dict) else None
    if not isinstance(data, dict) or status not in (200, 202) or data.get('ok') is False:
        message = (data or {}).get('error') if isinstance(data, dict) else None
        if message == 'Unsupported operation':
            message = 'its ATS does not know load balancing yet. Update that server first (Overview > Update)'
        raise BalanceError(f"{server['name']}: {message or f'HTTP {status}'}")
    return data.get('data') if isinstance(data.get('data'), dict) else {}


def _op(server, op, args=None, timeout=None):
    try:
        data = _call(server, 'POST', '/api/manage/balance/' + op, args or {}, timeout)
    except cluster_support.TransportError as error:
        if 'adapter failed' in str(error):
            raise BalanceError(f"{server['name']}: its ATS or Monitor adapter is too old for load balancing. Update that server first (Overview > Update).") from None
        raise
    return _finish(server, data) if op in JOB_OPS else data


def _finish(server, started, sleep=time.sleep, clock=time.monotonic):
    """Wait for a job on a server and return its result."""
    job = started.get('job_id')
    if not isinstance(job, str) or not JOB_RE.fullmatch(job):
        raise BalanceError(f"{server['name']}: the work was not started")
    deadline, missed = clock() + JOB_WAIT, 0
    while clock() < deadline:
        sleep(2)
        try:
            data = _call(server, 'GET', f'/api/manage/jobs/{job}?since=999999999')
            missed = 0
        except cluster_support.TransportError:
            missed += 1                             # the job goes on without us: a short gap in the connection does not end it
            if missed > 300:
                raise
            continue
        result = data.get('result') if isinstance(data.get('result'), dict) else {}
        if data.get('status') == 'done':
            return result.get('data') if isinstance(result.get('data'), dict) else {}
        if data.get('status') == 'failed':
            raise BalanceError(f"{server['name']}: {str(result.get('error') or 'it failed')[:900]}")
    raise BalanceError(f"{server['name']}: it took longer than {JOB_WAIT // 60} minutes")


def _error_text(error):
    if isinstance(error, (BalanceError, ValueError, cluster_support.TransportError)):
        return str(error)[:900]
    return 'Unexpected error: ' + type(error).__name__


# ── setting up ──────────────────────────────────────────────────────────────
def _plain(url):
    """The repository address without a token in it: a copy signs in to the Git host as its own server does."""
    return re.sub(r'^(https?://)[^/@]*@', r'\1', url or '')


def _settings(main, service):
    detail = _call(main, 'GET', '/api/manage/services/' + service)
    wanted = {k: detail[k] for k in COPIED if detail.get(k) not in (None, '')}
    wanted.update(name=service, domain=detail['domain'], repo_url=_plain(detail.get('repo_url')), env=detail.get('env') or {},
                  database_mode=(detail.get('database') or {}).get('mode') or 'local', auto_update=False)
    if wanted.get('runtime') != 'python':
        wanted.pop('entrypoint', None)
    return wanted


def _hand_over(main, server, g):
    """The shared tunnel's credentials, from the main server to a copy. They exist only in this function."""
    given = _op(main, 'credentials', {'name': g['service']})
    return _op(server, 'join', {k: given[k] for k in ('name', 'domain', 'tunnel', 'credentials')})


def _copy_of(server, service):
    return next((c for c in _op(server, 'status', {}).get('copies') or [] if c.get('name') == service), None)


def set_up_main(store, g, main):
    note(store, g['id'], main['name'], 'Giving the site a tunnel of its own')
    result = _op(main, 'start', {'name': g['service']})
    with change(store, g['id']) as now:
        now.update(tunnel=result.get('tunnel'), domain=result.get('domain') or now.get('domain'))
        now['servers'][g['main']].update(state='on', error=None)
    note(store, g['id'], main['name'], 'The site runs through its own tunnel now')


def add_copy(store, g, main, server):
    """Every step can be repeated, so a copy that failed half way is finished by trying again."""
    ident, service = g['id'], g['service']
    source = _copy_of(main, service)
    if not source or not source.get('healthy'):
        raise BalanceError(f"{main['name']}: the site is not healthy there, so it was not copied")
    problems = _op(server, 'check', {'name': service, 'domain': source['domain'], 'role': 'member'}).get('problems') or []
    if problems:
        raise BalanceError(f"{server['name']}: " + ' '.join(problems))
    note(store, ident, server['name'], 'Adding the shared tunnel')
    _hand_over(main, server, g)
    copy = _copy_of(server, service)
    if not copy or not copy.get('deployed'):
        note(store, ident, server['name'], 'Deploying the copy')
        wanted = dict(_settings(main, service), tunnel=source['tunnel'])
        _finish(server, _call(server, 'POST', '/api/manage/services', wanted))
        copy = _copy_of(server, service)
    if copy and source.get('commit') and copy.get('commit') != source['commit']:
        note(store, ident, server['name'], f"Moving the copy to the main server's version {source['commit'][:7]}")
        _op(server, 'sync', {'name': service, 'commit': source['commit']})
    note(store, ident, server['name'], 'Opening the copy to visitors')
    _op(server, 'open', {'name': service})
    set_server(store, ident, server['id'], state='on', error=None)
    note(store, ident, server['name'], 'The copy takes visitors now')


def remove_copy(store, g, main, server, forget=False):
    ident, service = g['id'], g['service']
    try:
        copy = _copy_of(server, service)
        if copy:
            _op(server, 'pause', {'name': service})
            if copy.get('deployed'):
                note(store, ident, server['name'], 'Deleting the copy')
                holds = any(r.get('kind') == 'folder' for r in _op(server, 'check', {'name': service}).get('reasons') or [])
                _finish(server, _call(server, 'DELETE', '/api/manage/services/' + service, {'confirm': service, 'backup_first': holds}))
            _op(server, 'leave', {'name': service})
    except (BalanceError, ValueError, cluster_support.TransportError) as error:
        if not forget:
            raise
        note(store, ident, server['name'], 'Removed here only, its copy is still on that server: ' + _error_text(error), 'warn')
    # From here the server no longer counts, whatever happens next: the secret below is what locks it out.
    with change(store, ident) as now:
        now['servers'].pop(server['id'], None)
        now['rekey'] = True
    note(store, ident, server['name'], 'The copy was removed')


def renew_secret(store, g, main):
    """After a server left: a new tunnel secret, and the new credentials to every copy that stays."""
    ident = g['id']
    note(store, ident, main['name'], 'Changing the tunnel\'s secret, so the removed server can no longer use it')
    _op(main, 'rekey', {'name': g['service']})
    with change(store, ident) as now:
        now['rekey'] = False
        for sid, s in now['servers'].items():
            if sid != g['main'] and s['state'] == 'on':
                s['renew'] = True
    renew_copies(store, group(store, ident), main)


def renew_copies(store, g, main):
    """A server that is away now gets the new credentials when it is back; the others do not wait for it."""
    failed = None
    for sid, s in g['servers'].items():
        if s.get('renew'):
            try:
                _hand_over(main, store.server(sid), g)
                set_server(store, g['id'], sid, renew=False)
            except (BalanceError, ValueError, cluster_support.TransportError) as error:
                failed = error
    if failed:
        raise failed


# ── watching ────────────────────────────────────────────────────────────────
def _alert(store, title, text, level):
    try:
        import ats_notify
        ats_notify.send(ats_notify.load(store), title, text, level)
    except Exception:
        pass


def _peers(g, sid):
    return sum(1 for other, s in g['servers'].items() if other != sid and s['state'] == 'on' and (s.get('seen') or {}).get('healthy')
               and (s.get('seen') or {}).get('in_rotation') and not s.get('missed'))


def watch(store, g):
    """Ask every server about its copy, tell it about the others, and report what changed."""
    ident, service = g['id'], g['service']
    for sid, before in g['servers'].items():
        if before['state'] != 'on':
            continue
        last = before.get('seen') or {}
        label = service
        try:
            server = store.server(sid)
            label = f"{service} on {server['name']}"
            listed = _op(server, 'status', {'peers': {service: _peers(group(store, ident), sid)}}, 60).get('copies') or []
            seen = next((c for c in listed if c.get('name') == service), None)
            if seen is None:
                raise BalanceError(f"{server['name']}: it has no copy of {service} any more")
            set_server(store, ident, sid, seen=seen, seen_at=time.time(), missed=0, unseen=None, updating=False)
            if (before.get('missed') or 0) >= UNREACHABLE:
                _alert(store, 'Server answers again', label, 'recovered')
            elif last.get('in_rotation') and not seen.get('in_rotation') and not seen.get('paused'):
                why = seen.get('reason') or 'its tunnel is not connected'
                note(store, ident, server['name'], 'Out of rotation: ' + why, 'warn')
                _alert(store, 'A copy stopped taking visitors', f"{label}: {why}", 'down')
            elif last and not last.get('in_rotation') and seen.get('in_rotation'):
                note(store, ident, server['name'], 'Back in rotation')
                _alert(store, 'A copy takes visitors again', label, 'recovered')
        except (BalanceError, ValueError, cluster_support.TransportError) as error:
            missed = (before.get('missed') or 0) + 1
            set_server(store, ident, sid, missed=missed, unseen=_error_text(error))
            if missed == UNREACHABLE:
                note(store, ident, None, 'No answer: ' + _error_text(error), 'warn')
                _alert(store, 'No answer about a load-balanced copy', f'{label}: {_error_text(error)}', 'warn')


def follow(store, g, force=False):
    """Bring the copies to the main server's commit, one after the other. Nothing moves while the main server is not healthy on it.
    Returns whether anything was changed."""
    ident, service, moved = g['id'], g['service'], False
    source = g['servers'][g['main']]
    seen = source.get('seen') or {}
    commit = seen.get('commit')
    if source.get('missed') or not seen.get('healthy') or not isinstance(commit, str) or not COMMIT_RE.fullmatch(commit):
        return False
    for sid, s in g['servers'].items():
        copy = s.get('seen') or {}
        if sid == g['main'] or s['state'] != 'on' or s.get('missed') or not copy.get('commit'):
            continue
        settings = force and copy.get('env') != seen.get('env')
        if copy['commit'] == commit and not settings:
            if s.get('tried'):
                set_server(store, ident, sid, tried=None, error=None)
            continue
        if s.get('tried') == commit and not force:
            continue
        server = store.server(sid)
        set_server(store, ident, sid, tried=commit, error=None, updating=True)
        try:
            if settings:
                note(store, ident, server['name'], 'Copying the settings of the main server')
                wanted = _settings(store.server(g['main']), service)
                _call(server, 'PATCH', '/api/manage/services/' + service, {'env': wanted['env']}, 120)
                now = _call(server, 'GET', '/api/manage/services/' + service)
                build = {k: wanted.get(k) for k in BUILD if (now.get(k) or None) != wanted.get(k)}
                if build:
                    _finish(server, _call(server, 'POST', '/api/manage/services/' + service + '/build', build))
            if copy['commit'] != commit:
                note(store, ident, server['name'], f'Updating to {commit[:7]}')
                _op(server, 'sync', {'name': service, 'commit': commit})
            note(store, ident, server['name'], 'Up to date with the main server')
            moved = True
        except (BalanceError, ValueError, cluster_support.TransportError) as error:
            set_server(store, ident, sid, error='Not updated: ' + _error_text(error))
            note(store, ident, server['name'], 'Not updated: ' + _error_text(error), 'warn')
            _alert(store, 'A copy was not updated', f"{service} on {_error_text(error)}", 'warn')
            return True                               # what fails on one server is not tried on the next
        finally:
            set_server(store, ident, sid, updating=False)
    return moved


# ── one round for one site ──────────────────────────────────────────────────
ERRORS = (BalanceError, ValueError, cluster_support.TransportError)


def pending(g):
    """Something is left to do, and it is not waiting after a failed try."""
    left = (g['state'] == 'stopping' or g.get('rekey') or g.get('sync')
            or any(s['state'] in ('adding', 'removing') or s.get('renew') for s in g['servers'].values()))
    return bool(left) and (g.get('hold') or 0) <= time.time()


def _later(store, ident, error, server=None):
    """A step that has to happen but cannot now (a server or Cloudflare is away): say so and try again in a minute."""
    note(store, ident, server, 'Trying again in a minute: ' + _error_text(error), 'warn')
    with contextlib.suppress(ValueError), change(store, ident) as g:
        g['hold'] = time.time() + RETRY


def _removals(store, g, main):
    """Take out the copies that are to go. False when one could not be removed."""
    ident, clean = g['id'], True
    for sid, s in g['servers'].items():
        if sid == g['main'] or not (s['state'] == 'removing' or g['state'] == 'stopping'):
            continue
        if g['servers'][g['main']]['state'] != 'on':          # the shared tunnel was never made, so there is no copy either
            with change(store, ident) as now:
                now['servers'].pop(sid, None)
            continue
        try:
            remove_copy(store, g, main, store.server(sid), bool(s.get('forget')))
        except ERRORS as error:
            clean = False
            set_server(store, ident, sid, state='failed_removal', error=_error_text(error))
            note(store, ident, None, 'Not removed: ' + _error_text(error), 'warn')
    return clean


def work(store, ident):
    """Whatever this site needs now. Never raises; a step that fails is written on the server it failed on."""
    try:
        g = group(store, ident)
        main, source = store.server(g['main']), g['servers'][g['main']]
        clean = _removals(store, g, main)
        g = group(store, ident)
        if g['state'] == 'stopping' and clean:
            if g.get('rekey') and source['state'] == 'on':
                renew_secret(store, g, main)
            _op(main, 'stop', {'name': g['service']})
            with store.db() as db:
                db.execute('DELETE FROM balance_groups WHERE id=?', (ident,))
            return
        if g['state'] == 'stopping':                          # a copy could not be removed: keep looking after the site
            with change(store, ident) as now:
                now['state'] = 'on'
        if source['state'] == 'adding':
            try:
                set_up_main(store, g, main)
            except ERRORS as error:
                set_server(store, ident, g['main'], state='failed', error=_error_text(error))
                note(store, ident, None, _error_text(error), 'warn')
                return
        g = group(store, ident)
        if g['servers'][g['main']]['state'] != 'on':
            return
        try:
            if g.get('rekey'):
                renew_secret(store, g, main)
            elif any(s.get('renew') for s in g['servers'].values()):
                renew_copies(store, g, main)
        except ERRORS as error:
            _later(store, ident, error)
        for sid, s in group(store, ident)['servers'].items():
            if s['state'] == 'adding':
                try:
                    add_copy(store, g, main, store.server(sid))
                except ERRORS as error:
                    if 'already running' in str(error):       # this Monitor restarted while a deploy went on there
                        _later(store, ident, error)
                        continue
                    set_server(store, ident, sid, state='failed', error=_error_text(error))
                    note(store, ident, None, 'Not added: ' + _error_text(error), 'warn')
        watch(store, group(store, ident))
        g = group(store, ident)
        if g.get('sync'):
            with change(store, ident) as now:
                now['sync'] = False
        if follow(store, g, bool(g.get('sync'))):
            watch(store, group(store, ident))
    except ERRORS as error:
        _later(store, ident, error)
    except Exception as error:
        print('Load balancing:', type(error).__name__, flush=True)
        _later(store, ident, error)


def work_once(store, ident):
    with _busy_lock:
        if ident in _busy:
            return
        _busy.add(ident)
    try:
        work(store, ident)
        with contextlib.suppress(ValueError), change(store, ident) as g:
            g['looked'] = time.time()
    finally:
        with _busy_lock:
            _busy.discard(ident)


async def worker(store=None, interval=3):
    """In the control service. Sites are independent of each other: a slow deploy of one does not stop the watch over the rest."""
    store = store or _store()
    if store is None:
        return
    running = set()
    beat = 0
    while True:
        try:
            now = time.time()
            if now - beat > 30:
                store.kv_set('balance_worker', now)
                beat = now
            for g in groups(store):
                if g['id'] not in _busy and (pending(g) or now - (g.get('looked') or 0) >= WATCH) and now - (g.get('looked') or 0) >= interval:
                    task = asyncio.create_task(asyncio.to_thread(work_once, store, g['id']))
                    running.add(task)
                    task.add_done_callback(running.discard)
        except Exception as error:
            print('Load balancing worker:', type(error).__name__, flush=True)
        await asyncio.sleep(interval)


# ── API for the browser ─────────────────────────────────────────────────────
@bp.before_request
def _guard():
    if request.method != 'GET' and (request.headers.get('X-Requested-With') != 'ats-monitor' or not security.same_origin()):
        return jsonify(ok=False, error='missing X-Requested-With header', code='forbidden'), 403
    if request.content_length and request.content_length > 4096:
        return jsonify(ok=False, error='request body too large', code='validation'), 413
    if _store() is None:
        return jsonify(ok=False, error='Load balancing needs the Monitor in control mode, where it manages every server itself. '
                                       'docs/global-only.md in the Monitor says how to turn that on.', code='unsupported'), 409


@bp.errorhandler(ValueError)
def _bad(error):
    return jsonify(ok=False, error=str(error), code='validation'), 400


@bp.errorhandler(BalanceError)
@bp.errorhandler(cluster_support.TransportError)
def _failed(error):
    return jsonify(ok=False, error=str(error)[:900], code='failed'), 502


def _json(allowed):
    data = request.get_json(silent=True, force=True) if request.data else {}
    if not isinstance(data, dict) or set(data) - set(allowed):
        raise ValueError('Unknown field')
    return data


def _service(value):
    if not isinstance(value, str) or not SERVICE_RE.fullmatch(value):
        raise ValueError('Choose a service')
    return value


def _state_of(g, sid):
    """What the page says about one server: (state, words)."""
    s = g['servers'][sid]
    seen, main = s.get('seen') or {}, (g['servers'][g['main']].get('seen') or {})
    if s['state'] == 'adding':
        return 'working', 'Being set up'
    if s['state'] == 'removing' or g['state'] == 'stopping':
        return ('working', 'Being removed') if sid != g['main'] else ('working', 'Serves the site alone')       # its copies go, it stays
    if s['state'] in ('failed', 'failed_removal'):
        return 'bad', 'Not set up' if s['state'] == 'failed' else 'Not removed'
    if s.get('updating'):
        return 'working', 'Being updated'
    if s.get('missed'):
        return 'bad' if s['missed'] >= UNREACHABLE else 'warn', 'No answer'
    if not seen:
        return 'working', 'Checking'
    if seen.get('paused'):
        return 'warn', 'Taken out by you'
    if not seen.get('in_rotation'):
        return 'bad', 'Out of rotation'
    if not seen.get('healthy'):
        return 'warn', 'Failing its checks'
    if sid != g['main'] and main.get('commit') and seen.get('commit') and seen['commit'] != main['commit']:
        return 'warn', 'Different version'
    return 'ok', 'Healthy'


def public(g, names):
    main = g['servers'][g['main']].get('seen') or {}
    servers = []
    for sid, s in g['servers'].items():
        seen = s.get('seen') or {}
        state, words = _state_of(g, sid)
        servers.append({'id': sid, 'name': names.get(sid) or 'Removed server', 'main': sid == g['main'], 'setup': s['state'], 'state': state, 'words': words,
                        'error': s.get('error') or (s.get('unseen') if s.get('missed') else None),
                        'healthy': seen.get('healthy'), 'in_rotation': bool(seen.get('in_rotation')) and not s.get('missed'), 'paused': bool(seen.get('paused')),
                        'reason': seen.get('reason') or '', 'checked': seen.get('seen') or '', 'watched': seen.get('watched', True),
                        'commit': (seen.get('commit') or '')[:7] or None, 'same_version': seen.get('commit') == main.get('commit') if seen and main else None,
                        'same_settings': seen.get('env') == main.get('env') if seen and main else None, 'seen_at': s.get('seen_at')})
    servers.sort(key=lambda s: (not s['main'], s['name'].lower()))
    return {'id': g['id'], 'service': g['service'], 'domain': g.get('domain'), 'state': g['state'], 'servers': servers, 'check': g.get('check'),
            'serving': sum(s['in_rotation'] for s in servers), 'log': (g.get('log') or [])[::-1][:12]}


def _names(store):
    return {s['id']: s['name'] for s in store.servers()}


@bp.get('')
def overview():
    store = _store()
    beat = store.kv_get('balance_worker')
    return jsonify(ok=True, data={'groups': [public(g, _names(store)) for g in groups(store)],
                                  'servers': [{'id': s['id'], 'name': s['name']} for s in store.servers() if s['paired'] and not s['local']],
                                  'working': isinstance(beat, (int, float)) and time.time() - beat < 180})


@bp.get('/services')
def services():
    """The sites on one server, for the picker."""
    server = _store().server(request.args.get('server'))
    listed = _call(server, 'GET', '/api/manage/services').get('services') or []
    return jsonify(ok=True, data={'services': [{'name': s['name'], 'domain': s.get('domain')} for s in listed
                                               if isinstance(s, dict) and not s.get('test_copy_of') and SERVICE_RE.fullmatch(str(s.get('name', '')))]})


def _look(server, service):
    found = _op(server, 'check', {'name': service})
    reasons = [{k: str(r.get(k) or '')[:200] for k in ('kind', 'level', 'text', 'source')} for r in found.get('reasons') or [] if isinstance(r, dict)][:10]
    verdict = found.get('verdict') if found.get('verdict') in ('ready', 'care', 'data') else 'care'
    return {'verdict': verdict, 'reasons': reasons, 'problems': [str(p)[:400] for p in found.get('problems') or []][:10], 'domain': found.get('domain')}


@bp.get('/check')
def check():
    """Whether a site can run in several places, before anything is changed."""
    store = _store()
    return jsonify(ok=True, data=_look(store.server(request.args.get('server')), _service(request.args.get('service'))))


@bp.post('')
def create():
    d = _json({'service', 'main', 'copies', 'accept_data'})
    store = _store()
    service, copies = _service(d.get('service')), d.get('copies')
    main = store.server(d.get('main'))
    if not isinstance(copies, list) or not 1 <= len(copies) <= 10 or len(set(map(str, copies))) != len(copies):
        raise ValueError('Choose at least one other server')
    chosen = [store.server(sid) for sid in copies]
    if any(s['id'] == main['id'] for s in chosen):
        raise ValueError('The main server already runs the site; choose other servers for the copies')
    if any(s['local'] or not s['secret'] for s in [main] + chosen):
        raise ValueError('Choose servers that have joined this Monitor')
    if any(g['service'] == service and (main['id'] in g['servers'] or set(copies) & set(g['servers'])) for g in groups(store)):
        raise ValueError(f'{service} is already load balanced on one of these servers')
    found = _look(main, service)
    if found['problems']:
        raise ValueError(f"{main['name']}: " + ' '.join(found['problems']))
    if found['verdict'] == 'data' and d.get('accept_data') is not True:
        raise ValueError('This site stores data on its own server, so each copy would have different data. Confirm that you want this first.')
    ident = secrets.token_hex(6)
    value = {'id': ident, 'service': service, 'domain': found['domain'], 'main': main['id'], 'created': time.time(), 'state': 'on', 'tunnel': None,
             'check': {'verdict': found['verdict'], 'reasons': found['reasons']}, 'log': [], 'rekey': False, 'sync': False,
             'servers': {s['id']: {'state': 'adding', 'error': None} for s in [main] + chosen}}
    with store.db() as db:
        db.execute('INSERT INTO balance_groups(id,data) VALUES(?,?)', (ident, json.dumps(value)))
    security.record('balance_started', f"{service} on {', '.join(s['name'] for s in [main] + chosen)}")
    return jsonify(ok=True, data=public(value, _names(store))), 202


@bp.post('/<ident>/servers')
def add_server(ident):
    d = _json({'server'})
    store = _store()
    server = store.server(d.get('server'))
    if server['local'] or not server['secret']:
        raise ValueError('Choose a server that has joined this Monitor')
    with change(store, ident) as g:
        if g['state'] == 'stopping':
            raise ValueError('Load balancing is being stopped for this site')
        if server['id'] in g['servers']:
            raise ValueError(f"{server['name']} already has a copy")
        g['servers'][server['id']] = {'state': 'adding', 'error': None}
        g.update(looked=0, hold=0)
        service = g['service']
    security.record('balance_server_added', f"{service} on {server['name']}")
    return jsonify(ok=True, data=public(group(store, ident), _names(store))), 202


@bp.delete('/<ident>/servers/<sid>')
def remove_server(ident, sid):
    d = _json({'forget'})
    store = _store()
    with change(store, ident) as g:
        if sid == g['main']:
            raise ValueError('This is the main server of the site; stop load balancing instead')
        if sid not in g['servers']:
            raise ValueError('That server has no copy of this site')
        g['servers'][sid].update(state='removing', forget=d.get('forget') is True, error=None)
        g.update(looked=0, hold=0)
        service = g['service']
    security.record('balance_server_removed', f'{service} on {_names(store).get(sid) or sid}')
    return jsonify(ok=True, data=public(group(store, ident), _names(store))), 202


@bp.post('/<ident>/action')
def action(ident):
    d = _json({'action', 'server'})
    store, act = _store(), d.get('action')
    g = group(store, ident)
    if act in ('pause', 'resume'):
        sid = d.get('server')
        if sid not in g['servers'] or g['servers'][sid]['state'] != 'on':
            raise ValueError('That server has no working copy of this site')
        if act == 'pause' and not _peers(g, sid):
            raise ValueError('No other server serves this site right now, so taking this one out would take the site down')
        server = store.server(sid)
        seen = _op(server, act, {'name': g['service']})
        set_server(store, ident, sid, seen=seen, seen_at=time.time(), missed=0)
        note(store, ident, server['name'], 'Taken out of rotation by you' if act == 'pause' else 'Put back by you')
        security.record('balance_' + act + 'd', f"{g['service']} on {server['name']}")
    elif act == 'sync':
        with change(store, ident) as g:
            g.update(sync=True, looked=0, hold=0)
        security.record('balance_synced', g['service'])
    elif act == 'retry':
        with change(store, ident) as g:
            for s in g['servers'].values():
                s['state'] = {'failed': 'adding', 'failed_removal': 'removing'}.get(s['state'], s['state'])
                s['error'], s['tried'] = None, None
            g.update(looked=0, hold=0)
    else:
        raise ValueError('action must be pause, resume, sync or retry')
    return jsonify(ok=True, data=public(group(store, ident), _names(store)))


@bp.delete('/<ident>')
def stop(ident):
    store = _store()
    with change(store, ident) as g:
        g.update(state='stopping', looked=0, hold=0)
        for sid, s in g['servers'].items():
            if s['state'] == 'failed_removal':
                s['state'] = 'removing'
        service = g['service']
    security.record('balance_stopped', service)
    return jsonify(ok=True, data=public(group(store, ident), _names(store))), 202
