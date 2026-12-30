"""AI Sessions tab: Claude Code, Codex and Antigravity (agy) sessions on every server, read by that server's ATS.

Each server's ATS reads its own session files (ats_ai_sessions.py in the ATS checkout): this Monitor imports that module
for the server it runs on and asks every connected Global with the signed `ai.sessions` / `ai.session` requests, so only
summaries and text messages cross the network. Sessions can be started and closed from here on any server; ATS starts
them in a tmux server of its own outside this Monitor (ats_ai_launch.py), so they keep running when the Monitor or the
browser goes away. The terminal that shows one is the /terminal socket with target "ai" (app.py, remote_terminal.py).

Every route here is behind the Monitor's sign-in (security.init_app protects all of /api/). Starting and closing a
session also need the `X-Requested-With: ats-monitor` header from this Monitor's own page, and are written to the
activity log.
"""
import os
import re
import socket
import time

from flask import Blueprint, jsonify, request

import security

bp = Blueprint('ai_sessions', __name__)

TOOLS = ('claude', 'codex', 'agy')
DEFAULT_LIMIT = 150
MAX_LIMIT = 1000
LIST_TIMEOUT = 25
_ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{3,79}$')
_NAME = re.compile(r'^ai-(claude|codex|agy)-[0-9a-f]{8}$')
_OPEN = re.compile(r'^(ai-(claude|codex|agy)-[0-9a-f]{8}|pid-[0-9]{1,9})$')   # a session ATS keeps, or one in another tmux by pid
META_KEY = 'ai_session_meta'                 # security_meta: {server id: {"tool:id": {"title": str, "hidden": bool}}}
TITLE_CHARS = 120
SEND_CHARS = 8000
GENERIC = 'Global operation failed'
OUTDATED = "This server's ATS is too old to report AI sessions. Update ATS on it (Fleet panel → Update), then reload."
TOKEN_FIELDS = ('input', 'output', 'cache_read', 'cache_write', 'reasoning', 'total')
DISMISS_KEY = 'ai_interrupted_dismissed'     # security_meta: {server id: the start time whose "cut off" banner was dismissed}
_STAMP = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$')


def collector():
    """ATS's ats_ai_sessions module from the checkout this Monitor uses, or None when that ATS predates it."""
    try:
        import cluster_support  # noqa: F401  (puts the ATS checkout on the import path)
        import ats_ai_sessions
        return ats_ai_sessions
    except ImportError:
        return None


def launcher():
    try:
        import cluster_support  # noqa: F401
        import ats_ai_launch
        return ats_ai_launch
    except ImportError:
        return None


def offload(function, *args, **kwargs):
    """Run blocking work off the gevent event loop that serves every browser."""
    try:
        from gevent import get_hub
    except ImportError:
        return function(*args, **kwargs)
    return get_hub().threadpool.apply(function, args, kwargs)


def parallel(calls):
    """Run each (function, args) at once; results in order, the exception in place of a failure."""
    def guarded(function, args):
        try:
            return function(*args)
        except Exception as exc:     # reported per server, never fatal for the others
            return exc
    try:
        from gevent import get_hub
    except ImportError:
        get_hub = None
    if get_hub:
        pool = get_hub().threadpool
        pending = [pool.spawn(guarded, function, args) for function, args in calls]
        return [item.get() for item in pending]
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=max(1, min(8, len(calls)))) as executor:
        return list(executor.map(lambda call: guarded(*call), calls))


def servers():
    """Every paired server, the Local first; a lone legacy Monitor (no registry) is one local server."""
    from cluster_support import Store, registry
    store = registry(Store)
    node = store.node() if store else None
    if not node:
        return [{'id': 'local', 'name': socket.gethostname(), 'local': True, 'connected': True, 'secret': None}]
    listed = [store.server(item['id']) for item in store.servers()]
    listed.sort(key=lambda s: (not s['local'], s['name'].lower()))
    return listed


def find_server(sid):
    for server in servers():
        if server['id'] == sid or (sid in (None, '', 'local') and server['local']):
            return server
    raise LookupError('Unknown server')


def reason(exc, server):
    from cluster_support import TransportError
    text = str(exc) if isinstance(exc, (TransportError, ValueError, RuntimeError)) else ''
    if not text or GENERIC in text or 'Unsupported request kind' in text:
        return OUTDATED if not server['local'] else 'ATS on this server could not read its AI sessions.'
    return text[:300]


def local_launch():
    """This server's launch state, worked out on the gevent event loop (it runs tmux), for collect() in a worker thread.

    Under gevent a worker thread cannot start a subprocess ("child watchers are only available on the default loop"), so an
    ATS that read it inside collect() there silently answered "Update ATS". None when this ATS predates launch_state()."""
    module = collector()
    if module is None or not hasattr(module, 'launch_state'):
        return None
    try:
        return module.launch_state()
    except Exception:
        return None


def read_server(server, limit, launch=None):
    if server['local']:
        module = collector()
        if module is None:
            raise RuntimeError(OUTDATED)
        return module.collect(limit, launch=launch) if launch is not None else module.collect(limit)
    if not server.get('secret') or not server.get('connected'):
        raise RuntimeError('Disconnected: reconnect it in Settings → Servers')
    from cluster_support import remote
    return remote(server, {'kind': 'ai.sessions', 'limit': limit}, timeout=LIST_TIMEOUT)


def _limit():
    try:
        return max(1, min(int(request.args.get('limit', DEFAULT_LIMIT)), MAX_LIMIT))
    except (TypeError, ValueError):
        return DEFAULT_LIMIT


def _num(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else 0


@bp.route('/api/ai-sessions')
def api_ai_sessions():
    limit = _limit()
    wanted = request.args.get('server', 'all')
    try:
        every = servers()
    except Exception:
        return jsonify(error='The server list could not be read'), 503
    chosen = every if wanted in ('all', '') else [s for s in every if s['id'] == wanted]
    if not chosen and len(every) == 1 and every[0]['id'] == 'local':
        chosen = every                      # a lone Monitor with no server registry: whatever the page targets is this server
    if not chosen:
        return jsonify(error='Unknown server'), 404
    launch = local_launch() if any(server['local'] for server in chosen) else None
    results = parallel([(read_server, (server, limit, launch if server['local'] else None)) for server in chosen])
    out_servers, sessions = [], []
    counts = dict.fromkeys(('running', 'idle', 'today', 'total', 'claude', 'codex', 'agy'), 0)
    days, listed, today, more = {}, dict.fromkeys(TOKEN_FIELDS, 0), 0, False
    history, partial, capped = {}, [], []
    dismissed = _dismissed()
    meta = _meta()
    for server, data in zip(chosen, results):
        row = {'id': server['id'], 'name': server['name'], 'local': bool(server['local'])}
        if not isinstance(data, dict):
            row.update(ok=False, error=reason(data, server) if isinstance(data, Exception) else 'No answer')
            out_servers.append(row)
            continue
        launch = data.get('launch')
        tokens = data.get('tokens') if isinstance(data.get('tokens'), dict) else {}
        row.update(ok=True, host=data.get('server'), scanned_at=data.get('scanned_at'), counts=data.get('counts') or {},
                   tokens=tokens, notes=data.get('notes') or [], roots=data.get('roots') or [], more=bool(data.get('more')),
                   process_scan=data.get('process_scan', True),
                   booted=data.get('booted') if isinstance(data.get('booted'), str) else None,
                   memory=data.get('memory') if isinstance(data.get('memory'), dict) else None,
                   interrupted=_num(data.get('interrupted')),
                   launch=launch if isinstance(launch, dict) else {
                       'available': False, 'reason': 'Update ATS on this server to start sessions from here.'})
        row['interrupted_dismissed'] = bool(row['booted']) and dismissed.get(server['id']) == row['booted']
        out_servers.append(row)
        more = more or row['more']
        for key in counts:
            counts[key] += _num(row['counts'].get(key))
        today += _num(tokens.get('today'))
        for item in tokens.get('days') or []:
            if isinstance(item, dict) and isinstance(item.get('day'), str):
                days[item['day']] = days.get(item['day'], 0) + _num(item.get('total'))
        for key in TOKEN_FIELDS:
            listed[key] += _num((tokens.get('listed') or {}).get(key))
        complete = _add_history(history, tokens)
        if complete == 'short':
            partial.append(server['name'])
        elif complete == 'capped':
            capped.append(server['name'])
        mine = meta.get(server['id']) or {}
        for s in data.get('sessions') or []:
            if isinstance(s, dict):
                s = dict(s)                  # never change what the collector may hand out again
                s['server_id'], s['server_name'], s['server_local'] = server['id'], server['name'], bool(server['local'])
                own = mine.get(f"{s.get('tool')}:{s.get('id')}") if s.get('id') else None
                if own:
                    if own.get('title'):
                        s['original_title'], s['title'] = s.get('title'), own['title']
                    if own.get('hidden'):
                        s['hidden'] = True
                s['key'] = f"{server['id']}:{s.get('key')}"
                sessions.append(s)
    order = {'running': 0, 'idle': 1, 'ended': 2}
    sessions.sort(key=lambda s: (order.get(s.get('status'), 3), -_num(s.get('updated_ts'))))
    chart = sorted(days)[-14:]
    return jsonify(servers=out_servers, sessions=sessions, counts=counts, limit=limit, more=more,
                   multi=len(every) > 1, scanned_at=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                   tokens={'today': today, 'days': [{'day': d, 'total': days[d]} for d in chart], 'listed': listed,
                           'history': {'days': [dict(history[d], day=d) for d in sorted(history)], 'partial': partial, 'capped': capped}})


def _add_history(into, tokens):
    """Fold one server's daily token use for the past year into `into` ({day: {total, claude, codex, agy}}).

    Returns how complete that server's year is: 'full'; 'capped' when ATS read only its newest session files (a very busy
    server), so the year is too low; or 'short' for an ATS from before the yearly history, which sends only its last 14
    days (still counted, as totals) or no token use at all. The page says which servers' month and year fall short."""
    known = (tokens.get('history') or {}).get('days') if isinstance(tokens.get('history'), dict) else None
    if isinstance(known, dict):
        capped = bool(tokens['history'].get('capped'))
        for day, used in known.items():
            if isinstance(day, str) and re.match(r'^\d{4}-\d{2}-\d{2}$', day) and isinstance(used, dict):
                slot = into.setdefault(day, dict.fromkeys(('total', 'fresh', 'cost') + TOOLS, 0))
                for key in ('total', 'fresh', 'cost') + TOOLS:
                    slot[key] = slot.get(key, 0) + _num(used.get(key))
                for model, m in (used.get('models') or {}).items() if isinstance(used.get('models'), dict) else ():
                    if isinstance(model, str) and isinstance(m, dict):
                        mm = slot.setdefault('models', {}).setdefault(model[:60], {'fresh': 0, 'cost': 0})
                        mm['fresh'] += _num(m.get('fresh'))
                        mm['cost'] += _num(m.get('cost'))
        return 'capped' if capped else 'full'
    for item in tokens.get('days') or []:
        if isinstance(item, dict) and isinstance(item.get('day'), str) and re.match(r'^\d{4}-\d{2}-\d{2}$', item['day']):
            slot = into.setdefault(item['day'], dict.fromkeys(('total',) + TOOLS, 0))
            slot['total'] += _num(item.get('total'))
    return 'short'


@bp.route('/api/ai-sessions/<tool>/<session_id>')
def api_ai_session(tool, session_id):
    if tool not in TOOLS or not _ID.match(session_id):
        return jsonify(error='Unknown session'), 404
    try:
        server = find_server(request.args.get('server'))
    except LookupError:
        return jsonify(error='Unknown server'), 404
    try:
        if server['local']:
            module = collector()
            if module is None:
                return jsonify(error=OUTDATED), 503
            found = offload(module.session, tool, session_id)
        else:
            from cluster_support import remote
            found = offload(remote, server, {'kind': 'ai.session', 'tool': tool, 'id': session_id}, timeout=LIST_TIMEOUT)
    except Exception as exc:
        if str(exc) == 'Unknown session':
            return jsonify(error='Unknown session'), 404
        return jsonify(error=reason(exc, server)), 502
    if not isinstance(found, dict) or found.get('missing'):
        return jsonify(error='This session file is no longer there'), 404
    found['server_id'], found['server_name'] = server['id'], server['name']
    return jsonify(found)


def _guard():
    if request.headers.get('X-Requested-With') != 'ats-monitor' or not security.same_origin():
        return jsonify(error='The Monitor only takes this from its own page. Reload the page and try again.'), 403
    return None


def _label(server):
    return server['name'] + (' (this server)' if server['local'] else '')


def _control(kind, args, server):
    """Run ai.start / ai.stop on `server`'s ATS: the Local through ATS's root-only CLI, a Global over the signed channel."""
    if server['local']:
        import manage_api
        return manage_api.ats_call(kind, args, timeout=30)
    if not server.get('secret') or not server.get('connected'):
        raise ValueError(f"{server['name']} is disconnected: reconnect it in Settings → Servers")
    from cluster_support import remote
    return remote(server, dict(args, kind=kind), timeout=30)


def _control_error(exc, server, what='start sessions'):
    import manage_api
    if isinstance(exc, manage_api.ApiError):
        text = str(exc.error or '')
        if 'unsupported' in text.lower() or 'unknown op' in text.lower():
            return f"This server's ATS is too old to {what}. Update ATS on it, then try again."
        return text[:300] or 'ATS could not do that on this server.'
    text = reason(exc, server)
    if text == OUTDATED:
        return f"This server's ATS is too old to {what}. Update ATS on it (Fleet panel → Update)."
    return text


@bp.route('/api/ai-sessions/start', methods=['POST'])
def api_start():
    refused = _guard()
    if refused:
        return refused
    body = request.get_json(silent=True) or {}
    tool, cwd, resume = body.get('tool'), body.get('cwd'), body.get('resume')
    if tool not in TOOLS:
        return jsonify(error='Choose Claude Code, Codex or Antigravity'), 400
    if cwd not in (None, '') and (not isinstance(cwd, str) or len(cwd) > 1024 or not cwd.startswith('/')):
        return jsonify(error='The folder must be an absolute path, like /home/you/project'), 400
    if resume not in (None, '') and (not isinstance(resume, str) or not _ID.match(resume)):
        return jsonify(error='That is not a session id that can be resumed'), 400
    args = {'tool': tool, 'cwd': cwd or None, 'resume': resume or None}
    for key in ('rows', 'cols'):
        if isinstance(body.get(key), int) and not isinstance(body.get(key), bool):
            args[key] = body[key]
    try:
        server = find_server(body.get('server'))
    except LookupError:
        return jsonify(error='Unknown server'), 404
    try:
        # The Local's runs the ATS CLI (a subprocess): gevent's subprocess is cooperative, and a worker thread cannot start one.
        started = _control('ai.start', args, server) if server['local'] else offload(_control, 'ai.start', args, server)
    except Exception as exc:
        security.record('ai_session_start_failed', f'{_label(server)} · {tool}')
        return jsonify(error=_control_error(exc, server)), 502
    if not isinstance(started, dict):
        return jsonify(error='ATS gave no answer'), 502
    security.record('ai_session_started', f"{_label(server)} · {tool} · {started.get('name', '')}")
    return jsonify(dict(started, server_id=server['id'], server_name=server['name']))


def _dismissed():
    """{server id: start time} of the "sessions cut off by a restart" banners dismissed, kept in this Monitor's database so a
    dismissal applies on every device. A later restart has another start time, so its banner shows again."""
    import json
    try:
        with security.database() as db:
            row = db.execute('SELECT value FROM security_meta WHERE key=?', (DISMISS_KEY,)).fetchone()
        value = json.loads(row['value']) if row else {}
    except Exception:
        return {}
    return value if isinstance(value, dict) else {}


@bp.route('/api/ai-sessions/interrupted/dismiss', methods=['POST'])
def api_dismiss_interrupted():
    refused = _guard()
    if refused:
        return refused
    import json
    body = request.get_json(silent=True) or {}
    booted = body.get('booted')
    if not isinstance(booted, str) or not _STAMP.match(booted):
        return jsonify(error='Unknown restart'), 400
    try:
        server = find_server(body.get('server'))
    except LookupError:
        return jsonify(error='Unknown server'), 404
    known = {x['id'] for x in servers()}
    state = {k: v for k, v in _dismissed().items() if k in known}      # forget servers that were removed
    state[server['id']] = booted
    with security.database() as db:
        db.execute('INSERT INTO security_meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                   (DISMISS_KEY, json.dumps(state)))
    return jsonify(dismissed=True, server_id=server['id'], booted=booted)


def _meta():
    """Names and hidden flags given to sessions in this Monitor, kept in its database so they follow you on every device."""
    import json
    try:
        with security.database() as db:
            row = db.execute('SELECT value FROM security_meta WHERE key=?', (META_KEY,)).fetchone()
        value = json.loads(row['value']) if row else {}
    except Exception:
        return {}
    return value if isinstance(value, dict) else {}


@bp.route('/api/ai-sessions/meta', methods=['POST'])
def api_meta():
    """Rename or hide (or unhide) one or more sessions: {server, items: [{tool, id, title?, hidden?}]}. An empty title puts
    back the session's own; a session with neither left is forgotten."""
    refused = _guard()
    if refused:
        return refused
    import json
    body = request.get_json(silent=True) or {}
    items = body.get('items')
    if not isinstance(items, list) or not 0 < len(items) <= 500:
        return jsonify(error='Pick at least one session'), 400
    try:
        server = find_server(body.get('server'))
    except LookupError:
        return jsonify(error='Unknown server'), 404
    known = {x['id'] for x in servers()}
    state = {k: v for k, v in _meta().items() if k in known and isinstance(v, dict)}
    mine = state.setdefault(server['id'], {})
    for item in items:
        if not isinstance(item, dict) or item.get('tool') not in TOOLS or not isinstance(item.get('id'), str) or not _ID.match(item['id']):
            return jsonify(error='Unknown session'), 400
        key = f"{item['tool']}:{item['id']}"
        entry = dict(mine.get(key) or {})
        if 'title' in item:
            title = item['title']
            if title is not None and not isinstance(title, str):
                return jsonify(error='A name must be text'), 400
            title = ' '.join((title or '').split())[:TITLE_CHARS]
            if title:
                entry['title'] = title
            else:
                entry.pop('title', None)
        if 'hidden' in item:
            if item['hidden']:
                entry['hidden'] = True
            else:
                entry.pop('hidden', None)
        if entry:
            mine[key] = entry
        else:
            mine.pop(key, None)
    with security.database() as db:
        db.execute('INSERT INTO security_meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                   (META_KEY, json.dumps(state)))
    return jsonify(saved=len(items))


@bp.route('/api/ai-sessions/send', methods=['POST'])
def api_send():
    """Type a reply into a running session ({server, name, text}): one ATS keeps, or 'pid-<pid>' for one in another tmux."""
    refused = _guard()
    if refused:
        return refused
    body = request.get_json(silent=True) or {}
    name, text = body.get('name'), body.get('text')
    if not isinstance(name, str) or not _OPEN.match(name):
        return jsonify(error='Unknown session'), 400
    if not isinstance(text, str) or not text.strip():
        return jsonify(error='Write something to send'), 400
    if len(text) > SEND_CHARS:
        return jsonify(error=f'A reply can be at most {SEND_CHARS} characters'), 400
    try:
        server = find_server(body.get('server'))
    except LookupError:
        return jsonify(error='Unknown server'), 404
    args = {'name': name, 'text': text}
    try:
        result = _control('ai.send', args, server) if server['local'] else offload(_control, 'ai.send', args, server)
    except Exception as exc:
        return jsonify(error=_control_error(exc, server, 'answer sessions')), 502
    security.record('ai_session_replied', f'{_label(server)} · {name} · {len(text)} characters')
    return jsonify(result if isinstance(result, dict) else {'sent': True})


@bp.route('/api/ai-sessions/adopt', methods=['POST'])
def api_adopt():
    """Move a session started outside ATS into one ATS keeps: {server, pid, resume, tool, cwd}. Ends the original."""
    refused = _guard()
    if refused:
        return refused
    body = request.get_json(silent=True) or {}
    pid, resume, tool, cwd = body.get('pid'), body.get('resume'), body.get('tool'), body.get('cwd')
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
        return jsonify(error='Unknown session'), 400
    if not isinstance(resume, str) or not _ID.match(resume):
        return jsonify(error='That session has no id to resume yet'), 400
    if tool not in TOOLS:
        return jsonify(error='Unknown tool'), 400
    if cwd not in (None, '') and (not isinstance(cwd, str) or not cwd.startswith('/') or len(cwd) > 1024):
        return jsonify(error='The folder must be an absolute path'), 400
    try:
        server = find_server(body.get('server'))
    except LookupError:
        return jsonify(error='Unknown server'), 404
    args = {'pid': pid, 'resume': resume, 'tool': tool, 'cwd': cwd or None}
    for key in ('rows', 'cols'):
        if isinstance(body.get(key), int) and not isinstance(body.get(key), bool):
            args[key] = body[key]
    try:
        started = _control('ai.adopt', args, server) if server['local'] else offload(_control, 'ai.adopt', args, server)
    except Exception as exc:
        return jsonify(error=_control_error(exc, server, 'move sessions')), 502
    if not isinstance(started, dict):
        return jsonify(error='ATS gave no answer'), 502
    security.record('ai_session_adopted', f"{_label(server)} · {tool} · pid {pid} → {started.get('name', '')}")
    return jsonify(dict(started, server_id=server['id'], server_name=server['name']))


@bp.route('/api/ai-sessions/stop', methods=['POST'])
def api_stop():
    refused = _guard()
    if refused:
        return refused
    body = request.get_json(silent=True) or {}
    name = body.get('name')
    if not isinstance(name, str) or not _NAME.match(name):
        return jsonify(error='Unknown session'), 400
    try:
        server = find_server(body.get('server'))
    except LookupError:
        return jsonify(error='Unknown server'), 404
    try:
        result = _control('ai.stop', {'name': name}, server) if server['local'] else offload(_control, 'ai.stop', {'name': name}, server)
    except Exception as exc:
        return jsonify(error=_control_error(exc, server)), 502
    security.record('ai_session_closed', f'{_label(server)} · {name}')
    return jsonify(result if isinstance(result, dict) else {'stopped': True, 'name': name})


def attach_local(name):
    """(argv, account, env) for this Monitor's own terminal to show a session ATS started here; raises ValueError."""
    module = launcher()
    if module is None:
        raise ValueError('ATS on this server is too old to open AI sessions; update it')
    if not isinstance(name, str) or not _OPEN.match(name):
        raise ValueError('Unknown session')
    try:
        entry, argv, env = module.attach(name)
    except module.LaunchError as exc:
        raise ValueError(str(exc)) from None
    if os.geteuid() not in (0, entry.pw_uid):
        raise ValueError(f'The Monitor does not run as root or as {entry.pw_name}, so it cannot open this session here')
    return argv, entry, env
