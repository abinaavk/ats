"""Activity > Full log. Two logs, one page:

  /api/log              what was done through this Monitor, by people, API keys and apps (activity.py writes it)
  /api/manage/log       what ATS did on the target server, whoever asked and also by itself (ats_oplog.py in ATS keeps it)

Administrators see all of it. Anyone else sees their own actions in the first and what happened to their services in the second.
"""
import time

from flask import Blueprint, g, jsonify, request

import access
import manage_api
import security
from manage_api import ApiError, _body, _int, _reject_unknown, _sync

bp = Blueprint('log', __name__)
bp.register_error_handler(ApiError, manage_api._on_api_error)
server_bp = Blueprint('server_log', __name__, url_prefix='/api/manage/log')
server_bp.before_request(manage_api._guard)
server_bp.register_error_handler(ApiError, manage_api._on_api_error)

OUTCOMES = ('ok', 'failed', 'denied', 'waiting')
SHOWN = ('id', 'at', 'action', 'detail', 'ip', 'actor', 'actor_kind', 'account_id', 'key_id', 'via', 'server', 'server_id', 'target', 'outcome', 'ms', 'status', 'job_id', 'error')


def _time(name):
    value = request.args.get(name)
    if value in (None, ''):
        return None
    try:
        return float(value)
    except ValueError:
        raise ApiError(f'{name} must be a time in seconds')


def _like(text):
    return '%' + text.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'


@bp.get('/api/log')
def listing():
    where, values = [], []
    if not g.who.account['admin']:
        where.append('a.account_id=?')
        values.append(g.who.account['id'])
    for name, column in (('account', 'a.account_id'), ('key', 'a.key_id'), ('server', 'a.server_id'), ('target', 'a.target'), ('action', 'a.action')):
        if request.args.get(name):
            where.append(column + '=?')
            values.append(request.args[name][:120])
    kind, outcome = request.args.get('actor_kind'), request.args.get('outcome')
    if kind:
        where.append("coalesce(a.actor_kind,'person')=?")
        values.append(kind[:20])
    if outcome:
        if outcome not in OUTCOMES:
            raise ApiError('outcome must be one of: ' + ', '.join(OUTCOMES))
        where.append("coalesce(a.outcome,'ok')=?")
        values.append(outcome)
    for name, compare in (('since', '>='), ('until', '<=')):
        if _time(name) is not None:
            where.append(f'a.at{compare}?')
            values.append(_time(name))
    for word in request.args.get('search', '')[:100].split()[:6]:
        # Actions are stored with underscores and shown with spaces; both find them.
        where.append("(a.action LIKE ? ESCAPE '\\' OR a.detail LIKE ? ESCAPE '\\' OR a.actor LIKE ? ESCAPE '\\' OR a.target LIKE ? ESCAPE '\\' OR a.error LIKE ? ESCAPE '\\' "
                     "OR a.ip LIKE ? ESCAPE '\\' OR d.name LIKE ? ESCAPE '\\')")
        values += [_like(word)] * 7
    if request.args.get('before'):
        where.append('a.id<?')
        values.append(_int(request.args['before'], 'before', 1, 999999999))
    limit = _int(request.args.get('limit', '100'), 'limit', 1, 1000)
    with security.database() as db:
        rows = [dict(r) for r in db.execute('SELECT a.*, d.name AS device FROM security_audit a LEFT JOIN devices d ON d.id=a.device_id'
                                            + (' WHERE ' + ' AND '.join(where) if where else '') + ' ORDER BY a.id DESC LIMIT ?', values + [limit + 1])]
        total = db.execute('SELECT count(*),min(at) FROM security_audit').fetchone() if g.who.account['admin'] else (None, None)
        settings = security.log_settings(db)
    entries = [dict({k: r[k] for k in SHOWN}, device=r['device'], outcome=r['outcome'] or ('denied' if r['action'] == 'authentication_failed' else 'ok')) for r in rows[:limit]]
    return jsonify(ok=True, data={'entries': entries, 'more': len(rows) > limit, 'total': total[0], 'oldest': total[1], 'settings': settings})


@bp.put('/api/log/settings')
def settings():
    data, error = security.confirmed(password=False)
    if error:
        return error
    _reject_unknown(data, set(security.LOG_KEEPS), 'log setting')
    with security.database() as db:
        for key, value in data.items():
            _, low, high = security.LOG_KEEPS[key]
            db.execute('INSERT INTO security_meta VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', ('log_' + key, str(_int(value, key, low, high))))
        security.prune_log(db)
        now = security.log_settings(db)
    security.record('log_settings_changed', f"kept for {now['keep_days']} days, at most {now['keep_rows']} entries")
    return jsonify(ok=True, data=now)


@bp.post('/api/log/clear')
def clear():
    """Remove old entries. The clean-up is itself an entry, and it needs the password: this is what someone hiding something would do."""
    data, error = security.confirmed()
    if error:
        return error
    days = _int(data.get('days'), 'days', 0, 3650)
    with security.database() as db:
        gone = db.execute('DELETE FROM security_audit WHERE at<=?', (time.time() - days * 86400,)).rowcount
    security.record('log_cleared', f'{gone} entries older than {days} days')
    return jsonify(ok=True, data={'removed': gone})


# ── what ATS did on a server ────────────────────────────────────────────────
@server_bp.get('')
def server_listing():
    args = {'limit': _int(request.args.get('limit', '100'), 'limit', 1, 1000)}
    for name in ('search', 'state', 'actor_kind', 'op', 'target'):
        if request.args.get(name):
            args[name] = request.args[name][:120]
    for name in ('since', 'until'):
        if _time(name) is not None:
            args[name] = _time(name)
    if request.args.get('before'):
        args['before'] = _int(request.args['before'], 'before', 1, 999999999)
    if request.args.get('steps') == '1':
        args['steps'] = True
    return _sync('log.list', args)


@server_bp.put('/settings')
def server_settings():
    src = _body()
    _reject_unknown(src, {'keep_days', 'keep_rows'}, 'log setting')
    return _sync('log.settings.set', {k: _int(v, k, 1, 2000000) for k, v in src.items()})


@server_bp.post('/clear')
def server_clear():
    src = _body()
    _reject_unknown(src, {'days'}, 'clean-up')
    return _sync('log.clear', {'days': _int(src.get('days'), 'days', 0, 3650)})


# Steps ATS records while it works are named in capitals. These are about a service; any other is about the server or a database.
SERVICE_STEPS = ('DEPLOY_', 'UPDATE', 'REDEPLOY', 'RESTART', 'START', 'STOP', 'RESTORE_', 'BACKUP_', 'SCHEDULED_BACKUP', 'SERVICE_', 'CONFIG_UPDATE', 'LOGS_CLEAR',
                 'OPERATIONS_CONFIG', 'WEBHOOK_', 'ALERT_RAISED', 'ALERT_CLEARED', 'ROLLBACK')


def _kind(op):
    op = str(op or '')
    if op.isupper() or op.replace('_', '').isupper():
        return 'service' if op.startswith(SERVICE_STEPS) else 'database' if op.startswith('DATABASE_') else None
    return access.kind_of(op)


def _seen(who, server, entry):
    kind = _kind(entry.get('op'))
    return bool(kind) and entry.get('target') != 'SYSTEM' and who.allows('read', kind, str(entry.get('target')), server)


def _keep_server(who, server, payload):
    d = payload.get('data') or {}
    entries = []
    for e in d.get('entries') or []:
        if _seen(who, server, e):
            entries.append(access.hide(dict(e, steps=[s for s in e.get('steps') or [] if _seen(who, server, s)])))
    # `next` lets a reader go on past a page on which nothing was theirs.
    last = (d.get('entries') or [{}])[-1].get('id')
    return dict(payload, data={'entries': entries, 'more': d.get('more'), 'next': last, 'total': None, 'oldest': None, 'settings': d.get('settings')})


access.declare('log.listing', access.ANY, keep=lambda who, server, d: d)          # the query above already leaves only their own
access.declare('server_log.server_listing', access.SERVER, keep=_keep_server)
