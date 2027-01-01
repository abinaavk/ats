"""Alerts on the phones that have the Monitor's Android app. No push service is involved: the app asks this Monitor.

What goes to ntfy, Telegram or the webhook is also kept here as a short list, and every phone with alerts on reads what is new on it:
right away (the question is held open until something happens) or every 15 minutes. See docs/phone-alerts.md.

A phone asks with a key of its own that can read this list and nothing else. It is made when alerts are turned on in the app, it works while the
app is locked, and it stops with the phone: signed out, logged out or revoked in Devices, or its person is no longer an administrator.
"""
import secrets
import time

from flask import Blueprint, g, jsonify, request

import access
import accounts
import security

bp = Blueprint('phone_alerts', __name__)
MODES = ('off', 'quarter', 'now')                # every 15 minutes, or right away
HOLD, LOOK = 50, 2                               # seconds a question is held open, and between two looks at the list meanwhile
KEEP_ROWS, KEEP_DAYS, GIVE = 500, 30, 20         # what the list keeps, and how many alerts one answer carries
HEADER = 'X-ATS-Alerts'
LEVELS = ('down', 'warn', 'recovered', 'info')
WORKER = None                                    # gunicorn.conf.py: a Monitor that stops lets its phones go at once


# ── the list ────────────────────────────────────────────────────────────────
def _table(db):
    db.execute('CREATE TABLE IF NOT EXISTS phone_alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, level TEXT NOT NULL, title TEXT NOT NULL, message TEXT NOT NULL)')


def keep(store, title, message, level='info', now=None):
    now = now or time.time()
    with store.db() as db:
        _table(db)
        db.execute('INSERT INTO phone_alerts(at,level,title,message) VALUES(?,?,?,?)', (now, 'down' if level == 'error' else level if level in LEVELS else 'info', str(title)[:120], str(message)[:600]))
        db.execute('DELETE FROM phone_alerts WHERE at<? OR id<=(SELECT max(id)-? FROM phone_alerts)', (now - KEEP_DAYS * 86400, KEEP_ROWS))


TITLES = {'down': '{} does not answer', 'still_down': '{} still does not answer', 'recovered': '{}: sorted out', 'warn': '{} needs a look'}


def changes(store, found, now=None):
    """What one round of the fleet watcher found, [(kind, server, text)]: one notification each, and never a phone full of them."""
    for kind, name, text in found[:8]:
        keep(store, TITLES.get(kind, '{}').format(name), text, 'down' if kind == 'still_down' else kind, now)
    if len(found) > 8:
        keep(store, f'{len(found) - 8} more changes', 'Open the Monitor to see them all.', 'warn', now)


def tell(store, title, message, level='info'):
    """One alert for everyone: the phones, and the channels that are on."""
    import ats_notify
    try:
        keep(store, title, message, level)
    finally:
        ats_notify.send(ats_notify.load(store), title, message, level)


def last(store):
    with store.db() as db:
        _table(db)
        row = db.execute("SELECT seq FROM sqlite_sequence WHERE name='phone_alerts'").fetchone()
        return row['seq'] if row else 0


def after(store, seen):
    """(new alerts oldest first, how many more there were, the last id). A list that starts again (a restored registry) starts the phone again."""
    with store.db() as db:
        _table(db)
        row = db.execute("SELECT seq FROM sqlite_sequence WHERE name='phone_alerts'").fetchone()
        newest = row['seq'] if row else 0
        if seen is None or seen >= newest:
            return [], 0, newest
        rows = db.execute('SELECT id,at,level,title,message FROM phone_alerts WHERE id>? ORDER BY id DESC LIMIT ?', (seen, GIVE)).fetchall()
        total = db.execute('SELECT count(*) FROM phone_alerts WHERE id>?', (seen,)).fetchone()[0]
        return [dict(r) for r in reversed(rows)], total - len(rows), newest


# ── the phones ──────────────────────────────────────────────────────────────
def _phone(db, key):
    """The registered phone a key belongs to, while its person may have alerts."""
    if not isinstance(key, str) or not 20 <= len(key) <= 200:
        return None
    row = db.execute("SELECT id,account_id FROM devices WHERE alert_hash=? AND revoked_at IS NULL AND kind='app'", (security.digest('alerts:' + key),)).fetchone()
    account = accounts.active(db, row['account_id']) if row else None
    return row['id'] if account and account['admin'] and not account['must_change'] else None


def phones():
    with security.database() as db:
        return [dict(r) for r in db.execute("""SELECT name,alerts AS mode,alerts_at AS asked FROM devices
            WHERE alert_hash IS NOT NULL AND revoked_at IS NULL AND kind='app' ORDER BY name""")]


def _list():
    import fleet_api
    return fleet_api.local()[0]


@bp.post('/api/app/alerts')
def choose():
    """The signed-in app turns its alerts on, off or to another pace. On gives it a new key and the place in the list to start from."""
    data = request.get_json(silent=True)
    if request.headers.get('X-ATS-App') != '1' or not isinstance(data, dict) or data.get('mode') not in MODES:
        return jsonify(error='Expected a request from the ATS Monitor app'), 400
    if not g.account['admin']:
        return jsonify(error='Alerts are for administrators of this Monitor.'), 403
    mode, key, start = data['mode'], None, 0
    if mode != 'off':
        import fleet_api
        try:
            start = last(_list())
        except fleet_api.Unavailable as exc:
            return jsonify(error=str(exc)), 503
        key = secrets.token_urlsafe(32)
    with security.database() as db:
        device = db.execute('SELECT id,kind FROM devices WHERE id=?', (g.auth['device_id'],)).fetchone()
        if not device or device['kind'] != 'app':
            return jsonify(error='Alerts are turned on in the app, on the phone that should get them.'), 400
        db.execute('UPDATE devices SET alerts=?,alert_hash=?,alerts_at=NULL WHERE id=?',
                   (None if mode == 'off' else mode, security.digest('alerts:' + key) if key else None, device['id']))
        security.audit(db, 'app_alerts_' + mode, device['id'])
    return jsonify(ok=True, mode=mode, key=key, last=start)


@bp.get('/api/app/alerts/new')
def new():
    """What is new for a phone since alert `after`. With wait=1 the answer may take up to HOLD seconds."""
    import fleet_api
    key, seen = request.headers.get(HEADER), request.args.get('after', type=int)
    with security.database() as db:
        phone = _phone(db, key)
        if phone:
            db.execute('UPDATE devices SET alerts_at=? WHERE id=?', (time.time(), phone))
    if not phone:
        return jsonify(error='This phone gets no alerts any more. Turn them on again in the app.'), 401
    try:
        store = _list()
    except fleet_api.Unavailable as exc:
        return jsonify(error=str(exc)), 503
    until = time.monotonic() + (HOLD if request.args.get('wait') == '1' else 0)
    while True:
        found, more, newest = after(store, seen)
        if found or seen is None or seen != newest or time.monotonic() >= until or not getattr(WORKER, 'alive', True):
            break
        time.sleep(LOOK)                         # gevent-patched in the Monitor: other requests keep running
    if found:
        with security.database() as db:          # the phone may have been revoked while its question was held open
            if not _phone(db, key):
                return jsonify(error='This phone gets no alerts any more. Turn them on again in the app.'), 401
    return jsonify(ok=True, alerts=found, more=more, last=newest)


access.declare('phone_alerts.choose', access.SELF)
