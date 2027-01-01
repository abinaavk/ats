"""Muted issues: warnings and errors the operator has put away for a while, kept in the primary Local's registry.

One list for every device: Monitor hides a muted issue on its Overview, and the fleet watcher does not send its alert.
Each mute names a server and an issue key (for example "unit:coturn.service", "disk:/", "alert:backup:shop"):

  until  an epoch second: muted until then.
  until  "fixed": muted while the issue lasts. Once it has been gone for GRACE seconds (seen by the fleet watcher or by
         Monitor's Overview), the mute is dropped, so the same problem coming back later is announced again.

`tone` is the severity at the time of muting ("warn" or "bad"): Monitor shows a muted warning again when it becomes an error.
"""
import json
import re
import time

KV = 'muted_issues'
GRACE = 600                          # an "until fixed" mute ends after the issue has been gone this long (not one good reading)
MAX = 300
DURATIONS = {'1h': 3600, '1d': 86400, '1w': 7 * 86400}
KEY = re.compile(r'[A-Za-z0-9][A-Za-z0-9:_./@+ -]{0,199}')
SERVER = re.compile(r'[0-9a-f]{32}')
# Issues the fleet watcher itself can see on every server, so it may end their "until fixed" mutes on its own.
WATCHED = ('unit:', 'alert:', 'mount:', 'smart:', 'linux:', 'reachable')


def _read(db):
    row = db.execute('SELECT value FROM kv WHERE key=?', (KV,)).fetchone()
    try:
        value = json.loads(row['value']) if row else []
    except ValueError:
        value = []
    return [m for m in value if isinstance(m, dict) and isinstance(m.get('server_id'), str) and isinstance(m.get('key'), str)]


def _write(db, mutes):
    db.execute('INSERT INTO kv(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', (KV, json.dumps(mutes[-MAX:])))


def _alive(mute, now):
    until = mute.get('until')
    return until == 'fixed' or (isinstance(until, (int, float)) and not isinstance(until, bool) and until > now)


def _change(store, edit, now=None):
    """Read, edit and write the list in one transaction, so Monitor and the daemon never undo each other's change."""
    now = int(now or time.time())
    with store.db() as db:
        db.execute('BEGIN IMMEDIATE')
        mutes = [m for m in _read(db) if _alive(m, now)]
        result = edit(mutes, now)
        _write(db, mutes)
    return result


def load(store, now=None):
    """Every mute still in force."""
    now = int(now or time.time())
    with store.db() as db:
        return [m for m in _read(db) if _alive(m, now)]


def add(store, server_id, key, duration, label='', tone='warn', now=None):
    if not isinstance(server_id, str) or not SERVER.fullmatch(server_id):
        raise ValueError('Explicit server identity required')
    if not isinstance(key, str) or not KEY.fullmatch(key):
        raise ValueError('Invalid issue key')
    if duration != 'fixed' and duration not in DURATIONS:
        raise ValueError('Choose 1h, 1d, 1w or fixed')
    label = ''.join(ch for ch in str(label or '') if ch.isprintable())[:200]
    tone = 'bad' if tone == 'bad' else 'warn'

    def edit(mutes, now):
        mutes[:] = [m for m in mutes if not (m['server_id'] == server_id and m['key'] == key)]
        mute = {'server_id': server_id, 'key': key, 'label': label, 'tone': tone, 'at': now,
                'until': 'fixed' if duration == 'fixed' else now + DURATIONS[duration]}
        mutes.append(mute)
        return mute
    return _change(store, edit, now)


def remove(store, server_id, key=None, now=None):
    """Unmute one issue, or every issue of a server when key is None. Returns how many were removed."""
    def edit(mutes, now):
        before = len(mutes)
        mutes[:] = [m for m in mutes if not (m['server_id'] == server_id and (key is None or m['key'] == key))]
        return before - len(mutes)
    return _change(store, edit, now)


def observe(store, server_id, present, prefixes=None, now=None):
    """The issues of one server seen right now. An "until fixed" mute whose issue is absent starts counting; one absent
    for GRACE seconds is dropped; one whose issue is back stops counting. `prefixes` limits this to the issue kinds the
    caller can see (the fleet watcher cannot see a Monitor-only issue such as high load). Returns the keys dropped."""
    present = set(present or ())

    def edit(mutes, now):
        dropped = []
        for mute in list(mutes):
            if mute['server_id'] != server_id or mute.get('until') != 'fixed':
                continue
            if prefixes is not None and not mute['key'].startswith(tuple(prefixes)):
                continue
            if mute['key'] in present:
                mute.pop('absent_since', None)
            elif now - mute.setdefault('absent_since', now) >= GRACE:
                mutes.remove(mute)
                dropped.append(mute['key'])
        return dropped
    with store.db() as db:                     # nothing to do (the usual case): no write at all
        if not any(m['server_id'] == server_id and m.get('until') == 'fixed' for m in _read(db)):
            return []
    return _change(store, edit, now)


RANK = {'warn': 1, 'bad': 2}


def muted(mutes, server_id, keys, tone='bad'):
    """True when every key (one key, or a list of them) is muted on that server at this severity or a higher one: a mute
    made while the issue was a warning does not silence it once it is an error. No key: never muted."""
    keys = [keys] if isinstance(keys, str) else [k for k in (keys or []) if k]
    have = {m['key']: m.get('tone') for m in mutes if m['server_id'] == server_id}
    return bool(keys) and all(k in have and RANK.get(tone, 2) <= RANK.get(have[k], 1) for k in keys)
