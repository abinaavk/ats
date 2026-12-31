"""The judge of live copies that switch by themselves (docs/two-servers.md): it says for how long a primary may go on, and whether a
secondary may take over because the primary is gone. Two answers are never given:

  * This Monitor's record of a set (copies.py) says who is primary, with a number that only goes up, and whether the copy was in step
    when the primary last said so. A takeover needs a copy that is in step, a primary whose lease ran out, and the right number.
  * With the backup judge on, a small D1 database at Cloudflare holds the same record. This Monitor decides only while it holds the
    judge's lease there, which it renews every few seconds, and writes each lasting change there first. When it is gone, the lease
    runs out, and the servers put the same questions to that record (ats_judge.py in ATS). While it holds, the record answers nobody.

Times are monotonic clocks, together with the boot they belong to: the page and the control service share them.
"""
import contextlib
import json
import re
import threading
import time

import cloudflare_central as cloudflare

LEASE = 15                        # seconds a primary may go on after it last asked
AFTER = 2                         # seconds after that before anybody else gets the site
LATER = 10                        # seconds the record at Cloudflare waits after this Monitor's own lease there ran out (as in ats_judge.py)
RENEW = 5
KEY = 'copies_backup'
NAME = 'ats-judge-'
NEED = 'Account > D1 > Edit'
NOW = "((julianday('now') - 2440587.5) * 86400.0)"
HOLDS = f'EXISTS (SELECT 1 FROM judge WHERE until > {NOW})'
TABLES = '''CREATE TABLE IF NOT EXISTS judge(id INTEGER PRIMARY KEY, until REAL NOT NULL);
INSERT OR IGNORE INTO judge(id, until) VALUES(0, 0);
CREATE TABLE IF NOT EXISTS sets(id TEXT PRIMARY KEY, primary_id TEXT NOT NULL, secondary_id TEXT NOT NULL, epoch INTEGER NOT NULL, auto INTEGER NOT NULL,
in_step INTEGER NOT NULL, says INTEGER NOT NULL, lease REAL)'''
# One row as this Monitor has it, unless the record there is newer
WRITE = f'''INSERT INTO sets(id, primary_id, secondary_id, epoch, auto, in_step, says) SELECT ?, ?, ?, CAST(? AS INTEGER), 1, CAST(? AS INTEGER), CAST(? AS INTEGER) WHERE {HOLDS}
ON CONFLICT(id) DO UPDATE SET primary_id = excluded.primary_id, secondary_id = excluded.secondary_id, epoch = excluded.epoch, auto = 1, in_step = excluded.in_step, says = excluded.says
WHERE excluded.epoch >= sets.epoch RETURNING epoch'''
UUID = re.compile(r'[0-9a-f-]{36}')
_lock = threading.Lock()


class Lost(Exception):
    """The record at Cloudflare could not be read or changed."""


def boot():
    """The same on everything that runs on this machine, containers included."""
    with contextlib.suppress(OSError), open('/proc/sys/kernel/random/boot_id') as stream:
        return stream.read().strip()
    return ''


# ── the record at Cloudflare ────────────────────────────────────────────────
def _query(backup, sql, *params):
    try:
        reply = cloudflare._call('POST', f"/accounts/{backup['account']}/d1/database/{backup['database']}/query", body={'sql': sql, 'params': [str(p) for p in params]})
    except cloudflare.CloudflareError as error:
        raise Lost(_words(error)) from None
    result = reply.get('result') or []
    if not result or result[0].get('success') is False:
        raise Lost('Cloudflare did not carry out the request')
    return result[0].get('results') or []


def _words(error):
    if getattr(error, 'code', '') in ('denied', 'forbidden') or getattr(error, 'status', 0) == 403 or 'uthentication' in str(error):
        return (f"This Monitor's Cloudflare token may not use D1. Add the permission {NEED} to it at Cloudflare (My Profile > API Tokens > the token > Edit), then try again. "
                'The token itself stays the same.')
    return str(error)[:300]


def backup(store):
    value = store.kv_get(KEY)
    return value if isinstance(value, dict) and UUID.fullmatch(str(value.get('database'))) else None


def held(store):
    """Until when (this machine's monotonic clock) this Monitor holds the judge's lease at Cloudflare."""
    value = store.kv_get('copies_judge') or {}
    return value.get('until', 0) if value.get('boot') == boot() else 0


def renew(store):
    """Every few seconds, in the control service. After a gap, first take over what was decided without this Monitor."""
    import copies
    b = backup(store)
    if not b:
        return
    began = time.monotonic()
    try:
        rows = _query(b, f'UPDATE judge SET until = {NOW} + {LEASE} WHERE id = 0 RETURNING until')
        if not rows:
            raise Lost('The record at Cloudflare is not complete')
        if held(store) < began:                               # nobody was asked here meanwhile: the servers may have decided at Cloudflare
            _catch_up(store, copies, _query(b, 'SELECT id, primary_id, secondary_id, epoch, in_step, says FROM sets'))
        store.kv_set('copies_judge', {'until': began + LEASE, 'boot': boot(), 'at': time.time()})
        if b.get('error'):
            _note(store, None)
    except Lost as error:
        if b.get('error') != str(error):
            _note(store, str(error))


def _note(store, error):
    b = backup(store)
    if b:
        store.kv_set(KEY, dict(b, error=error, since=time.time()))


def _catch_up(store, copies, rows):
    for row in rows:
        with contextlib.suppress(ValueError), copies.change(store, row['id']) as s:
            if row['epoch'] < s['epoch'] or {row['primary_id'], row['secondary_id']} != {s['primary'], s['secondary']}:
                continue                                      # what this Monitor knows is newer: it goes there with the next change
            if row['epoch'] > s['epoch']:
                _primary(s, row['primary_id'], row['epoch'])
            s['judge'] = {'in_step': bool(row['in_step']), 'says': row['says'], 'lease': time.monotonic() + LEASE, 'boot': boot()}      # a lease given there may still hold


def _primary(s, sid, epoch):
    """Somebody else is primary now. `before`: what this Monitor keeps for the site follows in copies._watching."""
    if sid != s['primary']:
        s['before'] = s['primary']
        s.update(primary=sid, secondary=s['primary'])
    s.update(epoch=epoch, judge={'in_step': False, 'says': 0, 'lease': 0, 'boot': boot()})


def _write(store, s):
    """This set as it is about to be, there first."""
    b = backup(store)
    if b and not _query(b, WRITE, s['id'], s['primary'], s['secondary'], s['epoch'], int(s['judge']['in_step']), s['judge']['says']):
        raise Lost('This Monitor is not the judge any more')


# ── what the servers ask ────────────────────────────────────────────────────
def answer(store, caller, data):
    """'copy.judge' (ats_judge.py in ATS). {'judge': False}: not from this Monitor, not now."""
    import copies
    args = data.get('args')
    ok = lambda value: {'ok': True, 'result': {'ok': True, 'data': value}}
    try:
        s = copies.find(store, data.get('id'))
        epoch, says = args['epoch'], args.get('says', 0)
        if args.get('do') not in ('lease', 'claim') or type(epoch) is not int or type(says) is not int or type(args.get('in_step', False)) is not bool:
            raise ValueError
    except (ValueError, KeyError, TypeError):
        return ok({'judge': False})
    if caller['id'] not in (s['primary'], s['secondary']):
        return ok({'judge': False})
    with _lock:
        until = held(store) if backup(store) else None
        if until is not None and time.monotonic() >= until:
            return ok({'judge': False})
        try:
            given = (_lease if args['do'] == 'lease' else _claim)(store, copies, s['id'], caller['id'], epoch, says, bool(args.get('in_step')))
        except (Lost, ValueError):
            return ok({'judge': False})
        if 'seconds' in given and until is not None:          # never longer than the record at Cloudflare waits after this Monitor is gone
            given['seconds'] = min(given['seconds'], until + LATER - AFTER - time.monotonic())
    return ok(dict(given, judge=True))


def _state(s):
    j = dict(s.get('judge') or {'in_step': False, 'says': 0, 'lease': 0, 'boot': boot()})
    if j.get('boot') != boot():                               # this machine started anew: a lease from before may still hold
        j.update(lease=time.monotonic() + LEASE, boot=boot())
    return j


def _decide(store, copies, s):
    """Written down at Cloudflare, then here. Unless somebody changed the set meanwhile."""
    was = copies.find(store, s['id'])
    if {k: was.get(k) for k in ('primary', 'epoch')} != {k: s.get(k) for k in ('primary', 'epoch')} or {k: (was.get('judge') or {}).get(k) for k in ('in_step', 'says')} != {k: s['judge'][k] for k in ('in_step', 'says')}:
        _write(store, s)
    with copies.change(store, s['id']) as x:
        if x['epoch'] != was['epoch'] or x['primary'] != was['primary'] or bool(x.get('auto')) != bool(was.get('auto')):
            raise ValueError
        x.update({k: s[k] for k in ('primary', 'secondary', 'epoch', 'judge', 'before') if k in s})


def _lease(store, copies, ident, caller, epoch, says, in_step):
    s = copies.find(store, ident)
    s['judge'] = _state(s)
    if epoch > s['epoch']:                                    # the two changed places between themselves
        _primary(s, caller, epoch)
    elif epoch < s['epoch'] and s['primary'] != caller:
        return {'granted': False, 'primary': s['primary'], 'epoch': s['epoch']}
    if epoch != s['epoch'] or s['primary'] != caller:
        return {'granted': False}
    if says >= s['judge']['says']:                            # an older word that arrives late changes nothing
        s['judge'].update(says=says, in_step=in_step)
    s['judge']['lease'] = time.monotonic() + LEASE
    _decide(store, copies, s)
    return {'granted': True, 'seconds': LEASE}


def _claim(store, copies, ident, caller, epoch, says, in_step):
    s = copies.find(store, ident)
    if caller == s['primary'] and s['epoch'] == epoch + 1:
        return {'granted': True, 'epoch': s['epoch']}         # it was given before, and the answer was lost
    s['judge'] = _state(s)
    if caller != s['secondary'] or epoch != s['epoch'] or not s.get('auto') or s['state'] != 'on' or not s['judge']['in_step']:
        return {'granted': False}
    if time.monotonic() < s['judge']['lease'] + AFTER:
        with copies.change(store, ident) as x:
            x['judge'] = s['judge']
        return {'granted': False}
    _primary(s, caller, epoch + 1)
    s['took'] = time.time()
    _decide(store, copies, s)
    return {'granted': True, 'epoch': epoch + 1}


# ── switching by itself, and the backup, on and off ─────────────────────────
def arm(store, s):
    """The set is there before any server puts a question about it."""
    _write(store, dict(s, judge=_state(s)))


def disarm(store, s):
    b = backup(store)
    if b:
        _query(b, 'DELETE FROM sets WHERE id = ?', s['id'])


def turn_on(store, accounts, sets):
    """Make the small database at Cloudflare and take the judge's lease in it. `accounts`: those every server concerned has a token for."""
    if backup(store):
        raise ValueError('The backup judge is on already')
    name = NAME + store.node()['id'][:8]
    try:
        seen = [x['id'] for x in cloudflare._call('GET', '/accounts', params={'per_page': 50}).get('result') or []]
        account = next((x for x in accounts if x in seen or not seen), None)
        if account is None:
            raise ValueError("The servers and this Monitor have no Cloudflare account in common. Add the Monitor's account on each server (Settings > This server > Tunnels)")
        base = f'/accounts/{account}/d1/database'
        found = cloudflare._call('GET', base, params={'name': name}).get('result') or []
        made = next((x for x in found if x.get('name') == name), None) or cloudflare._call('POST', base, body={'name': name}).get('result') or {}
    except cloudflare.CloudflareError as error:
        raise ValueError(_words(error)) from None
    b = {'account': account, 'database': str(made.get('uuid')), 'since': time.time()}
    if not UUID.fullmatch(b['database']):
        raise ValueError('Cloudflare did not say where the new database is')
    try:
        for statement in TABLES.split(';'):
            _query(b, statement)
        _query(b, 'DELETE FROM sets')
    except Lost as error:
        raise ValueError(str(error)) from None
    store.kv_set('copies_judge', {})
    store.kv_set(KEY, b)
    renew(store)
    for s in sets:
        try:
            arm(store, s)
        except Lost as error:
            _note(store, str(error))


def leave(store, on=False):
    """Turning off takes until both servers of every set have stopped asking there (gone())."""
    b = backup(store)
    if b:
        store.kv_set(KEY, dict(b, leaving=not on))


def gone(store):
    b = backup(store)
    store.kv_set(KEY, None)
    with contextlib.suppress(cloudflare.CloudflareError):
        cloudflare._call('DELETE', f"/accounts/{b['account']}/d1/database/{b['database']}")
