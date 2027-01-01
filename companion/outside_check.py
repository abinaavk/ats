"""The outside check: Cloudflare says so when this Monitor, or everything at once, has gone silent. See docs/outside-check.md.

This Monitor watches the servers, but nobody watches it: when the power or the internet goes where they all stand, no alert leaves the
house. So a small program (outside_worker.js) runs every minute in the owner's own Cloudflare account, on the free plan. This module puts
it there with the Cloudflare token the Monitor has, writes "I am here" into its database once a minute, and reads there when it last
looked. Nothing on the internet can call that program. It knows the alert channels (kept as a secret at Cloudflare), the names of the
servers, and for each up to three addresses of sites to try.
"""
import asyncio
import contextlib
import hashlib
import json
import secrets
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from flask import Blueprint, jsonify, request

import central_backups
import cloudflare_central as cloudflare
import cluster_support
import phone_alerts
import security
from copies_judge import NOW, UUID

bp = Blueprint('outside_check', __name__, url_prefix='/api/outside-check')
KEY, LAST, SITES = 'outside_check', 'outside_check_last', 'outside_check_sites'
WORKER = Path(__file__).with_name('outside_worker.js')
AFTER = (5, 15, 30)                     # minutes of silence before the alert
EVERY = 60
SITES_EVERY = 3600
PER_SERVER = 3
MOST = 30                               # addresses in all: a program on the free plan may make 50 requests in one go
STARTS = 20 * 60                        # Cloudflare takes up to 15 minutes before it starts a new program on time
NEED = ('Account > Workers Scripts > Edit', 'Account > D1 > Edit')
TABLE = '''CREATE TABLE IF NOT EXISTS state(id INTEGER PRIMARY KEY, beat REAL, facts TEXT, looked REAL, state TEXT NOT NULL DEFAULT 'ok', since REAL, told TEXT,
problem TEXT, test REAL, tested REAL)'''


def _notify():
    import ats_notify                   # only a Monitor in control mode is sure to have it
    return ats_notify


class Trouble(ValueError):
    """Cloudflare did not do it, in words for the page."""


def _words(error):
    text = str(error)
    if getattr(error, 'code', '') == 'denied':
        return (f"This Monitor's Cloudflare token may not do this yet. At Cloudflare open My Profile > API Tokens > the token > Edit, add the permissions {NEED[0]} and {NEED[1]}, save, and "
                'try again. The token itself stays the same.')
    if 'subdomain' in text:
        return 'Your Cloudflare account has never used Workers. Open Workers & Pages once in the Cloudflare dashboard, which sets it up, then try again.'
    return text[:300]


def _cf(method, path, **kw):
    try:
        return cloudflare._call(method, path, **kw)
    except cloudflare.CloudflareError as error:
        raise Trouble(_words(error)) from None


def _query(v, sql, *params):
    reply = _cf('POST', f"/accounts/{v['account']}/d1/database/{v['database']}/query", body={'sql': sql, 'params': list(params)})
    result = reply.get('result') or []
    if not result or result[0].get('success') is False:
        raise Trouble('Cloudflare did not carry out the request')
    return result[0].get('results') or []


def get(store):
    value = store.kv_get(KEY)
    return value if isinstance(value, dict) and UUID.fullmatch(str(value.get('database'))) else None


# ── what the program at Cloudflare is given ─────────────────────────────────
def _channels(store):
    config = _notify().load(store)
    return {'enabled': config['enabled'], **{k: config[k] for k, on in config['enabled'].items() if on}}


def _print(channels):
    return hashlib.sha256(WORKER.read_bytes() + json.dumps(channels, sort_keys=True).encode()).hexdigest()


def _upload(v, channels):
    """The program with the channels as its secret, and the clock that starts it every minute."""
    about = {'main_module': 'worker.js', 'compatibility_date': '2026-01-01', 'observability': {'enabled': False},
             'bindings': [{'type': 'd1', 'name': 'DB', 'id': v['database']}, {'type': 'secret_text', 'name': 'CHANNELS', 'text': json.dumps(channels)}]}
    edge, body = '----ats' + secrets.token_hex(16), b''
    for name, kind, content in (('metadata', 'application/json', json.dumps(about).encode()), ('worker.js', 'application/javascript+module', WORKER.read_bytes())):
        extra = f'; filename="{name}"' if name != 'metadata' else ''
        body += f'--{edge}\r\nContent-Disposition: form-data; name="{name}"{extra}\r\nContent-Type: {kind}\r\n\r\n'.encode() + content + b'\r\n'
    at = f"/accounts/{v['account']}/workers/scripts/{v['name']}"
    _cf('PUT', at, raw=('multipart/form-data; boundary=' + edge, body + f'--{edge}--\r\n'.encode()))
    _cf('PUT', at + '/schedules', body=[{'cron': '* * * * *'}])


def _ready(channels):
    if not any(channels['enabled'].values()):
        raise ValueError('Turn on an alert channel first (ntfy, Telegram or a webhook, just above). The outside check sends its alerts over the same ones.')


class _Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _tells(domain):
    """Whether asking this address from outside shows if its server is there: it has to answer now, and not from a sign-in at Cloudflare."""
    asked = urllib.request.Request(f'https://{domain}/', headers={'User-Agent': 'ATS-Monitor/1'})
    try:
        reply = urllib.request.build_opener(_Stay).open(asked, timeout=10)
    except urllib.error.HTTPError as error:
        reply = error
    except (OSError, ValueError):
        return False
    with contextlib.closing(reply):
        status, headers = getattr(reply, 'status', None) or reply.code, reply.headers
    return bool(headers.get('cf-ray')) and not 520 <= status <= 530 and not headers.get('cf-mitigated') and 'cloudflareaccess.com' not in (headers.get('Location') or '')


def find_sites(store):
    """Up to three addresses of every server that answer now. A server that is away keeps the ones it had."""
    had = {s['id']: s['sites'] for s in store.kv_get(SITES) or []}
    found, left = [], MOST
    for server in store.servers():                            # names only: store.server() has the key a request is signed with
        if not server['paired']:
            continue
        try:
            names = sorted({str(s['domain']).lower() for s in central_backups._services(store.server(server['id'])) if cloudflare.NAME_RE.fullmatch(str(s.get('domain') or '').lower()) and '*' not in s['domain']})
            sites = []
            for name in names[:20]:
                if len(sites) < min(PER_SERVER, left) and _tells(name):
                    sites.append(f'https://{name}/')
        except (central_backups.BackupError, cluster_support.TransportError, OSError, TypeError, ValueError):
            sites = had.get(server['id'], [])[:left]
        left -= len(sites)
        found.append({'id': server['id'], 'name': server['name'], 'sites': sites})
    store.kv_set(SITES, found)
    return found


def _facts(store, v):
    return json.dumps({'after': v['after'], 'servers': [{'name': s['name'], 'sites': s['sites']} for s in store.kv_get(SITES) or []]})


# ── on, off, and once a minute ──────────────────────────────────────────────
def turn_on(store, after=AFTER[0]):
    if get(store):
        raise ValueError('The outside check is on already')
    channels = _channels(store)
    _ready(channels)
    zones = _cf('GET', '/zones', params={'per_page': 50, 'status': 'active'}).get('result') or []
    account = next((z['account']['id'] for z in zones if isinstance(z, dict) and isinstance(z.get('account'), dict) and z['account'].get('id')), None)
    if not account:
        raise Trouble('Cloudflare did not say which account this token belongs to')
    name = 'ats-outside-' + store.node()['id'][:8]
    base = f'/accounts/{account}/d1/database'
    made = next((x for x in _cf('GET', base, params={'name': name}).get('result') or [] if x.get('name') == name), None) or _cf('POST', base, body={'name': name}).get('result') or {}
    v = {'account': account, 'database': str(made.get('uuid')), 'name': name, 'after': after, 'on': time.time()}
    if not UUID.fullmatch(v['database']):
        raise Trouble('Cloudflare did not say where the new database is')
    try:
        _query(v, 'DROP TABLE IF EXISTS state')
        _query(v, TABLE)
        _query(v, f'INSERT INTO state(id, beat, facts) VALUES(0, {NOW}, ?)', _facts(store, v))
        _upload(v, channels)
    except Trouble:
        _remove(v)                                            # nothing half done stays there
        raise
    store.kv_set(LAST, {'at': time.time()})
    store.kv_set(KEY, dict(v, print=_print(channels)))


def _remove(v):
    """Take the program and its database away. What Cloudflare refused, in words, or None."""
    left = None
    for path in (f"/accounts/{v['account']}/workers/scripts/{v['name']}", f"/accounts/{v['account']}/d1/database/{v['database']}"):
        try:
            cloudflare._call('DELETE', path)
        except cloudflare.CloudflareError as error:
            if error.code != 'notfound':
                left = _words(error)
    return left


def turn_off(store):
    v = get(store)
    if not v:
        return None
    store.kv_set(KEY, None)
    left = _remove(v)
    return f"It is off here, but Cloudflare did not delete it: {left} Until you delete the Worker {v['name']} in the Cloudflare dashboard it may say once that the Monitor is offline." if left else None


def change(store, after):
    v = get(store)
    if not v:
        raise ValueError('Turn the outside check on first')
    store.kv_set(KEY, dict(v, after=after))
    beat(store)


def test(store):
    v = get(store)
    if not v:
        raise ValueError('Turn the outside check on first')
    _query(v, f'UPDATE state SET test = {NOW} WHERE id = 0')


def beat(store):
    """"I am here", and what the program at Cloudflare wrote since."""
    v = get(store)
    if not v:
        return
    last, now = store.kv_get(LAST) or {}, time.time()
    try:
        channels = _channels(store)
        rows = _query(v, f'UPDATE state SET beat = {NOW}, facts = ? WHERE id = 0 RETURNING {NOW} - looked AS ago, problem, test, tested', _facts(store, v))
        if not rows:
            raise Trouble('Its database at Cloudflare is not complete. Turn the outside check off and on again')
        if any(channels['enabled'].values()) and _print(channels) != v.get('print'):       # a channel was changed, or this Monitor was updated
            _upload(v, channels)
            if get(store):
                store.kv_set(KEY, dict(get(store), print=_print(channels)))
        row = rows[0]
        last = dict(last, at=now, failures=0, error=None, looked=now - row['ago'] if row['ago'] is not None else None, problem=row['problem'], testing=(row['test'] or 0) > (row['tested'] or 0))
    except Trouble as error:
        last = dict(last, failures=(last.get('failures') or 0) + 1, error=str(error))
    stopped = not last.get('error') and now - max(last.get('looked') or 0, v['on']) > STARTS
    wrong = last['error'] if last.get('failures', 0) >= 3 else 'The program at Cloudflare has not run for a while.' if stopped else None
    if wrong and not last.get('told'):
        phone_alerts.tell(store, 'The outside check does not work', f'{wrong} You may get a wrong message that the Monitor is offline. See Settings > Servers > Alerts.', 'warn')
    store.kv_set(LAST, dict(last, told=bool(wrong)))


def state(store):
    v, last = get(store), store.kv_get(LAST) or {}
    channels = [k for k, on in _notify().load(store)['enabled'].items() if on]
    value = {'on': bool(v), 'channels': channels, 'cloudflare': bool(cloudflare.status()['connected']), 'need': list(NEED), 'choices': list(AFTER)}
    if not v:
        return value
    now, looked = time.time(), last.get('looked')
    says = 'problem' if last.get('error') or last.get('problem') or now - max(looked or 0, v['on']) > STARTS or now - (last.get('at') or 0) > 5 * EVERY else 'working' if looked else 'starting'
    return dict(value, state=says, after=v['after'], since=v['on'], looked=looked, error=last.get('error') or last.get('problem'), testing=bool(last.get('testing')),
                servers=[{'name': s['name'], 'sites': [x[8:-1] for x in s['sites']]} for s in store.kv_get(SITES) or []])


async def worker(store):
    """In the control service. Looking for sites asks every server, so it never holds up the beat."""
    async def sites():
        while True:
            if get(store):
                try:
                    await asyncio.to_thread(find_sites, store)
                except Exception as error:
                    print('The outside check, sites:', type(error).__name__, flush=True)
            await asyncio.sleep(SITES_EVERY if store.kv_get(SITES) else 30)
    finder = asyncio.create_task(sites())                     # noqa: F841 (kept, or it would end)
    while True:
        try:
            await asyncio.to_thread(beat, store)
        except Exception as error:
            print('The outside check:', type(error).__name__, flush=True)
        await asyncio.sleep(EVERY)


# ── the page ────────────────────────────────────────────────────────────────
@bp.before_request
def _guard():
    if request.method != 'GET' and (request.headers.get('X-Requested-With') != 'ats-monitor' or not security.same_origin()):
        return jsonify(ok=False, error='missing X-Requested-With header', code='forbidden'), 403
    if central_backups._store() is None:
        if request.method == 'GET':
            return jsonify(ok=True, data=None)                # the Servers page asks: it shows no card then
        return jsonify(ok=False, error='The outside check needs the Monitor in control mode', code='unsupported'), 409


@bp.errorhandler(ValueError)
def _wrong(error):
    return jsonify(ok=False, code='failed', error=str(error)), 400


def _answer(note=None):
    return jsonify(ok=True, data=dict(state(central_backups._store()), note=note))


def _after():
    value = (request.get_json(silent=True) or {}).get('after', AFTER[0])
    if isinstance(value, bool) or value not in AFTER:
        raise ValueError('Choose 5, 15 or 30 minutes')
    return value


@bp.get('')
def show():
    return _answer()


@bp.post('')
def put_on():
    store, after = central_backups._store(), _after()
    turn_on(store, after)
    security.record('outside_check', 'on')
    def first():
        with contextlib.suppress(Exception):
            find_sites(store)
            beat(store)
    looking = threading.Thread(target=first, daemon=True)     # asks every server: the page does not wait for one that is slow
    looking.start()
    looking.join(8)
    return _answer()


@bp.put('')
def put_after():
    change(central_backups._store(), _after())
    return _answer()


@bp.delete('')
def put_off():
    note = turn_off(central_backups._store())
    security.record('outside_check', 'off')
    return _answer(note)


@bp.post('/test')
def put_test():
    test(central_backups._store())
    return _answer()
