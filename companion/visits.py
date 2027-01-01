"""Visits and errors of every site, over time, as Cloudflare counted them (docs/visits.md).

Every site of these servers is reached through Cloudflare, which already counts what passes. This module asks for those counts: one question
for each domain every ten minutes, with the Monitor's own Cloudflare token. Nothing is put in front of the sites, nothing runs on the
servers, and no name, address or page of a visitor is asked for or kept. What is kept are sums: for each site and hour (35 days) and for
each site and day (13 months), in a small file of its own beside the registry.

"Visits" is Cloudflare's number: someone who comes from another site or types the address. It is not a number of different people, and bots
are in it.
"""
import asyncio
import contextlib
import os
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from flask import Blueprint, jsonify, request

import access
import central_backups
import cloudflare_central as cloudflare
import cluster_support
import security

bp = Blueprint('visits', __name__, url_prefix='/api/visits')

HOUR, DAY = 3600, 86400
EVERY, SITES_EVERY = 600, HOUR                   # seconds between two rounds, and between two looks at which sites there are
AGAIN = 3 * HOUR                                 # Cloudflare's newest numbers still grow a little: the last hours are read again
KEEP_HOURS, KEEP_DAYS = 35, 400                  # days that hourly and daily sums are kept
REACH = 30 * DAY                                 # how far back a first look goes, where Cloudflare still has it
STEP = 3 * DAY                                   # the longest stretch in one question
ROWS = 10000                                     # the most rows one answer may have
PERMISSION = 'Zone > Analytics > Read'
STATE, SITES, LIMITS = 'visits_state', 'visits_sites', 'visits_limits'
clock = time.time
_looking = threading.Lock()
RANGES = {'day': (24, HOUR), 'week': (7, DAY), 'month': (30, DAY), 'year': (53, 7 * DAY)}        # how many bars, and how long each is

QUERY = '''query Visits($zoneTag: string, $filter: filter) {
  viewer { zones(filter: {zoneTag: $zoneTag}) {
    httpRequestsAdaptiveGroups(limit: %d, filter: $filter, orderBy: [datetimeHour_ASC]) {
      count sum { visits } dimensions { datetimeHour clientRequestHTTPHost edgeResponseStatus }
    }
  } }
}''' % ROWS
LIMIT_QUERY = '''query Limits($zoneTag: string) {
  viewer { zones(filter: {zoneTag: $zoneTag}) { settings { httpRequestsAdaptiveGroups { enabled maxDuration notOlderThan } } } }
}'''


class Trouble(Exception):
    """Why a domain's numbers cannot be read, in words for the page. `kind` 'permission': the token needs PERMISSION."""

    def __init__(self, message, kind='failed'):
        super().__init__(message)
        self.kind = kind


# ── the file ────────────────────────────────────────────────────────────────
@contextlib.contextmanager
def book(store):
    path = Path(store.path).with_name('visits.sqlite3')
    if not path.exists():
        os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    try:
        with db:
            for table in ('hours', 'days'):
                db.execute(f'CREATE TABLE IF NOT EXISTS {table}(host TEXT NOT NULL, at INTEGER NOT NULL, visits INTEGER NOT NULL, requests INTEGER NOT NULL, '
                           'refused INTEGER NOT NULL, failed INTEGER NOT NULL, PRIMARY KEY(host, at)) WITHOUT ROWID')
            yield db
    finally:
        db.close()


def save(store, hosts, start, end, sums):
    """Replace these hosts' hours in [start, end) with what Cloudflare says now, and add up the days they belong to."""
    first = start - start % DAY
    with book(store) as db:
        marks = ','.join('?' * len(hosts))
        db.execute(f'DELETE FROM hours WHERE at>=? AND at<? AND host IN ({marks})', (start, end, *hosts))
        db.executemany('INSERT INTO hours VALUES(?,?,?,?,?,?)', [(host, at, *numbers) for (host, at), numbers in sums.items()])
        db.execute(f'''INSERT OR REPLACE INTO days SELECT host, at - at % {DAY}, sum(visits), sum(requests), sum(refused), sum(failed) FROM hours
            WHERE at>=? AND at<? AND host IN ({marks}) GROUP BY host, at - at % {DAY}''', (first, end, *hosts))


def tidy(store, now):
    with book(store) as db:
        db.execute('DELETE FROM hours WHERE at<?', (now - KEEP_HOURS * DAY,))
        db.execute('DELETE FROM days WHERE at<?', (now - KEEP_DAYS * DAY,))


# ── asking Cloudflare ───────────────────────────────────────────────────────
def iso(at):
    return datetime.fromtimestamp(at, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _ask(query, variables):
    try:
        reply = cloudflare._call('POST', '/graphql', body={'query': query, 'variables': variables})
    except cloudflare.CloudflareError as error:
        if error.code == 'denied':
            raise Trouble(f'The Cloudflare token may not read these numbers. It needs the permission {PERMISSION}.', 'permission') from None
        raise Trouble(str(error)[:200]) from None
    wrong = [str(e.get('message', '')) + ' ' + str((e.get('extensions') or {}).get('code', '')) for e in reply.get('errors') or [] if isinstance(e, dict)]
    if wrong:
        text = wrong[0].strip()
        if any(word in text.lower() for word in ('authz', 'not authorized', 'permission', 'unauthorized')):
            raise Trouble(f'The Cloudflare token may not read these numbers. It needs the permission {PERMISSION}.', 'permission')
        raise Trouble('Cloudflare answered: ' + text[:200])
    zones = ((reply.get('data') or {}).get('viewer') or {}).get('zones')
    if not zones:
        raise Trouble(f'Cloudflare shows nothing for this domain. Check that the token covers it with {PERMISSION}.', 'permission')
    return zones[0]


def limits(store, zone, now):
    """(seconds one question may span, seconds it may look back). Plans differ, so Cloudflare is asked, once a day."""
    known = store.kv_get(LIMITS, {})
    mine = known.get(zone)
    if not mine or now - mine['at'] > DAY:
        said = (_ask(LIMIT_QUERY, {'zoneTag': zone}).get('settings') or {}).get('httpRequestsAdaptiveGroups') or {}
        if said.get('enabled') is False:
            raise Trouble('Cloudflare does not give these numbers for this domain.')
        mine = {'at': now, 'span': int(said.get('maxDuration') or DAY), 'back': int(said.get('notOlderThan') or 7 * DAY)}
        store.kv_set(LIMITS, dict(known, **{zone: mine}))
    return max(HOUR, min(mine['span'], STEP) // HOUR * HOUR), mine['back']


def count(zone, hosts, start, end):
    """{(host, hour): [visits, requests, refused, failed]} for [start, end). A stretch with too many rows for one answer is asked in halves."""
    rows = _ask(QUERY, {'zoneTag': zone, 'filter': {'datetime_geq': iso(start), 'datetime_lt': iso(end), 'requestSource': 'eyeball', 'clientRequestHTTPHost_in': hosts}}).get('httpRequestsAdaptiveGroups') or []
    if len(rows) >= ROWS and end - start > HOUR:
        middle = start + (end - start) // HOUR // 2 * HOUR
        return {**count(zone, hosts, start, middle), **count(zone, hosts, middle, end)}
    sums = {}
    for row in rows:
        group = row['dimensions']
        at = int(datetime.fromisoformat(group['datetimeHour'].replace('Z', '+00:00')).timestamp())
        status, requests = int(group['edgeResponseStatus']), int(row['count'])
        entry = sums.setdefault((group['clientRequestHTTPHost'].lower(), at), [0, 0, 0, 0])
        entry[0] += int(row['sum']['visits'])
        entry[1] += requests
        entry[2] += requests if 400 <= status < 500 else 0
        entry[3] += requests if status >= 500 else 0
    return sums


# ── one round ───────────────────────────────────────────────────────────────
def find_sites(store):
    """The sites of every server: [{'server', 'server_name', 'service', 'host'}]. A server that is away keeps the ones it had."""
    had = store.kv_get(SITES) or {'sites': []}
    found = []
    for server in store.servers():
        if not server['paired']:
            continue
        try:
            for s in central_backups._services(store.server(server['id'])):          # the list has no keys to reach a server with
                host = str(s.get('domain') or '').lower().split('/')[0]
                if cloudflare.NAME_RE.fullmatch(host) and '*' not in host:
                    found.append({'server': server['id'], 'server_name': server['name'], 'service': s['name'], 'host': host})
        except (central_backups.BackupError, cluster_support.TransportError, OSError, TypeError, ValueError):
            found += [dict(s, server_name=server['name']) for s in had['sites'] if s['server'] == server['id']]
    store.kv_set(SITES, {'at': int(time.time()), 'sites': found})
    return found


def by_zone(hosts, zones):
    """Which domain at Cloudflare each address belongs to: {zone id: [hosts]}, and the addresses in none of them."""
    found, outside = {}, []
    for host in sorted(set(hosts)):
        zone = next((z for z in sorted(zones, key=lambda z: -len(z['name'])) if host == z['name'] or host.endswith('.' + z['name'])), None)
        found.setdefault(zone['id'], []).append(host) if zone else outside.append(host)
    return found, outside


def read(store, now=None):
    """One round. Each domain is on its own: one that cannot be read never holds up the others."""
    now = int(now or clock())
    if not cloudflare.status()['connected']:
        return store.kv_set(STATE, {'at': now, 'connected': False, 'zones': {}, 'outside': []})
    before = store.kv_get(STATE) or {}
    sites = (store.kv_get(SITES) or {}).get('sites', [])
    try:
        zones = cloudflare._zones()
    except cloudflare.CloudflareError as error:
        return store.kv_set(STATE, dict(before, at=now, connected=True, error=str(error)[:200]))
    groups, outside = by_zone([s['host'] for s in sites], zones)
    names, state = {z['id']: z['name'] for z in zones}, {}
    for zone, hosts in groups.items():
        was = (before.get('zones') or {}).get(zone) or {}
        until, error = {h: t for h, t in (was.get('until') or {}).items() if h in hosts}, None
        state[zone] = {'name': names[zone], 'until': until}
        try:
            span, back = limits(store, zone, now)
            oldest = now - min(back - HOUR, REACH)                    # an hour less: the oldest hour may end while the question is on its way
            oldest += -oldest % HOUR
            starts = {}
            for host in hosts:                                        # a site that is new here starts as far back as Cloudflare remembers
                since = max(oldest, until[host] - AGAIN) if host in until else oldest
                starts.setdefault(since - since % HOUR, []).append(host)
            for start, group in sorted(starts.items()):
                for i in range(0, len(group), 50):
                    some, at = group[i:i + 50], start
                    while at < now:
                        end = min(at + span, now - now % HOUR + HOUR)
                        save(store, some, at, end, {k: v for k, v in count(zone, some, at, min(end, now)).items() if k[0] in some})
                        until.update(dict.fromkeys(some, min(end, now) - min(end, now) % HOUR))
                        at = end
        except Trouble as trouble:
            error = {'text': str(trouble), 'kind': trouble.kind}
        state[zone].update(error=error, at=was.get('at') if error else now)
    tidy(store, now)
    store.kv_set(STATE, {'at': now, 'connected': True, 'zones': state, 'outside': outside})


async def worker(store):
    """In the control service, beside the other watchers."""
    looked = 0
    while True:
        try:
            if time.time() - looked > SITES_EVERY and cloudflare.status()['connected']:
                await asyncio.to_thread(find_sites, store)
                looked = time.time()
            await asyncio.to_thread(read, store)
        except Exception as error:
            print('Visits:', type(error).__name__, flush=True)
        await asyncio.sleep(EVERY)


# ── for the page ────────────────────────────────────────────────────────────
def bars(span, offset, now):
    """The starts of the bars of a range, oldest first, and the end of the last. Days start at midnight of the person who looks; weeks are seven of
    the days that are kept, which start at midnight UTC, and the last one ends with today."""
    number, length = RANGES[span]
    if length == HOUR:
        last = now - now % HOUR
    elif span == 'year':
        last = now - now % DAY - 6 * DAY
    else:
        last = now + offset - (now + offset) % DAY - offset
        last += -last % HOUR                     # a half-hour zone: sums are kept by the hour, so its day starts at the next whole one
    return [last - (number - 1 - i) * length for i in range(number)], last + length


def series(store, hosts, span, offset=0, now=None):
    """{host: [[visits, requests, refused, failed] for each bar]}"""
    starts, end = bars(span, offset, int(now or clock()))
    found = {h: [[0, 0, 0, 0] for _ in starts] for h in hosts}
    length = RANGES[span][1]
    with book(store) as db:
        for host in hosts:
            for row in db.execute(f"SELECT * FROM {'days' if span == 'year' else 'hours'} WHERE host=? AND at>=? AND at<?", (host, starts[0], end)):
                spot = found[host][(row['at'] - starts[0]) // length]
                for i, name in enumerate(('visits', 'requests', 'refused', 'failed')):
                    spot[i] += row[name]
    return starts, found


def since(store, hosts):
    """When the numbers of these sites begin."""
    with book(store) as db:
        return db.execute(f"SELECT min(at) FROM days WHERE host IN ({','.join('?' * len(hosts))})", hosts).fetchone()[0] if hosts else None


def _what(store):
    """What the page says about where the numbers come from."""
    state = store.kv_get(STATE) or {}
    errors = [dict(z['error'], zone=z['name']) for z in (state.get('zones') or {}).values() if z.get('error')]
    return {'connected': bool(cloudflare.status()['connected']), 'at': max((z.get('at') or 0 for z in (state.get('zones') or {}).values()), default=0) or None,
            'started': bool(state.get('at')), 'permission': PERMISSION, 'error': state.get('error'), 'errors': errors, 'outside': state.get('outside') or []}


def _asked():
    span = request.args.get('range', 'week')
    offset = request.args.get('offset', 0, type=int)
    if span not in RANGES or not -14 * HOUR <= offset <= 14 * HOUR:
        return None, None
    return span, offset


def _answer(sites, store):
    span, offset = _asked()
    if span is None:
        return jsonify(ok=False, error='Choose day, week, month or year', code='validation'), 400
    hosts = sorted({s['host'] for s in sites})
    starts, found = series(store, hosts, span, offset)
    return jsonify(ok=True, data={'range': span, 'starts': starts, 'since': since(store, hosts), 'source': _what(store), 'sites': [dict(s, bars=found[s['host']]) for s in sites]})


def _off():
    return jsonify(ok=True, data=None)                # a Monitor that is not in control mode has no such page


@bp.get('')
def listing():
    store = central_backups._store()
    return _answer((store.kv_get(SITES) or {}).get('sites', []), store) if store else _off()


@bp.get('/<server>/<name>')
def site(server, name):
    store = central_backups._store()
    return _answer([s for s in (store.kv_get(SITES) or {}).get('sites', []) if (s['server'], s['service']) == (server, name)], store) if store else _off()


@bp.post('/check')
def check():
    """Look now: after the token got its permission, nobody wants to wait for the next round."""
    if request.headers.get('X-Requested-With') != 'ats-monitor' or not security.same_origin():
        return jsonify(ok=False, error='missing X-Requested-With header', code='forbidden'), 403
    store = central_backups._store()
    if not store:
        return _off()
    if _looking.acquire(blocking=False):
        def look():
            with contextlib.suppress(Exception):
                store.kv_set(LIMITS, {})
                find_sites(store)
                read(store)
            _looking.release()
        looking = threading.Thread(target=look, daemon=True)          # a first look reads a month: the page does not wait for all of it
        looking.start()
        looking.join(12)
    return jsonify(ok=True, data=_what(store))


def _keep(who, server, payload):
    data = payload.get('data')
    if not data:
        return payload
    sites = [s for s in data['sites'] if who.allows('read', 'service', s['service'], s['server'])]
    source = dict(data['source'], errors=[], outside=[], error=None) if not who.account['admin'] else data['source']
    return dict(payload, data=dict(data, sites=sites, source=source))


access.declare('visits.listing', access.ANY, keep=_keep)
access.declare('visits.site', access.service('read', server='server'), keep=_keep)
