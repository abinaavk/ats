"""Error alerts: a site is up, its health check is fine, and its pages fail all the same. See docs/error-alerts.md.

ATS notices a site that does not answer. It cannot notice one that answers "500" to every second visitor. Cloudflare counts that, so every
two minutes this module asks it how the last hour went, one question for each domain, with the token and the permission that the visits
already use (visits.py). Nothing is put in front of the sites and nothing runs on the servers.

One alert when a site's pages start to fail, and one when they work again. It stays silent
  - for a few errors among many good answers, and for errors that are over within a minute or two, such as those of a restart;
  - while the site itself, or its whole server, is down: those have alerts of their own;
  - for a site whose issue is muted.
Which pages fail is asked only for a site that fails right now, and kept only until it works again.
"""
import asyncio
import calendar
import re
import time

from flask import Blueprint, jsonify, request

import access
import central_backups
import cloudflare_central as cloudflare
import cluster_support
import phone_alerts
import security
import visits

bp = Blueprint('error_alerts', __name__, url_prefix='/api/error-alerts')

KEY, STATE = 'error_alerts', 'error_alerts_state'
EVERY, BEHIND = 120, 60                          # seconds between two rounds; Cloudflare's last minute is not complete yet
RECENT, LONG = 15 * 60, 60 * 60                  # the two stretches a site is judged by
MINUTES = 3                                      # errors in fewer different minutes than this are a restart or a hiccup
FEW, MANY = 3, 5                                 # errors it takes: within the long stretch, and within the recent one
LEVELS = {'many': 0.5, 'some': 0.2, 'few': 0.05}         # the share of requests that has to fail
LEVEL = 'some'
ROWS = 10000
TROUBLE = 6 * 3600                               # Cloudflare has not said anything for so long: say so, once
LONG_WORD = re.compile(r'[A-Za-z0-9_=-]{20,}|[0-9a-f]{12,}|[^/]*@[^/]*')        # a key, a token or an address in a path
clock = time.time

QUERY = '''query Errors($zoneTag: string, $all: filter, $failed: filter) {
  viewer { zones(filter: {zoneTag: $zoneTag}) {
    all: httpRequestsAdaptiveGroups(limit: %d, filter: $all) { count dimensions { datetimeMinute clientRequestHTTPHost } }
    failed: httpRequestsAdaptiveGroups(limit: %d, filter: $failed) { count dimensions { datetimeMinute clientRequestHTTPHost edgeResponseStatus } }
  } }
}''' % (ROWS, ROWS)
PAGES = '''query Pages($zoneTag: string, $filter: filter) {
  viewer { zones(filter: {zoneTag: $zoneTag}) {
    httpRequestsAdaptiveGroups(limit: 20, filter: $filter, orderBy: [count_DESC]) { count dimensions { clientRequestPath edgeResponseStatus } }
  } }
}'''


# ── the settings ────────────────────────────────────────────────────────────
def settings(store):
    saved = store.kv_get(KEY) or {}
    return {'on': saved.get('on') is not False, 'level': saved.get('level') if saved.get('level') in LEVELS else LEVEL}


def key(service):
    """The issue's name for a mute (ats_mutes.py)."""
    return 'errors:' + service


# ── asking Cloudflare ───────────────────────────────────────────────────────
def _minute(text):
    return calendar.timegm(time.strptime(text[:16], '%Y-%m-%dT%H:%M'))


def count(zone, hosts, now):
    """{host: {minute: [requests, failed, {status: failed}]}} for the last hour."""
    end = now - BEHIND
    everything = {'datetime_geq': visits.iso(end - LONG), 'datetime_lt': visits.iso(end), 'requestSource': 'eyeball', 'clientRequestHTTPHost_in': hosts}
    reply = visits._ask(QUERY, {'zoneTag': zone, 'all': everything, 'failed': dict(everything, edgeResponseStatus_geq=500)})
    out = {h: {} for h in hosts}
    for name in ('all', 'failed'):
        for row in reply.get(name) or []:
            group = row['dimensions']
            host = group['clientRequestHTTPHost'].lower()
            if host not in out:
                continue
            spot = out[host].setdefault(_minute(group['datetimeMinute']), [0, 0, {}])
            if name == 'all':
                spot[0] += int(row['count'])
            else:
                status = str(int(group['edgeResponseStatus']))
                spot[1] += int(row['count'])
                spot[2][status] = spot[2].get(status, 0) + int(row['count'])
    return out


def pages(zone, host, now):
    """The three pages that fail most, as [[path, status, how often]]. What looks like a key or an address in a path is left out."""
    end = now - BEHIND
    rows = visits._ask(PAGES, {'zoneTag': zone, 'filter': {'datetime_geq': visits.iso(end - RECENT), 'datetime_lt': visits.iso(end), 'requestSource': 'eyeball',
                                                           'clientRequestHTTPHost': host, 'edgeResponseStatus_geq': 500}}).get('httpRequestsAdaptiveGroups') or []
    found = {}
    for row in rows:
        where = (LONG_WORD.sub('…', str(row['dimensions']['clientRequestPath']).split('?')[0]) or '/')[:80], int(row['dimensions']['edgeResponseStatus'])
        found[where] = found.get(where, 0) + int(row['count'])
    return [[path, status, n] for (path, status), n in sorted(found.items(), key=lambda x: (-x[1], x[0]))[:3]]


# ── judging ─────────────────────────────────────────────────────────────────
def add_up(minutes, since):
    some = [(at, m) for at, m in minutes.items() if at >= since]
    return {'requests': sum(max(m[0], m[1]) for _, m in some), 'failed': sum(m[1] for _, m in some), 'minutes': sum(m[1] > 0 for _, m in some),
            'first': min((at for at, m in some if m[1]), default=None), 'last': max((at for at, m in some if m[1]), default=None)}


def judge(minutes, now, share, failing=False):
    """What a site's last hour says: None while its pages work (or too little is known), else the numbers that say they fail.

    Two looks, because a busy site and one with three visitors an hour need different ones: many errors within a quarter of an hour, or
    most of the few requests within an hour. Once a site fails it stays so until the errors stop or become rare: a site at the
    edge does not send a message every two minutes."""
    end = now - BEHIND
    recent, long = add_up(minutes, end - RECENT), add_up(minutes, end - LONG)
    if failing:
        if recent['requests'] and recent['failed'] >= max(1, share / 2 * recent['requests']):
            return dict(recent, span=RECENT)
        # Nobody came for a quarter of an hour: the last that is known is that it fails.
        return dict(long, span=LONG) if not recent['requests'] and long['failed'] and long['failed'] >= share / 2 * long['requests'] else None
    if recent['failed'] >= MANY and recent['minutes'] >= MINUTES and recent['failed'] >= share * recent['requests']:
        return dict(recent, span=RECENT)
    if recent['failed'] and long['failed'] >= FEW and long['minutes'] >= MINUTES and long['failed'] >= max(share, 0.5) * long['requests']:
        return dict(long, span=LONG)
    return None


def statuses(minutes, since):
    sums = {}
    for at, m in minutes.items():
        if at >= since:
            for status, n in m[2].items():
                sums[status] = sums.get(status, 0) + n
    return sorted(sums, key=lambda s: (-sums[s], s))[:3]


# ── the server's side of it ─────────────────────────────────────────────────
def site_now(store, site):
    """(whether the site runs, when its last update ended or None). None for the first: its server does not answer now."""
    try:
        row = next((s for s in central_backups._services(store.server(site['server'])) if s['name'] == site['service']), None)
    except (central_backups.BackupError, cluster_support.TransportError, OSError, TypeError, ValueError):
        return None, None
    if not row:
        return None, None
    try:
        at = calendar.timegm(time.strptime(str((row.get('last_deploy') or {}).get('timestamp'))[:19], '%Y-%m-%d %H:%M:%S'))      # UTC, written when it ended
    except ValueError:
        at = None
    return row.get('healthy') is not False, at


# ── words ───────────────────────────────────────────────────────────────────
def percent(part, whole):
    value = part / whole * 100 if whole else 0
    return f'{value:.0f}%' if value >= 1 else 'under 1%'


def words(entry):
    """What fails, in a sentence or two. The time is left out: an alert is read when it comes, and the page shows its own clock."""
    span = 'hour' if entry['span'] == LONG else '15 minutes'
    text = f"{entry['failed']:,} of {entry['requests']:,} requests failed in the last {span} ({percent(entry['failed'], entry['requests'])})."
    if entry.get('pages'):
        text += ' Most on ' + ', '.join(f'{path} ({status})' for path, status, _ in entry['pages']) + '.'
    elif entry.get('statuses'):
        text += ' With ' + ', '.join(entry['statuses']) + '.'
    after = entry.get('after_update')
    if after is not None:
        text += f" It began {'right' if after < 60 else str(after // 60) + (' minute' if after < 120 else ' minutes')} after the last update."
    return text


def lasted(seconds):
    minutes = max(1, round(seconds / 60))
    return f'{minutes} minute' + 's' * (minutes != 1) if minutes < 120 else f'{round(minutes / 60)} hours'


# ── one round ───────────────────────────────────────────────────────────────
def look(store, now=None, tell=phone_alerts.tell):
    """One round over every domain. A domain that cannot be read keeps what was known of its sites."""
    now = int(now or clock())
    choice, before = settings(store), store.kv_get(STATE) or {}
    if not choice['on']:
        if before.get('sites'):
            store.kv_set(STATE, {'at': now, 'sites': {}})
        return
    if not cloudflare.status()['connected']:
        return store.kv_set(STATE, {'at': now, 'sites': {}})
    sites = {}
    for s in (store.kv_get(visits.SITES) or {}).get('sites', []):           # a site on several servers is one site
        sites.setdefault(s['host'], s)
    was, after, errors = before.get('sites') or {}, {}, []
    try:
        groups, _ = visits.by_zone(sites, cloudflare._zones())
    except cloudflare.CloudflareError as error:
        groups, after, errors = {}, {h: e for h, e in was.items() if h in sites}, [str(error)[:200]]
    import ats_mutes
    mutes, fleet = ats_mutes.load(store, now), store.kv_get('fleet_state') or {}
    share = LEVELS[choice['level']]
    for zone, hosts in groups.items():
        try:
            counted = {}
            for i in range(0, len(hosts), 50):
                counted.update(count(zone, hosts[i:i + 50], now))
        except (visits.Trouble, KeyError, TypeError, ValueError) as error:
            errors.append(str(error)[:200] if isinstance(error, visits.Trouble) else 'Cloudflare gave an answer that could not be read')
            after.update({h: was[h] for h in hosts if h in was})
            continue
        for host in hosts:
            site, known, minutes = sites[host], was.get(host), counted[host]
            found = judge(minutes, now, share, bool(known))
            if not found:
                if known and known.get('told'):
                    tell(store, f"{known['service']}: its pages work again", f"{host} had failing pages for {lasted(known['last'] - known['since'])}. They answer normally now.", 'recovered')
                continue
            entry = dict(known or {'since': found['first']}, server=site['server'], server_name=site['server_name'], service=site['service'], host=host, requests=found['requests'],
                         failed=found['failed'], span=found['span'], last=found['last'] or (known or {}).get('last') or now, statuses=statuses(minutes, now - BEHIND - found['span']), at=now)
            after[host] = entry
            if entry.get('told') or (fleet.get(site['server']) or {}).get('status') == 'down':
                continue
            runs, updated = site_now(store, site)
            entry['down'] = runs is False                                     # it is down, which has an alert of its own
            if runs is not True:
                continue
            try:
                entry['pages'] = pages(zone, host, now)
            except (visits.Trouble, KeyError, TypeError, ValueError):
                entry['pages'] = []
            entry['after_update'] = entry['since'] - updated if updated and 0 <= entry['since'] - updated < 1800 else None
            if not ats_mutes.muted(mutes, site['server'], key(site['service'])):
                entry['told'] = now
                tell(store, f"{site['service']}: pages are failing", f'{host}: {words(entry)}', 'warn')
    for server in {s['server'] for s in sites.values()} if not errors else ():
        ats_mutes.observe(store, server, [key(e['service']) for e in after.values() if e['server'] == server], ('errors:',), now)
    state = {'at': now, 'sites': after, 'errors': errors[:3], 'good': now if not errors else before.get('good') or now, 'told': before.get('told')}
    if errors and now - state['good'] > TROUBLE and not state['told']:
        state['told'] = now
        tell(store, 'Failing pages are not being watched', f'Cloudflare has not given the numbers for {lasted(now - state["good"])}: {errors[0]}', 'warn')
    elif not errors:
        state['told'] = None
    store.kv_set(STATE, state)


async def worker(store):
    """In the control service, beside the other watchers."""
    while True:
        await asyncio.sleep(EVERY)
        try:
            await asyncio.to_thread(look, store)
        except Exception as error:
            print('Error alerts:', type(error).__name__, flush=True)


# ── the page ────────────────────────────────────────────────────────────────
def _answer(store):
    state = store.kv_get(STATE) or {}
    failing = [{k: e.get(k) for k in ('server', 'server_name', 'service', 'host', 'since', 'failed', 'requests', 'span', 'pages', 'down')} | {'text': words(e), 'key': key(e['service'])}
               for e in (state.get('sites') or {}).values()]
    return jsonify(ok=True, data=dict(settings(store), failing=sorted(failing, key=lambda e: e['since']), connected=bool(cloudflare.status()['connected']),
                                      errors=state.get('errors') or [], looked=state.get('at')))


@bp.get('')
def show():
    store = central_backups._store()
    return _answer(store) if store else jsonify(ok=True, data=None)          # a Monitor that is not in control mode has no such thing


@bp.put('')
def change():
    if request.headers.get('X-Requested-With') != 'ats-monitor' or not security.same_origin():
        return jsonify(ok=False, error='missing X-Requested-With header', code='forbidden'), 403
    store = central_backups._store()
    if not store:
        return jsonify(ok=False, error='Error alerts need the Monitor in control mode', code='unsupported'), 409
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or set(data) - {'on', 'level'} or not isinstance(data.get('on'), bool) or data.get('level', LEVEL) not in LEVELS:
        return jsonify(ok=False, error='Choose on or off, and few, some or many', code='validation'), 400
    had = settings(store)
    store.kv_set(KEY, dict(had, **data))
    if settings(store) != had:
        security.record('error_alerts', 'on, ' + settings(store)['level'] if data['on'] else 'off')
    return _answer(store)


def _keep(who, server, payload):
    data = payload.get('data')
    if not data:
        return payload
    return dict(payload, data=dict(data, errors=[], failing=[f for f in data['failing'] if who.allows('read', 'service', f['service'], f['server'])]))


access.declare('error_alerts.show', access.ANY, method='GET', keep=_keep)
