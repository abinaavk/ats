"""The Local's fleet watcher: probes every connected Global, records what happened, and alerts on change.

State lives in the private registry, so the Monitor can show it without talking to any Global. A server is
declared down only after several consecutive failed checks (no alerts for one dropped packet), recovery is
announced once, and a server that stays down is mentioned again every six hours rather than every minute.
"""
import asyncio
import logging
import os
import time

import ats_adapter
import ats_cluster as cluster
import ats_mutes
import ats_notify
import ats_registry_backup
import ats_status

INTERVAL = 60
REPEAT_DOWN = 6 * 3600
PATIENCE = 3 * 86400               # Linux security updates that wait for longer than this are worth a message
MAX_EVENTS = 200
log = logging.getLogger('ats.fleet')


def probe(server):
    """(ok, data, error). A Global that predates the status request is still checked with a plain health request."""
    try:
        return True, cluster.remote(server, {'kind': 'status'}, timeout=10), None
    except cluster.TransportError as status_error:
        try:
            return True, dict(cluster.remote(server, {'kind': 'health'}, timeout=8), legacy=True), None
        except cluster.TransportError as health_error:
            return False, None, str(health_error if health_error.code != 'unavailable' else status_error)


def update_blocks(data):
    """Checkouts that Update could not fetch at the server's last access check (see ats_update.check_access)."""
    updates = (data or {}).get('updates')
    if not isinstance(updates, dict):
        return []
    return [{'part': part, 'user': str(r.get('user') or ''), 'error': str(r.get('error') or '')[:200], 'fix': str(r.get('fix') or '')[:300]}
            for part, r in updates.items() if part in ('ats', 'companion') and isinstance(r, dict) and r.get('ok') is False]


def update_waiting(data):
    """{part: version} an Update would bring, as that server itself found at its last check; None when it did not say."""
    updates = (data or {}).get('updates')
    known = {part: r for part, r in updates.items() if part in ('ats', 'companion') and isinstance(r, dict) and 'newer' in r} if isinstance(updates, dict) else {}
    return {part: str(r['newer'])[:20] if r['newer'] else None for part, r in known.items()} or None


def versions(data):
    """{part: {'previous', 'undone', 'follows'}} as that server said: what it can go back to, a version it took back because it did not
    start, and whether it follows published versions or a branch. None when its ATS does not say."""
    updates = (data or {}).get('updates')
    known = {part: r for part, r in updates.items() if part in ('ats', 'companion') and isinstance(r, dict) and 'previous' in r} if isinstance(updates, dict) else {}
    return {part: {key: str(r[key])[:40] if r.get(key) else None for key in ('previous', 'undone')} | {'follows': 'versions' if r.get('branch') == 'releases' else str(r['branch'])[:100] if r.get('branch') else None}
            for part, r in known.items()} or None


def compact(data, now):
    metrics = (data or {}).get('metrics') or {}
    disks = metrics.get('disks') or []
    memory = metrics.get('memory') or {}
    units = ((data or {}).get('host') or {}).get('failed_units') or []
    return {'at': now, 'failed': units[:20], 'alerts': [{'name': a.get('name'), 'kind': a.get('kind'), 'message': a.get('message')} for a in ((data or {}).get('alerts') or [])[:10]],
            'cpu': metrics.get('cpu_percent'), 'cpu_temp': (metrics.get('cpu_temp') or {}).get('celsius') if isinstance(metrics.get('cpu_temp'), dict) else None,
            'memory': memory.get('used_percent'),
            'disk': max((d['used_percent'] for d in disks), default=None),
            'missing': [m['path'] for m in metrics.get('mounts') or [] if not m.get('mounted')][:10],
            'disk_health': [f"{d.get('device')}: {p.get('text')}" for d in metrics.get('smart') or [] if isinstance(d, dict)
                            for p in d.get('problems') or [] if isinstance(p, dict)][:10], 'uptime': (data or {}).get('host', {}).get('uptime'),
            'ats': ((data or {}).get('ats') or {}).get('short'), 'companion': ((data or {}).get('companion') or {}).get('short'),
            'legacy': bool((data or {}).get('legacy')), 'update_blocked': update_blocks(data), 'update_waiting': update_waiting(data),
            'versions': versions(data), 'linux': (data or {}).get('linux') if isinstance((data or {}).get('linux'), dict) else None}


class Finding(tuple):
    """(kind, message), as every finder returned before, plus the issue key(s) a mute is matched against and the severity:
    "bad" unless said otherwise, since the watcher only alerts at the alert thresholds. A mute made at "warn" leaves it on."""
    def __new__(cls, kind, message, keys=None, tone='bad'):
        found = super().__new__(cls, (kind, message))
        found.keys, found.tone = keys, tone
        return found


def resources(entry, name, data, thresholds):
    """Alerts for crossing the disk or memory threshold (once), and for dropping back under it."""
    metrics = (data or {}).get('metrics') or {}
    found, flags = [], entry.setdefault('flags', {})
    disk = max((d['used_percent'] for d in metrics.get('disks') or []), default=0)
    memory = (metrics.get('memory') or {}).get('used_percent') or 0
    paths = [d.get('path') for d in metrics.get('disks') or [] if isinstance(d, dict) and d.get('path')]
    full = ['disk:' + d['path'] for d in metrics.get('disks') or [] if isinstance(d, dict) and d.get('path') and d['used_percent'] >= thresholds['disk']]
    for key, value, limit, label, keys in (('disk', disk, thresholds['disk'], 'disk', full or ['disk:' + p for p in paths]),
                                           ('memory', memory, thresholds['memory'], 'memory', ['memory'])):
        if value >= limit and not flags.get(key):
            flags[key] = True
            found.append(Finding('warn', f'{name}: {label} is {value:.0f}% full (alert threshold {limit}%)', keys))
        elif value < limit - 5 and flags.get(key):
            flags[key] = False
            found.append(Finding('recovered', f'{name}: {label} is back down to {value:.0f}%', ['disk:' + p for p in paths] if key == 'disk' else keys))
    return found


def cpu_heat(entry, name, data, thresholds):
    """The CPU crossing its temperature threshold, announced once, and once when it is 5 °C back under it."""
    reading = ((data or {}).get('metrics') or {}).get('cpu_temp')
    value = reading.get('celsius') if isinstance(reading, dict) else None
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return []
    flags, limit = entry.setdefault('flags', {}), thresholds.get('cpu_temp', 85)
    if value >= limit and not flags.get('cpu_temp'):
        flags['cpu_temp'] = True
        return [Finding('warn', f'{name}: CPU is at {value:.0f} °C (alert threshold {limit} °C): check its fan, dust and airflow', 'temp')]
    if value < limit - 5 and flags.get('cpu_temp'):
        flags['cpu_temp'] = False
        return [Finding('recovered', f'{name}: CPU is back down to {value:.0f} °C', 'temp')]
    return []


def mounts(entry, name, data, watch):
    """A disk /etc/fstab expects that is not mounted (unplugged, failed, not mounted yet), announced once; and when it is back.

    A server whose ATS predates this check reports no mounts and so never raises it."""
    listed = ((data or {}).get('metrics') or {}).get('mounts')
    if not watch.get('mounts', True) or not isinstance(listed, list):
        entry.pop('missing', None)
        return []
    found, before = [], entry.get('missing', [])
    missing = {m['path']: m for m in listed if not m.get('mounted')}
    for path, m in missing.items():
        if path not in before:
            found.append(Finding('warn', f"{name}: disk {path}{' (' + m['source'] + ')' if m.get('source') else ''} is not mounted; /etc/fstab expects it", 'mount:' + path))
    expected = {m['path'] for m in listed}
    for path in before:
        if path not in missing and path in expected:
            found.append(Finding('recovered', f'{name}: disk {path} is mounted again', 'mount:' + path))
    entry['missing'] = sorted(missing)
    return found


CLEARED = {'failing': 'SMART no longer says it is failing', 'critical': 'the critical warning cleared', 'worn': 'wear is below 90%',
           'selftest': 'its latest self-test passed', 'hot': 'its temperature is back to normal'}


def health(entry, name, data, watch):
    """SMART problems on a server's disks: each announced when it first appears, again whenever a failure counter rises
    (more bad sectors: the disk is getting worse), and once when it clears. A disk that is asleep keeps what it last
    reported, and a server without smartmontools (or with an older ATS) says nothing."""
    listed = ((data or {}).get('metrics') or {}).get('smart')
    if not watch.get('smart', True) or not isinstance(listed, list):
        entry.pop('smart', None)
        return []
    found, before, after = [], entry.get('smart', {}), {}
    for disk in listed:
        if not isinstance(disk, dict):
            continue
        ident = str(disk.get('serial') or disk.get('device'))[:60]
        if not disk.get('available', True):
            if ident in before:
                after[ident] = before[ident]
            continue
        label, old, now = f"{name}: disk {disk.get('model') or 'unknown'} ({disk.get('device')})", before.get(ident, {}), {}
        for problem in disk.get('problems') or []:
            if not isinstance(problem, dict) or not isinstance(problem.get('key'), str):
                continue
            key, value = problem['key'], problem.get('value')
            now[key] = value
            advice = ': back up what is on it and plan to replace it' if problem.get('level') == 'bad' else ''
            if key not in old:
                found.append(Finding('warn', f"{label} {problem.get('text')}{advice}", 'smart:' + str(disk.get('device')), 'bad' if problem.get('level') == 'bad' else 'warn'))
            elif key in ats_status.WEAR_TEXT and isinstance(value, int) and isinstance(old[key], int) and value > old[key]:
                found.append(Finding('warn', f"{label} is getting worse: {problem.get('text')} (was {old[key]}){advice}", 'smart:' + str(disk.get('device'))))
        for key in old:
            if key not in now:
                found.append(Finding('recovered', f"{label}: {CLEARED.get(key, 'no longer reports ' + ats_status.WEAR_TEXT.get(key, key))}", 'smart:' + str(disk.get('device'))))
        after[ident] = now
    entry['smart'] = after
    return found


def linux(entry, name, data, watch, now):
    """Linux security updates that have waited for days: announced once, and once when they are in. A server whose ATS does not look says nothing."""
    found = (data or {}).get('linux')
    if not watch.get('linux', True) or not isinstance(found, dict):
        return []
    flags, n, since = entry.setdefault('flags', {}), found.get('security') or 0, found.get('since')
    if n and since and now - since > PATIENCE and not flags.get('linux'):
        flags['linux'] = True
        return [Finding('warn', f"{name}: {n} Linux security update{'s' * (n != 1)} {'have' if n != 1 else 'has'} waited for {int((now - since) // 86400)} days. Install them in Settings > This server", 'linux:security', 'warn')]
    if not n and flags.get('linux'):
        flags['linux'] = False
        return [Finding('recovered', f'{name}: its Linux security updates are installed', 'linux:security', 'warn')]
    return []


def safely(probe, server):
    """One server's check, whatever happens: an unexpected error is that server's failure, never the whole cycle's."""
    try:
        return probe(server)
    except Exception as exc:
        return False, None, f'The check could not run: {type(exc).__name__}'


def probe_all(store, summaries, probe, workers=4):
    """Check every connected Global at once, so a few unreachable ones cannot push a cycle past its interval."""
    from concurrent.futures import ThreadPoolExecutor
    ids = [s['id'] for s in summaries if not s['local'] and s['paired'] and s['connected'] and not s['revocation_pending']]
    if not ids:
        return {}
    servers = {sid: store.server(sid) for sid in ids}
    with ThreadPoolExecutor(max_workers=min(workers, len(ids))) as pool:
        return dict(zip(ids, pool.map(lambda sid: safely(probe, servers[sid]), ids)))


def watches(entry, name, data, watch, quiet=lambda key: False):
    """Things a server's own collector found: newly failed systemd units and newly raised alerts, and when they clear.

    Each is announced once. Units the operator chose to ignore are never announced. A server that has never been
    checked before announces whatever is already wrong, once, so existing problems are not silent.
    """
    if not data or data.get('legacy'):
        return []
    found, seen = [], entry.setdefault('seen', {'units': [], 'alerts': {}})
    ignore = set(watch['ignore_units'])
    units = [u for u in (data.get('host') or {}).get('failed_units') or [] if u not in ignore] if watch['failed_units'] else []
    new = [u for u in units if u not in seen['units'] and not quiet('unit:' + u)]       # a muted unit is not announced
    gone = [u for u in seen['units'] if u not in units and u not in ignore and not quiet('unit:' + u)]
    if new:
        found.append(('warn', f"{name}: {len(new)} failed service{'s' if len(new) != 1 else ''}: " + ', '.join(new[:5]) + (f' and {len(new) - 5} more' if len(new) > 5 else '')))
    if gone:
        found.append(('recovered', f"{name}: no longer failed: " + ', '.join(gone[:5])))
    # A muted unit is not remembered as announced, so it is announced if it is still failed when its mute ends.
    seen['units'] = [u for u in units if u in seen['units'] or not quiet('unit:' + u)]
    alerts = {a['key']: a for a in data.get('alerts') or [] if a.get('kind') in watch['kinds']}
    for key, alert in alerts.items():
        if key not in seen['alerts']:
            found.append(Finding('warn', f"{name}: {alert['kind']} problem with {alert['name']}: {alert['message']}", f"alert:{alert['kind']}:{alert['name']}"))
    for key, old in seen['alerts'].items():
        if key not in alerts:
            found.append(Finding('recovered', f"{name}: {old['kind']} problem with {old['name']} cleared", f"alert:{old['kind']}:{old['name']}"))
    seen['alerts'] = {key: {'name': a['name'], 'kind': a['kind']} for key, a in alerts.items()}
    # Update access: announced when a server can no longer fetch its own code, not weeks later when someone presses Update.
    if isinstance(data.get('updates'), dict):        # None until that server's first background check finishes
        blocked = {b['part']: b for b in update_blocks(data)}
        label = {'ats': 'ATS', 'companion': 'Monitor companion'}
        for part, block in blocked.items():
            if part not in seen.get('updates', []):
                found.append(Finding('warn', f"{name}: Update would fail for its {label[part]}: {block['error']}", f'update:{part}', tone='warn'))
        for part in seen.get('updates', []):
            if part not in blocked:
                found.append(Finding('recovered', f"{name}: Update can fetch its {label[part]} again", f'update:{part}', tone='warn'))
        seen['updates'] = sorted(blocked)
    return found


def announcement(item):
    """A finder's (kind, message) and its issue keys, as keyword arguments for record()."""
    kind, message = item
    return {'kind': kind, 'message': message, 'keys': getattr(item, 'keys', None), 'tone': getattr(item, 'tone', 'bad')}


def present_keys(data):
    """The issue keys, of the kinds this watcher can see, that a server's status shows right now."""
    metrics, keys = (data or {}).get('metrics') or {}, set()
    keys.update('unit:' + u for u in ((data or {}).get('host') or {}).get('failed_units') or [] if isinstance(u, str))
    keys.update(f"alert:{a.get('kind')}:{a.get('name')}" for a in (data or {}).get('alerts') or [] if isinstance(a, dict))
    keys.update('mount:' + m['path'] for m in metrics.get('mounts') or [] if isinstance(m, dict) and m.get('path') and not m.get('mounted'))
    keys.update('smart:' + str(d.get('device')) for d in metrics.get('smart') or [] if isinstance(d, dict) and (d.get('problems') or not d.get('available', True)))
    keys.update('linux:' + k for k in ('security', 'restart') if ((data or {}).get('linux') or {}).get(k))
    return keys


def cycle(store, now=None, probe=probe, send=ats_notify.send, local=None, ops_db=None):
    now = int(now or time.time())
    if local is None:
        local = lambda: ats_status.collect(ats_adapter.separate(), ops_db=ops_db)
    config = ats_notify.load(store)
    thresholds, watch = config['thresholds'], config['watch']
    state = store.kv_get('fleet_state', {})
    events = store.kv_get('fleet_events', [])
    announcements = []

    mutes = ats_mutes.load(store, now)

    def record(kind, server_id, name, message, keys=None, tone='bad'):
        # A muted issue is still written to the history (marked muted), but it is not sent to the alert channels.
        quiet = ats_mutes.muted(mutes, server_id, keys, tone)
        events.append(dict({'at': now, 'server_id': server_id, 'name': name, 'kind': kind, 'message': message}, **({'muted': True} if quiet else {})))
        if not quiet:
            announcements.append((kind, name, message))
        # The finders remember what they announced, so a warning muted for 1h would otherwise never be sent at all.
        # Hold it until its mute ends (then send it, below) or the issue clears.
        listed = [keys] if isinstance(keys, str) else list(keys or [])
        entry = state.get(server_id)
        if entry is not None and listed:
            held = [h for h in entry.get('held', []) if not set(h['keys']) & set(listed)]
            if quiet and kind == 'warn':
                held.append({'keys': listed, 'tone': tone, 'name': name, 'message': message})
            entry['held'] = held[-50:]

    def release_held():
        for server_id, entry in state.items():
            due = [h for h in entry.get('held', []) if not ats_mutes.muted(mutes, server_id, h['keys'], h['tone'])]
            entry['held'] = [h for h in entry.get('held', []) if h not in due]
            for h in due:
                record('warn', server_id, h['name'], 'Still unresolved now that its mute has ended: ' + h['message'], h['keys'], h['tone'])

    def forget_fixed(server_id, data, down=False):
        """End the "until fixed" mutes of issues this watcher can see and that are gone."""
        try:
            if down:
                return ats_mutes.observe(store, server_id, ['reachable'], ['reachable'], now)
            if not data or data.get('legacy'):
                return ats_mutes.observe(store, server_id, [], ['reachable'], now)
            ats_mutes.observe(store, server_id, present_keys(data), ats_mutes.WATCHED, now)
        except Exception as exc:                # never let this cost the cycle its saved state
            log.warning('Muted issues could not be updated: %s', type(exc).__name__)

    def observe(entry, name, data, sid=None):
        """What a server's status says, and its compact metrics. A malformed answer (another ATS version, a partial
        reply) costs that server its details for one cycle; it must never stop the whole cycle from being saved."""
        try:
            entry['metrics'] = compact(data, now)
            return resources(entry, name, data, thresholds) + cpu_heat(entry, name, data, thresholds) + mounts(entry, name, data, watch) + health(entry, name, data, watch) + linux(entry, name, data, watch, now) \
                + watches(entry, name, data, watch, quiet=lambda key: ats_mutes.muted(mutes, sid, key, 'warn'))
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            log.warning('Fleet status from %s could not be read: %s', name, type(exc).__name__)
            return []

    summaries = store.servers()
    probed = probe_all(store, summaries, probe)
    seen = set()
    for summary in summaries:
        sid, name = summary['id'], summary['name']
        seen.add(sid)
        entry = state.setdefault(sid, {'status': 'unknown', 'fails': 0, 'since': now, 'last_alert': 0})
        entry['name'] = name
        if summary['local']:
            try:
                data = local()
            except Exception:
                continue
            entry.update(status='up', fails=0, last_ok=now, error=None)
            for item in observe(entry, name, data, sid):
                record(server_id=sid, name=name, **announcement(item))
            forget_fixed(sid, data)
            continue
        if not summary['paired'] or not summary['connected'] or summary['revocation_pending']:
            entry.update(status='disabled', fails=0, error=None)
            continue
        ok, data, error = probed[sid]
        if ok:
            was = entry['status']
            entry.update(fails=0, last_ok=now, error=None)
            if was != 'up':
                entry.update(status='up', since=now)
            if was == 'down':
                record('recovered', sid, name, f'{name} is reachable again', 'reachable')
            for item in observe(entry, name, data, sid):
                record(server_id=sid, name=name, **announcement(item))
            forget_fixed(sid, data)
        else:
            entry['fails'] += 1
            entry['error'] = error
            if entry['fails'] >= thresholds['failures'] and entry['status'] != 'down':
                entry.update(status='down', since=now, last_alert=now)
                record('down', sid, name, f"{name} is unreachable after {entry['fails']} failed checks: {error}", 'reachable')
            elif entry['status'] == 'down' and now - entry.get('last_alert', 0) >= REPEAT_DOWN:
                entry['last_alert'] = now
                record('still_down', sid, name, f"{name} has been down since {time.strftime('%Y-%m-%d %H:%M', time.localtime(entry['since']))}: {error}", 'reachable')
            if entry['status'] == 'down':
                forget_fixed(sid, None, down=True)
    for gone in set(state) - seen:
        del state[gone]
    release_held()
    store.kv_set('fleet_state', state)
    store.kv_set('fleet_events', events[-MAX_EVENTS:])
    if announcements and any(config['enabled'].values()):
        worst = 'down' if any(k in ('down', 'still_down') for k, _, _ in announcements) else 'warn' if any(k == 'warn' for k, _, _ in announcements) else 'recovered'
        title = 'ATS: ' + (announcements[0][1] if len(announcements) == 1 else f'{len(announcements)} fleet changes')
        outcome = send(config, title, '\n'.join(m for _, _, m in announcements), worst)
        store.kv_set('fleet_notify', {'at': now, 'outcome': outcome})
    return announcements


def snapshot(store, probe=probe, local=None, workers=4, now=None, ops_db=None):
    """Probe every server right now and return what was found, without saving state or sending alerts.

    The Monitor's Refresh button uses this, so it never competes with the daemon's watcher over saved state.
    """
    from concurrent.futures import ThreadPoolExecutor
    now = int(now or time.time())
    if local is None:
        local = lambda: ats_status.collect(ats_adapter.separate(), ops_db=ops_db)
    result, jobs = {}, []
    for summary in store.servers():
        sid = summary['id']
        if summary['local']:
            try:
                result[sid] = {'status': 'up', 'error': None, 'metrics': compact(local(), now)}
            except Exception:
                result[sid] = {'status': 'unknown', 'error': 'This server could not read its own status', 'metrics': None}
        elif not summary['paired'] or not summary['connected'] or summary['revocation_pending']:
            result[sid] = {'status': 'disabled', 'error': None, 'metrics': None}
        else:
            jobs.append(sid)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for sid, (ok, data, error) in zip(jobs, pool.map(lambda sid: safely(probe, store.server(sid)), jobs)):
            result[sid] = {'status': 'up' if ok else 'down', 'error': error, 'metrics': compact(data, now) if ok else None}
    return result


async def worker(store=None, ops_db=None):
    store = store or cluster.Store()
    while True:
        try:
            await asyncio.to_thread(cycle, store, None, probe, ats_notify.send, None, ops_db)
        except Exception:
            log.exception('Fleet check failed')
        await asyncio.sleep(INTERVAL)


async def backup_worker(store=None):
    store = store or cluster.Store()
    while True:
        try:
            await asyncio.to_thread(ats_registry_backup.run_scheduled, store)
        except Exception:
            log.exception('Registry backup failed')
        await asyncio.sleep(3600)
