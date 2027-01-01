"""Fleet operations on the primary Local: overview, updates, key rotation, pairing codes, webhook mappings,
alert channels and registry backups. Every route is Local-only, needs the anti-CSRF token for changes, and
never returns a key, token or webhook secret (a new mapping's secret is returned once, on creation).
"""
import hashlib
import http.client
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
import urllib.error
import urllib.request

from concurrent.futures import ThreadPoolExecutor

from flask import Blueprint, current_app, g, jsonify, request

import activity
import phone_alerts
import security
import servers_api
from cluster_support import CONTROL, TransportError, registry, remote

bp = Blueprint('fleet', __name__)
REFRESH_GAP = 5
_refresh = {'at': 0.0, 'lock': threading.Lock()}
REPO = re.compile(r'[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}\Z')
SERVICE = re.compile(r'[A-Za-z0-9_-]{1,64}\Z')
BRANCH = re.compile(r'[A-Za-z0-9][A-Za-z0-9._/-]{0,99}\Z')


class Unavailable(Exception):
    """This Local's ATS is too old (or not set up) for the requested feature."""


def local():
    """(store, node) for a configured primary Local, or raise."""
    try:
        store = registry(servers_api.Store)
        node = store.node() if store else None
    except (OSError, sqlite3.Error):
        raise Unavailable('The server registry is not readable; check the operator setup.')
    if not node or node['role'] not in ('local', 'monitor'):
        raise Unavailable('Configure the primary Local with "server configure" first.')
    return store, node


def ats(*names):
    """Import optional ATS modules; an older ATS on this Local gets a message that says what to do."""
    try:
        return [__import__(name) for name in names] if len(names) > 1 else __import__(names[0])
    except ImportError:
        raise Unavailable('This Monitor manages servers only and has no such feature of its own.' if CONTROL else
                          'Update ATS on this Local server (git pull, then restart ATS) to use this feature.')


def offload(function, *args, **kwargs):
    try:
        from gevent import get_hub
    except ImportError:
        return function(*args, **kwargs)

    def run():
        # Carry an expected failure back to the caller instead of letting the thread pool print it as a crash.
        try:
            return True, function(*args, **kwargs)
        except Exception as exc:
            return False, exc
    ok, value = get_hub().threadpool.apply(run)
    if not ok:
        raise value
    return value


def guarded(handler):
    """Wrap a route: CSRF for changes, Local-only, and operator-readable failures."""
    def wrapper(*args, **kwargs):
        if request.method != 'GET':
            error = servers_api.guard()
            if error:
                return error
        try:
            return handler(*args, **kwargs)
        except Unavailable as exc:
            return jsonify(error=str(exc)), 503
        except (ValueError, OSError, sqlite3.Error) as exc:
            reason, code = servers_api.explain(exc, 'The operation could not be completed.', handler.__name__)
            return jsonify(error=reason, code=code), 400
    wrapper.__name__ = handler.__name__
    return wrapper


def body(required=True):
    """The JSON object the browser sent. Anything else (a list, a number, text) is a 400, never a crash."""
    value = request.get_json(silent=True)
    if value is None and not required:
        return {}
    if not isinstance(value, dict):
        raise ValueError('Expected a JSON object')
    return value


# ── overview ────────────────────────────────────────────────────────────────
_HASH = re.compile(r'^[0-9a-f]{7,40}$')
_ancestry = {}
_ancestry_lock = threading.Lock()


def _git_ok(repo, *args):
    """(exit code, output) of a read-only git command in `repo`, or (None, '') when git cannot run there."""
    import subprocess
    try:
        r = subprocess.run(['git', '-c', f'safe.directory={repo}', '-C', str(repo), *args], capture_output=True, text=True,
                           timeout=5, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return None, ''
    return r.returncode, r.stdout.strip()


def behind(repo, theirs, ours):
    """True only when commit `theirs` (a Global's short hash) is strictly older than this server's checkout `ours` or the
    origin branch this checkout knows: then an Update really brings something.

    Comparing hashes for equality flagged a Global that had just updated itself from GitHub to a commit newer than this
    server's checkout: "Update available" stayed after every Update, which said "already current". A commit this checkout
    does not know is newer than anything here (or from elsewhere), so it is not called behind either."""
    if not ours or not isinstance(theirs, str) or not theirs or ours.startswith(theirs) or theirs.startswith(ours):
        return False
    if not repo or not _HASH.match(theirs):
        return True                                        # no checkout to ask: a different version is all that is known
    key = (str(repo), theirs, ours)
    with _ancestry_lock:
        if key in _ancestry:
            return _ancestry[key]
    code, full = _git_ok(repo, 'rev-parse', '--verify', '--quiet', theirs + '^{commit}')
    if code is None:
        found = theirs != ours[:len(theirs)]               # no git here: fall back to "different means behind"
    elif code or not full:
        found = False                                      # unknown here: newer than this checkout, never behind it
    else:
        targets = [ours]
        for ref in ('origin/main', 'origin/HEAD'):
            rc, sha = _git_ok(repo, 'rev-parse', '--verify', '--quiet', ref + '^{commit}')
            if rc == 0 and sha:
                targets.append(sha)
        found = any(full != t and _git_ok(repo, 'merge-base', '--is-ancestor', full, t)[0] == 0 for t in dict.fromkeys(targets))
    with _ancestry_lock:
        if len(_ancestry) > 500:
            _ancestry.clear()
        _ancestry[key] = found
    return found


def built_version(folder):
    """The version written into a container image when it was built (docker/version.py), or {}."""
    try:
        value = json.loads((Path(folder) / 'build.json').read_text())
    except (OSError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def update_reasons(metrics, mine, monitor, ats_repo=None, monitor_repo=None):
    """Why a Global should be updated: its ATS is older than this one's, or cannot tell its version (an ATS that cannot read
    its own checkout, or one too old to report it), or its Monitor companion is older than this Monitor. An old companion
    is what leaves Deploys & health and the resource figures of a Global empty, so it counts as much as ATS.
    A Global on the same or a newer commit is current: nothing is listed for it."""
    found = []
    if metrics.get('legacy'):
        return ['ATS there is too old to report its version']
    # A newer ATS looks at its own origin (or releases) and says what an Update would bring. That beats comparing with the code
    # beside this Monitor, which in control mode is not ATS at all.
    waiting = metrics.get('update_waiting')
    waiting = waiting if isinstance(waiting, dict) else {}
    if not metrics.get('ats'):
        found.append('ATS there cannot tell its version')
    elif 'ats' in waiting:
        if waiting['ats'] and waiting['ats'] != metrics['ats']:
            found.append(f"ATS {metrics['ats']} → {waiting['ats']}")
    elif mine.get('short') and behind(ats_repo, metrics['ats'], mine.get('commit') or mine['short']):
        found.append(f"ATS {metrics['ats']} → {mine['short']}")
    if waiting.get('companion') and metrics.get('companion') and waiting['companion'] != metrics['companion']:
        found.append(f"Monitor companion {metrics['companion']} → {waiting['companion']}")
    elif 'companion' not in waiting and monitor.get('short') and metrics.get('companion') and behind(monitor_repo, metrics['companion'], monitor.get('commit') or monitor['short']):
        found.append(f"Monitor companion {metrics['companion']} → {monitor['short']}")
    return found

@bp.get('/api/fleet')
@guarded
def overview():
    store, node = local()
    status = ats('ats_status')
    ats_repo, monitor_repo = Path(status.__file__).resolve().parent, Path(__file__).resolve().parent
    mine = {} if CONTROL else status.repo_info(ats_repo)      # in control mode those modules are this Monitor's own copies
    monitor = status.repo_info(monitor_repo)          # this Monitor: what a Global's companion should run
    built = {} if monitor.get('available') else built_version(monitor_repo)      # in a container: no git, so its version is only shown
    state = store.kv_get('fleet_state', {})
    now = time.time()
    servers = []
    for summary in store.servers():
        entry = state.get(summary['id']) or {}
        metrics = entry.get('metrics') or {}
        reasons = [] if not metrics or summary['local'] and not metrics.get('update_waiting') else update_reasons(metrics, mine, monitor, ats_repo, monitor_repo)
        here = local_update_state() if summary['local'] else {}
        # The watcher looks once a minute. Whether a server is disconnected is known here and now, so the list doesn't wait for it.
        on, seen = summary['local'] or summary['connected'] and summary['paired'], entry.get('status', 'unknown')
        shown = 'disabled' if not on else 'unknown' if seen == 'disabled' else seen
        servers.append({'id': summary['id'], 'name': summary['name'], 'local': bool(summary['local']), 'domain': summary['domain'],
                        'status': shown, 'since': entry.get('since'), 'error': entry.get('error'),
                        'last_ok': entry.get('last_ok'), 'metrics': metrics or None, 'legacy': bool(metrics.get('legacy')),
                        'outdated': bool(reasons), 'outdated_reasons': reasons, 'version_known': bool(mine or metrics.get('update_waiting')),
                        'updatable': bool(here.get('available') if summary['local'] else summary['connected'] and summary['paired']),
                        'restart_needed': bool(here.get('stale'))})
    last = max((s['metrics']['at'] for s in servers if s['metrics']), default=None)
    return jsonify(servers=servers, events=list(reversed(store.kv_get('fleet_events', [])[-30:])),
                   current={'short': mine.get('short'), 'subject': mine.get('subject'), 'companion': monitor.get('short') or built.get('short')},
                   watcher={'last_run': last, 'stale': last is None or now - last > 180, 'interval': 60})


@bp.post('/api/fleet/refresh')
@guarded
def refresh():
    store, _ = local()
    fleet = ats('ats_fleet')
    with _refresh['lock']:
        wait = REFRESH_GAP - (time.time() - _refresh['at'])
        if wait > 0:
            return jsonify(error=f'Just refreshed; wait {int(wait) + 1} seconds.'), 429
        _refresh['at'] = time.time()
    found = offload(fleet.snapshot, store)
    return jsonify(ok=True, servers=found)


# ── updates and key rotation ─────────────────────────────────────────────────
@bp.post('/api/servers/<sid>/update')
@guarded
def update_global(sid):
    store, _ = local()
    value = body(False)
    targets = value.get('targets', 'both')
    if targets not in ('ats', 'companion', 'both'):
        raise ValueError('Choose ats, companion or both')
    back = value.get('back', False)
    if not isinstance(back, bool):
        raise ValueError('back must be true or false')
    server = store.server(sid)
    if back and not (((store.kv_get('fleet_state', {}).get(sid) or {}).get('metrics') or {}).get('versions') or {}).get('ats', {}).get('previous'):
        raise ValueError(f"{server['name']} has no earlier version to go back to")      # and an ATS from before this would update instead
    if back:
        targets = 'ats'
    more = {'back': True} if back else {}
    if server['local']:
        return update_local(server, more)
    if CONTROL:
        import outbox
        if outbox.knows_jobs(store, server):                 # as a job: it goes on, or waits, when the connection is lost
            asked = request.headers.get('X-ATS-Job') or outbox.new_id()
            if not outbox.JOB.fullmatch(asked):
                raise ValueError('X-ATS-Job must be 16 hex characters')
            who = {'account': g.account['id'], 'key': None, 'via': g.who.via}
            reply = outbox.forward(store, server, 'POST', '/api/manage/ats/update', {'targets': targets, **more}, asked, who)
            # An ATS that systemd does not run cannot be updated from outside its daemon: that one is asked itself, below.
            old_way = reply['body'].get('code') == 'unsupported'
            if not old_way:
                security.record('server_updated', activity.describe(server['name'], 'the version before' if back else '', status=reply['status']))
            if reply['status'] >= 400 and not old_way:
                return jsonify(error=reply['body'].get('error') or 'The update failed'), reply['status']
            if not old_way:
                return jsonify(ok=True, result=reply['body']['data'], pending=reply['status'] == 202)
    try:
        result = remote(server, {'kind': 'update', 'targets': targets, 'restart': True, **more}, timeout=100)
    except TransportError as exc:
        if exc.code == 'adapter' and 'Unsupported request kind' in str(exc):
            raise ValueError('That Global runs an older ATS that cannot update itself. Update it once by hand (git pull and restart ATS); after that this button works.')
        raise
    changed = [name for name in ('ats', 'companion') if (result.get(name) or {}).get('changed')]
    security.record('server_updated', activity.describe(server['name'], ', '.join(changed) or 'already current'))
    return jsonify(ok=True, result=result)


def own_unit():
    """This Monitor's systemd service ('monitor.service'), read from its cgroup, or None outside systemd."""
    try:
        with open('/proc/self/cgroup') as handle:
            for line in handle:
                leaf = line.strip().rsplit('/', 1)[-1]
                if re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9@_.:-]{0,127}\.service', leaf):
                    return leaf
    except OSError:
        pass
    return None


def local_update_state():
    """{'available', 'stale'} for this server's own row: whether its ATS can update itself from here, and whether the
    ATS daemon still runs older code than its checkout (pulled by hand, never restarted). Never raises."""
    try:
        module = ats('ats_update')
    except Exception:
        return {'available': False, 'stale': False}
    if not hasattr(module, 'local_update'):
        return {'available': False, 'stale': False}
    try:
        return {'available': True, 'stale': bool(module.local_state().get('stale'))}
    except Exception:
        return {'available': True, 'stale': False}


def update_local(server, more=None):
    """Update ATS on this server through its root-only CLI; systemd restarts ATS and this Monitor a few seconds after
    the reply, so the page reconnects by itself."""
    import manage_api
    unit = own_unit()
    try:
        # Called directly, not through offload(): under gevent, subprocess is already cooperative, and a threadpool thread
        # cannot start one at all ("child watchers are only available on the default loop").
        result = manage_api.ats_call('ats.update', {'also_restart': [unit] if unit else [], **(more or {})}, timeout=300)
    except manage_api.ApiError as exc:
        text = str(exc.error or '')
        if 'unknown op' in text.lower() or 'unsupported' in text.lower():
            raise ValueError('ATS on this server is older than this button. Update it once by hand '
                             '(git pull in the ATS folder, then sudo systemctl restart ats monitor); after that this button works.') from None
        raise ValueError(text[:300] or 'ATS could not update itself on this server.') from None
    changed = [label for key, label in (('ats', 'ats'), ('monitor', 'this Monitor')) if (result.get(key) or {}).get('changed')]
    security.record('server_updated', activity.describe(server['name'], ', '.join(changed) or 'already current')
                    + (' · restarting' if result.get('restart') else ''))
    return jsonify(ok=True, result=dict(result, local=True, restart=bool(result.get('restart'))))


@bp.post('/api/servers/<sid>/rotate')
@guarded
def rotate(sid):
    store, _ = local()
    result = store.rotate_global(sid)
    security.record('server_key_rotated', activity.describe(store.server(sid)['name']))
    return jsonify(ok=True, grace_seconds=result['grace_seconds'])


@bp.post('/api/servers/pair-code')
@guarded
def pair_with_code():
    store, _ = local()
    value = body()
    store.pair_by_code(value.get('domain'), value.get('code'), value.get('name') or None)
    security.record('server_paired_with_code', activity.describe(str(value.get('name') or value.get('domain'))[:100]))
    return jsonify(ok=True)


# ── webhook mappings ────────────────────────────────────────────────────────
def hook_address(node):
    """Where Git hosts send pushes: this Monitor itself in control mode, else the primary Local's receiver (None without one)."""
    if node['role'] == 'monitor':
        import push_api
        return push_api.address()
    return f"https://{node['webhook']}/webhook" if node.get('webhook') else None


def mapping_row(store, repository):
    with store.db() as db:
        row = db.execute('SELECT * FROM routes WHERE repository=? COLLATE NOCASE', (repository,)).fetchone()
    if not row:
        raise ValueError('No such mapping')
    return dict(row)


@bp.post('/api/servers/<sid>/mappings')
@guarded
def create_mapping(sid):
    store, node = local()
    value = body()
    repository, service, branch = value.get('repository'), value.get('service'), value.get('branch') or 'main'
    if not isinstance(repository, str) or not REPO.fullmatch(repository.strip()):
        raise ValueError('Enter the repository as owner/name, for example your-name/site')
    if not isinstance(service, str) or not SERVICE.fullmatch(service):
        raise ValueError('Enter the service name exactly as it appears on that server')
    if not isinstance(branch, str) or not BRANCH.fullmatch(branch) or '..' in branch:
        raise ValueError('That branch name is not valid')
    secret = secrets.token_hex(32)
    store.mapping(repository.strip(), sid, service, branch, secret)
    server = store.server(sid)
    security.record('webhook_mapping_created', activity.describe(server['name'], f'{repository.strip().lower()} → {service}'))
    return jsonify(ok=True, repository=repository.strip().lower(), secret=secret, payload_url=hook_address(node), content_type='application/json',
                   events='Just the push event')


# ── a Global service's webhook, as its Git & Webhook tab shows it ─────────────
# The Local receives GitHub's deliveries for every server, so the URL and secret of a service on a Global live here. The tab
# shows them like a Local service's (reveal, copy, rotate) and connects the service in one click: the repository and branch
# are read from the service on that Global, never typed.
def _global_service(store, sid, service):
    if not isinstance(service, str) or not SERVICE.fullmatch(service):
        raise ValueError('Invalid service name')
    server = store.server(sid)
    if server['local']:
        raise ValueError('This is for services on a Global server; a Local service has its own webhook settings')
    return server


def _hook(store, node, sid, service):
    with store.db() as db:
        row = db.execute('SELECT repository,branch,secret FROM routes WHERE server_id=? AND service=?', (sid, service)).fetchone()
    where = hook_address(node)
    return {'payload_url': where and (where if node['role'] == 'monitor' else f'{where}/{service}'), 'mapped': bool(row),
            'repository': row['repository'] if row else None, 'branch': row['branch'] if row else None,
            'secret': row['secret'] if row else None}


@bp.get('/api/servers/<sid>/webhook/<service>')
@guarded
def global_hook(sid, service):
    store, node = local()
    _global_service(store, sid, service)
    return jsonify(ok=True, data=_hook(store, node, sid, service))


@bp.post('/api/servers/<sid>/webhook/<service>')
@guarded
def global_hook_change(sid, service):
    store, node = local()
    server = _global_service(store, sid, service)
    action = body().get('action')
    if action == 'connect':
        reply = offload(remote, server, {'kind': 'http', 'method': 'GET', 'path': f'/api/manage/services/{service}'}, timeout=60)
        data = (reply.get('body') or {}).get('data') if isinstance(reply.get('body'), dict) else None
        if reply.get('status') != 200 or not isinstance(data, dict):
            raise ValueError(f"{server['name']} could not read the service {service}: " + str(((reply.get('body') or {}).get('error')) or 'no answer')[:200])
        from cluster_support import clone_repository
        try:
            repository = clone_repository(data.get('repo_url', ''))
        except ValueError:
            raise ValueError(f'{service} on {server["name"]} has no owner/name repository address, so its pushes cannot be matched')
        branch = data.get('branch') or 'main'
        if mapping_row_or_none(store, repository):
            raise ValueError(f'{repository} is already mapped to another service. Delete that mapping under Settings → Servers first')
        store.mapping(repository, sid, service, branch, secrets.token_hex(32))
        security.record('webhook_mapping_created', activity.describe(server['name'], f'{repository.lower()} → {service}'))
    elif action == 'rotate':
        if not store.set_mapping_secret(sid, service, secrets.token_hex(32)):
            raise ValueError('This service is not connected yet; connect it first')
        security.record('service_webhook_secret_changed', activity.describe(server['name'], service))
    else:
        raise ValueError('Choose connect or rotate')
    return jsonify(ok=True, data=_hook(store, node, sid, service))


def mapping_row_or_none(store, repository):
    with store.db() as db:
        return db.execute('SELECT * FROM routes WHERE repository IN (?,?) COLLATE NOCASE', (repository, repository + '.git')).fetchone()


@bp.delete('/api/mappings/<owner>/<name>')
@guarded
def delete_mapping(owner, name):
    store, _ = local()
    repository = f'{owner}/{name}'
    row = mapping_row(store, repository)
    store.unmap(repository)
    security.record('webhook_mapping_deleted', activity.describe(store.server(row['server_id'])['name'], f"{row['repository']} → {row['service']}"))
    return jsonify(ok=True)


def deliver(url, headers, payload, timeout=10):
    """POST a signed test event to this Local's public webhook address. Redirects are never followed."""
    class Stop(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    request_ = urllib.request.Request(url, data=payload, headers=headers, method='POST')
    try:
        with urllib.request.build_opener(Stop).open(request_, timeout=timeout) as response:
            return response.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except http.client.HTTPException as exc:          # something answered, but not with HTTP: say so instead of a 500
        raise ValueError(f'{url} did not answer with HTTP ({type(exc).__name__}). Check the tunnel route for the webhook host.') from None


@bp.post('/api/mappings/<owner>/<name>/test')
@guarded
def test_mapping(owner, name):
    """Send a signed GitHub 'ping' through the same checks as a real delivery. It never deploys anything."""
    store, node = local()
    routing = ats('ats_routing')
    row = mapping_row(store, f'{owner}/{name}')
    steps = []

    def step(label, action):
        started = time.monotonic()
        try:
            detail = action() or ''
            ok = True
        except (ValueError, OSError, PermissionError, ConnectionError, sqlite3.Error, TransportError) as exc:
            ok, detail = False, servers_api.explain(exc, 'The check could not be completed.', 'mapping test ' + label)[0]
        steps.append({'name': label, 'ok': ok, 'ms': int((time.monotonic() - started) * 1000), 'detail': detail})
        return ok

    payload = json.dumps({'zen': 'ATS test delivery', 'hook_id': 0, 'repository': {'full_name': row['repository']}}).encode()
    signature = 'sha256=' + hmac.new(row['secret'].encode(), payload, hashlib.sha256).hexdigest()
    headers = {'X-Hub-Signature-256': signature, 'X-GitHub-Event': 'ping', 'X-GitHub-Delivery': 'ats-test-' + secrets.token_hex(8),
               'Content-Type': 'application/json', 'User-Agent': 'ATS-Monitor-Test/1'}

    def accepted():
        routing.route(store, '/webhook', {k.lower(): v for k, v in headers.items()}, payload)
        return 'The signature, repository and destination all match the mapping.'

    def public():
        where = hook_address(node)
        if not where:
            raise ValueError('This Local has no webhook host configured.')
        status = offload(deliver, where, headers, payload)
        if status != 200:
            raise ValueError(f"{where} answered HTTP {status}; GitHub's deliveries would fail the same way. " +
                             ('Something in front of the Monitor (a Cloudflare Access page or bot protection) has to let /webhook through.'
                              if node['role'] == 'monitor' else 'Check the tunnel route for the webhook host and that ATS is running.'))
        return f'{where} answered 200.'

    target = store.server(row['server_id'])

    def reachable():
        if target['local']:
            return 'The mapping points at this server itself.'
        if not target['connected']:
            raise ValueError('That server is disconnected in Monitor; reconnect it first.')
        remote(target, {'kind': 'health'})

    def matches(service):
        """The checks the destination makes on a real delivery: same repository, same branch, auto update on."""
        from cluster_support import clone_repository
        try:
            actual = clone_repository(service.get('repo_url') or '')
        except ValueError:
            actual = None
        if not actual or actual.lower() != row['repository'].lower():
            raise ValueError(f"“{row['service']}” deploys {actual or 'a repository without an owner/name address'}, not {row['repository']}. "
                             'Deliveries would be refused; fix the mapping or the service.')
        if service.get('branch') != row['branch']:
            raise ValueError(f"The mapping tracks branch {row['branch']}, but “{row['service']}” deploys {service.get('branch')}. "
                             'Deliveries would be refused; fix the mapping or the service.')
        if service.get('auto_update') is False or service.get('auto_update') == 0:
            return f"“{row['service']}” exists and matches, but its automatic updates are off: pushes are recorded without deploying."
        return f"“{row['service']}” exists, deploys {actual} from {row['branch']}, and updates automatically."

    def service_exists():
        if target['local']:
            import manage_api
            try:
                service = manage_api.ats_call('services.get', {'name': row['service']})
            except manage_api.ApiError as exc:
                if exc.code == 'notfound':
                    raise ValueError(f"This server has no service named “{row['service']}”. Deliveries would be accepted and then fail.")
                raise ValueError(str(exc.error)[:200])
            return matches(service)
        result = remote(target, {'kind': 'http', 'method': 'GET', 'path': '/api/manage/services/' + row['service']})
        if result.get('status') == 404:
            raise ValueError(f"That server has no service named “{row['service']}”. Deliveries would be accepted and then fail.")
        if result.get('status') != 200:
            raise ValueError(f"The server answered HTTP {result.get('status')} when asked for that service.")
        body = result.get('body') if isinstance(result.get('body'), dict) else {}
        return matches(body.get('data') if isinstance(body.get('data'), dict) else {})

    if step('Mapping and signature', accepted):
        step('Public webhook address', public)
    if step('Destination server reachable', reachable):
        step('Service exists and matches the mapping', service_exists)
    security.record('webhook_mapping_tested', activity.describe(store.server(row['server_id'])['name'], f"{row['repository']} → {row['service']}"))
    return jsonify(ok=all(item['ok'] for item in steps), steps=steps)


# ── muted issues ────────────────────────────────────────────────────────────
# One list in the Local's registry for every device: the Overview hides a muted issue and the fleet watcher does not send
# its alert. ATS's ats_mutes owns the rules (durations, "until fixed", validation).
def _server_name(store, server_id):
    try:
        return store.server(server_id)['name']
    except ValueError:
        raise ValueError('Unknown server')


@bp.get('/api/mutes')
@guarded
def mutes_get():
    store, _ = local()
    return jsonify(mutes=ats('ats_mutes').load(store))


@bp.post('/api/mutes')
@guarded
def mutes_add():
    store, _ = local()
    value = body()
    name = _server_name(store, value.get('server_id'))
    mute = ats('ats_mutes').add(store, value.get('server_id'), value.get('key'), value.get('duration'), value.get('label'), value.get('tone'))
    security.record('issue_muted', activity.describe(name, (mute['label'] or mute['key'])[:120] + (' until fixed' if mute['until'] == 'fixed' else f" for {value.get('duration')}")))
    return jsonify(ok=True, mute=mute)


@bp.delete('/api/mutes')
@guarded
def mutes_remove():
    store, _ = local()
    value = body()
    key = value.get('key')
    if key is not None and not isinstance(key, str):
        raise ValueError('Invalid issue key')
    name = _server_name(store, value.get('server_id'))
    removed = ats('ats_mutes').remove(store, value.get('server_id'), key)
    security.record('issue_unmuted', activity.describe(name, key or 'every muted issue'))
    return jsonify(ok=True, removed=removed)


@bp.post('/api/mutes/seen')
@guarded
def mutes_seen():
    """The issues the Overview shows for one server right now: ends "until fixed" mutes of issues gone for ten minutes."""
    store, _ = local()
    value = body()
    present = value.get('present')
    if not isinstance(present, list) or len(present) > 500 or not all(isinstance(k, str) and len(k) <= 200 for k in present):
        raise ValueError('present must be a list of issue keys')
    _server_name(store, value.get('server_id'))
    return jsonify(ok=True, ended=ats('ats_mutes').observe(store, value.get('server_id'), present))


# ── AI access ───────────────────────────────────────────────────────────────
# What AI sessions (Claude Code, Codex... as the ai_user) may do with this server's services through `ats-ai`, and the
# requests waiting for the owner's approval. ATS's ats_ai_access owns the rules, the queue and the socket.
#
# In control mode each server keeps its own rules and queue, so they are read and changed on the server the page has selected
# (?server=ID), over the signed channel. Waiting requests are collected from every connected server.
_AI_REQUEST = re.compile(r'^[0-9a-f]{12}$')
_AI_PENDING_SECONDS = 10
_ai_pending = {'at': 0.0, 'items': [], 'lock': threading.Lock()}


def _ai_ask(server, action, timeout=20, **values):
    try:
        return offload(remote, server, dict(values, kind='ai.access', action=action), timeout=timeout)
    except TransportError as exc:
        if getattr(exc, 'code', '') in ('adapter', 'failed') and ('Unsupported' in str(exc) or 'Global operation failed' in str(exc)):
            raise Unavailable(f"Update ATS on {server['name']} to manage its AI access from here.")
        raise


def _ai_server(store):
    sid = request.args.get('server')
    if not sid:
        raise Unavailable('Choose a server first: each server has its own AI access rules.')
    return store.server(sid)


def _ai_waiting(store):
    """Requests waiting for the owner on every connected server. Kept for a few seconds: every open page asks for them."""
    with _ai_pending['lock']:
        if time.monotonic() - _ai_pending['at'] < _AI_PENDING_SECONDS and _ai_pending['at']:
            return _ai_pending['items']
        _ai_pending['at'] = time.monotonic()           # others get the previous list while this one is asking
    found = []

    def ask(server):
        try:
            data = remote(server, {'kind': 'ai.access', 'action': 'pending'}, timeout=5)
        except (TransportError, ValueError, OSError):
            return []                                  # offline, or an older ATS: its own rules still decide there
        return [dict(item, server=server['id'], server_name=server['name']) for item in data.get('pending') or [] if isinstance(item, dict)]

    def ask_all(servers):
        with ThreadPoolExecutor(max_workers=8) as pool:
            return [item for items in pool.map(ask, servers) for item in items]
    servers = [store.server(s['id']) for s in store.servers() if s['paired'] and s['connected']]
    if servers:
        found = offload(ask_all, servers)
    _ai_pending['items'] = found
    return found


def _ai_forget():
    _ai_pending['at'] = 0.0


@bp.get('/api/ai-access')
@guarded
def ai_access_get():
    store, _ = local()
    if CONTROL:
        server = _ai_server(store)
        return jsonify(dict(_ai_ask(server, 'get'), server=server['name'],
                            elsewhere=[item for item in _ai_waiting(store) if item['server'] != server['id']]))
    mod = ats('ats_ai_access')
    return jsonify(policy=mod.load(store), never=getattr(mod, 'NEVER', None), requests=mod.history(store)[:80], ask_timeout=mod.ASK_TIMEOUT,
                   groups=[{'id': g, 'label': label, 'operations': list(ops)} for g, (label, ops) in mod.GROUPS.items()],
                   socket=os.path.exists(os.path.join(mod.SOCKET_DIR, mod.SOCKET_NAME)))


@bp.get('/api/ai-access/pending')
@guarded
def ai_access_pending():
    """Polled by every open Monitor page, so an approval request shows wherever the owner is."""
    store, _ = local()
    if CONTROL:
        return jsonify(pending=_ai_waiting(store))
    try:
        mod = __import__('ats_ai_access')
    except ImportError:
        return jsonify(pending=[])
    return jsonify(pending=mod.pending(store))


@bp.put('/api/ai-access')
@guarded
def ai_access_set():
    store, _ = local()
    where = ''
    if CONTROL:
        server = _ai_server(store)
        saved = _ai_ask(server, 'set', policy=body())
        before, policy, where = saved['before'], saved['policy'], ' on ' + server['name']
    else:
        mod = ats('ats_ai_access')
        before = mod.load(store)
        policy = mod.save(store, body())
    changed = [f"{k} {before['rules'][k]} → {v}" for k, v in policy['rules'].items() if before['rules'][k] != v]
    if before['enabled'] != policy['enabled']:
        changed.insert(0, 'turned on' if policy['enabled'] else 'turned off')
    security.record('ai_access_changed', (', '.join(changed)[:240] or 'saved unchanged') + where)
    return jsonify(ok=True, policy=policy)


@bp.post('/api/ai-access/requests/<rid>')
@guarded
def ai_access_decide(rid):
    if not _AI_REQUEST.match(rid):
        raise ValueError('Unknown request')
    store, _ = local()
    value = body()
    if not isinstance(value.get('approve'), bool):
        raise ValueError('approve must be true or false')
    if CONTROL:
        item = _ai_ask(_ai_server(store), 'decide', id=rid, approve=value['approve'])['request']
        _ai_forget()
    else:
        item = ats('ats_ai_access').decide(store, rid, value['approve'], 'Monitor')
    security.record('ai_request_approved' if value['approve'] else 'ai_request_denied',
                    activity.describe(item.get('service') or 'server', item.get('op')))
    return jsonify(ok=True, request=item)


# ── alert channels ──────────────────────────────────────────────────────────
@bp.get('/api/alerts')
@guarded
def alerts_get():
    store, _ = local()
    notify = ats('ats_notify')
    return jsonify(config=notify.mask(notify.load(store)), last=store.kv_get('fleet_notify'), phones=phone_alerts.phones())


@bp.put('/api/alerts')
@guarded
def alerts_put():
    store, _ = local()
    notify = ats('ats_notify')
    saved = notify.save(store, body())
    security.record('alerts_changed', 'on for ' + (', '.join(k for k, v in saved['enabled'].items() if v) or 'no channel'))
    return jsonify(ok=True, config=saved)


@bp.post('/api/alerts/test')
@guarded
def alerts_test():
    store, _ = local()
    notify = ats('ats_notify')
    channel = body().get('channel')
    if channel == 'phone':
        phone_alerts.keep(store, 'ATS test alert', 'If you can read this, alerts from ATS reach this phone.', 'info')
        security.record('alert_tested', channel)
        return jsonify(ok=True, phones=phone_alerts.phones())
    config = notify.load(store)
    if not isinstance(channel, str) or channel not in config['enabled']:
        raise ValueError('Choose ntfy, telegram or webhook')
    config['enabled'] = {key: key == channel for key in config['enabled']}
    try:
        notify.validate(config)
    except ValueError as exc:
        raise ValueError(f'Save the {channel} settings first: {exc}')
    outcome = offload(notify.send, config, 'ATS test alert', 'If you can read this, alerts from ATS reach you.', 'info')
    security.record('alert_tested', channel)
    return jsonify(ok=all(v['ok'] for v in outcome.values()), outcome=outcome)


# ── registry backups ────────────────────────────────────────────────────────
def _restore_command(store):
    """How to put a backup back, for the kind of installation this is."""
    if store.node()['role'] != 'monitor':
        return 'sudo python3 app.py server restore --input FILE'
    start = 'docker compose exec monitor python docker/start.py' if os.path.exists('/.dockerenv') else f"sudo -u ats-monitor MONITOR_CONTROL_DB={store.path} python3 monitor_cli.py"
    return f'{start} restore --input {backups_folder(store)}/FILE'


def backups_folder(store):
    return ats('ats_registry_backup').directory(store, False)


@bp.get('/api/registry-backup')
@guarded
def backup_status():
    store, _ = local()
    backups = ats('ats_registry_backup')
    offsite = backups.offsite_status(store) if hasattr(backups, 'offsite_status') else {}
    destinations = [x['name'] for x in store.servers() if not x['local'] and x['paired'] and x['connected']]
    return jsonify(status=backups.status(store), items=backups.listing(store)[:10], directory=str(backups.directory(store, False)), restore=_restore_command(store),
                   offsite=list(offsite.values()), destinations=destinations,
                   passphrase_configured=bool(os.environ.get('ATS_REGISTRY_BACKUP_PASSPHRASE_FILE')))


@bp.post('/api/registry-backup')
@guarded
def backup_now():
    store, _ = local()
    backups = ats('ats_registry_backup')
    passphrase = body(False).get('passphrase') or None
    if passphrase is not None and (not isinstance(passphrase, str) or len(passphrase) < 8):
        raise ValueError('The passphrase must be at least 8 characters')
    made = offload(backups.create, store, None, passphrase)
    backups.prune(store)
    store.kv_set('registry_backup', {'at': made['at'], 'path': made['path'], 'size': made['size'], 'encrypted': made['encrypted'], 'error': None})
    security.record('registry_backup_created', 'encrypted' if made['encrypted'] else 'not encrypted')
    return jsonify(ok=True, name=made['path'].rsplit('/', 1)[-1], size=made['size'], encrypted=made['encrypted'])


@bp.post('/api/registry-backup/offsite')
@guarded
def backup_offsite():
    """Send an encrypted copy to every connected Global now. Unencrypted data never leaves this server."""
    store, _ = local()
    backups = ats('ats_registry_backup')
    if not hasattr(backups, 'push_offsite'):
        raise Unavailable('Update ATS on this Local server (git pull, then restart ATS) to use this feature.')
    passphrase = body(False).get('passphrase') or None
    if passphrase is not None and (not isinstance(passphrase, str) or len(passphrase) < 8):
        raise ValueError('The passphrase must be at least 8 characters')
    results = offload(backups.push_offsite, store, passphrase)
    sent = [r['server'] for r in results.values() if r['ok']]
    security.record('registry_backup_sent_offsite', 'to ' + (', '.join(sent) if sent else 'no server (all failed)'))
    return jsonify(ok=all(r['ok'] for r in results.values()), results=[{'server': r['server'], 'ok': r['ok'], 'error': r.get('error'), 'at': r['at']} for r in results.values()])


def initialize(app):
    app.register_blueprint(bp)
