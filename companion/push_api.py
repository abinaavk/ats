"""Pushes from GitHub, Forgejo and Gitea: this Monitor receives them itself and sends each to the server that runs the site.

    POST /webhook, /webhook/<service>     what a Git host calls (also /hooks...). No sign-in: the signature is the proof
    GET  /api/pushes                      the address, every connected repository and its last push
    POST /api/pushes/webhooks             look at the webhooks on the repositories, or put them right, when someone asks
    PUT  /api/pushes/settings             turn catching up on missed pushes on or off
    PUT  /api/pushes/checks               {mode, repository?}: wait for the checks at GitHub, for all or one (deploy_checks.py)
    POST /api/pushes/release              {repository}: "Deploy anyway" for a push that waits for its checks or is held

A delivery is checked and written down before it is answered (control/ats_routing.py). The control service then hands it to its
server and finds pushes that never arrived (control/ats_catchup.py). Only in control mode.

Old addresses: webhooks made for the receiver of an earlier setup keep working. The address moves with its tunnel route to a
second port (MONITOR_HOOKS_BIND), where nothing but the webhook path answers.
"""
import json
import os
import re
import threading
import time

from flask import Blueprint, current_app, g, jsonify, request

import cluster_support
import security
from api_keys import Rate

bp = Blueprint('push', __name__)

PATH = re.compile(r'/(?:webhook|hooks)(?:/[A-Za-z0-9_-]{1,64})?/?')
MAX_BODY = 2 * 1024 * 1024
PER_MINUTE = 120                         # from one address. GitHub stays far below it; what a flood displaces is caught up later
NOTED_PER_MINUTE = 5                     # refused deliveries written to the log, so that a stranger cannot fill it
EVENTS = ('X-GitHub-Event', 'X-Forgejo-Event', 'X-Gitea-Event', 'X-Gogs-Event')
rate = Rate()
_setting_up = threading.Lock()


def _monitor():
    """(store, node) of a Monitor in control mode, else (None, None)."""
    if not cluster_support.CONTROL:
        return None, None
    store = cluster_support.registry(cluster_support.Store)
    node = store.node()
    return (store, node) if node and node.get('role') == 'monitor' else (None, None)


def _plain(status, text, **headers):
    return text + '\n', status, dict({'Content-Type': 'text/plain; charset=utf-8'}, **headers)


class _Runtime:
    import logging as _logging
    logger = _logging.getLogger('monitor.webhooks')


# ── receiving ───────────────────────────────────────────────────────────────
@bp.route('/webhook', methods=['GET', 'POST'], strict_slashes=False)
@bp.route('/webhook/<service>', methods=['GET', 'POST'], strict_slashes=False)
@bp.route('/hooks', methods=['GET', 'POST'], strict_slashes=False)
@bp.route('/hooks/<service>', methods=['GET', 'POST'], strict_slashes=False)
def receive(service=None):
    store, _node = _monitor()
    if not store or not PATH.fullmatch(request.path):
        return _plain(404, 'Not found')
    if request.method != 'POST':
        return _plain(405, 'This address takes push webhooks from GitHub, Forgejo and Gitea.', Allow='POST')
    ip = security.client_ip()
    wait = rate.hit(('push', ip), PER_MINUTE, 60)
    if wait:
        return _plain(429, 'Too many deliveries', **{'Retry-After': str(wait)})
    if not any(request.headers.get(name) for name in EVENTS):
        return _plain(400, 'Not a webhook delivery')
    length = request.content_length
    if length is None or 'Transfer-Encoding' in request.headers:
        return _plain(411, 'Length required')
    if length > MAX_BODY:
        return _plain(413, 'Payload too large')
    request.max_content_length = MAX_BODY
    body = request.get_data(cache=False)
    if len(body) != length:
        return _plain(400, 'Incomplete delivery')
    import ats_routing
    g.started = time.monotonic()
    taken = ats_routing.take(_Runtime, store, request.path, {k.lower(): v for k, v in request.headers.items()}, body)
    if taken['noted'] and (taken['mapping'] or not rate.hit(('noted', ip), NOTED_PER_MINUTE, 60)):
        _note(store, taken)
    return _plain(taken['status'], taken['message'])


def _note(store, taken):
    """The delivery in Activity → Full log. A delivery whose signature is wrong names nothing it claims."""
    mapping = taken['mapping'] or {}
    try:
        server = store.server(mapping['server_id'])['name'] if mapping else None
        about = f"{mapping['repository']} {mapping['branch']} {(taken['commit'] or '')[:7]}".strip() + ' · ' if mapping else ''
        with security.database() as db:
            security.audit(db, 'push_received' if taken['status'] < 400 else 'push_refused', detail=about + taken['message'], actor_kind='webhook',
                           actor=mapping.get('repository') or 'Unknown sender', via='webhook', server_id=mapping.get('server_id'), server=server,
                           target=mapping.get('service'), status=taken['status'], ms=int((time.monotonic() - g.started) * 1000),
                           outcome='waiting' if taken['status'] == 202 else 'ok' if taken['status'] < 400 else 'denied',
                           job_id=taken['delivery'], error=taken['message'] if taken['status'] >= 400 else None)
    except Exception:
        current_app.logger.warning('A delivery could not be written to the log')        # the delivery itself is safe


def only_pushes(app):
    """The WSGI app of the second port: the webhook path and nothing else of the Monitor."""
    def serve(environ, start_response):
        path = environ.get('PATH_INFO', '')
        if PATH.fullmatch(path):
            return app(environ, start_response)
        text = b'ok\n' if path == '/health' else b'Not found\n'
        start_response('200 OK' if path == '/health' else '404 Not Found', [('Content-Type', 'text/plain'), ('Content-Length', str(len(text)))])
        return [text]
    return serve


def listen(app, bind):
    """Serve only_pushes on `bind` ("0.0.0.0:9999") inside the Monitor's own process. gunicorn.conf.py calls it."""
    from gevent.pywsgi import WSGIServer
    host, _, port = bind.rpartition(':')
    server = WSGIServer((host or '127.0.0.1', int(port)), only_pushes(app), log=None)
    server.start()
    return server


# ── addresses ───────────────────────────────────────────────────────────────
def address():
    """Where Git hosts send pushes: this Monitor's own address."""
    import public_url
    return public_url.base() + '/webhook'


def addresses(node):
    """The address, and the one an earlier setup used, which this Monitor answers for as well."""
    old = (node or {}).get('webhook')
    return [address()] + ([f'https://{old}/webhook'] if old else [])


# ── the page ────────────────────────────────────────────────────────────────
def _guard(change=True):
    if change and (request.headers.get('X-Requested-With') != 'ats-monitor' or not security.same_origin()):
        return jsonify(ok=False, error='missing X-Requested-With header', code='forbidden'), 403
    if _monitor()[0] is None:
        return jsonify(ok=False, error='The Monitor receives pushes itself in control mode. docs/docker.md says how to get there.', code='unsupported'), 409


@bp.get('/api/pushes')
def overview():
    error = _guard(change=False)
    if error:
        return error
    store, node = _monitor()
    names = {s['id']: s['name'] for s in store.servers()}
    with store.db() as db:
        rows = [dict(r) for r in db.execute('SELECT repository,server_id,service,branch FROM routes ORDER BY repository')]
        for row in rows:
            last = db.execute('SELECT at,ref,commit_id,result,message FROM webhook_events WHERE service=? AND (server_id=? OR server_id IS NULL) '
                              'ORDER BY id DESC LIMIT 1', (row['service'], row['server_id'])).fetchone()
            row.update(server=names.get(row['server_id'], 'Unknown server'), last=dict(last) if last else None)
    import ats_catchup
    import deploy_checks
    import github_api
    chosen, waiting = deploy_checks.settings(store), {r['repository']: r for r in deploy_checks.rows(store, 'held', 'pending', 'running')}
    for row in rows:
        row.update(checks=chosen['own'].get(row['repository'].lower()), waiting=waiting.get(row['repository'].lower()))
    found = addresses(node)
    return jsonify(ok=True, data={'address': found[0], 'old_address': found[1] if len(found) > 1 else None, 'connected': rows,
                                  'catch_up': ats_catchup.state(store), 'checks': chosen['mode'], 'github': bool(github_api._load().get('token'))})


@bp.get('/api/pushes/waiting')
def waiting():
    """Only the pushes that are not live yet: for a service's page and the Overview."""
    import deploy_checks
    store, _ = _monitor()                                    # every page asks this, so a Monitor without pushes says "none", not an error
    return jsonify(ok=True, data={'waiting': deploy_checks.rows(store, 'held', 'pending', 'running') if store else []})


@bp.put('/api/pushes/checks')
def checks():
    error = _guard()
    if error:
        return error
    import deploy_checks
    data = request.get_json(silent=True)
    store, _ = _monitor()
    if not isinstance(data, dict) or set(data) - {'mode', 'repository'} or not isinstance(data.get('repository', ''), str):
        return jsonify(ok=False, error='Unknown field', code='validation'), 400
    try:
        chosen = deploy_checks.choose(store, data.get('mode'), data.get('repository'))
    except ValueError as exc:
        return jsonify(ok=False, error=str(exc), code='validation'), 400
    security.record('push_checks_changed', f"{data.get('repository') or 'every repository'}: {data.get('mode') or 'like the others'}")
    return jsonify(ok=True, data=chosen)


@bp.post('/api/pushes/release')
def release():
    error = _guard()
    if error:
        return error
    import deploy_checks
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or set(data) != {'repository'} or not isinstance(data['repository'], str):
        return jsonify(ok=False, error='Say which repository', code='validation'), 400
    store, _ = _monitor()
    try:
        row = deploy_checks.release(store, data['repository'], (g.account or {}).get('name') or 'an administrator')
    except LookupError as exc:
        return jsonify(ok=False, error=str(exc), code='notfound'), 404
    security.record('push_released', f"{row['repository']} {row['commit'][:7]} without waiting for its checks", target=row['service'], server_id=row['server_id'])
    return jsonify(ok=True, data={'service': row['service']})


@bp.put('/api/pushes/settings')
def settings():
    error = _guard()
    if error:
        return error
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or set(data) != {'catch_up'} or not isinstance(data['catch_up'], bool):
        return jsonify(ok=False, error='catch_up must be true or false', code='validation'), 400
    store, _ = _monitor()
    import ats_catchup
    ats_catchup.turn(store, data['catch_up'])
    security.record('push_catch_up_turned_' + ('on' if data['catch_up'] else 'off'))
    return jsonify(ok=True, data=ats_catchup.state(store))


@bp.post('/api/pushes/webhooks')
def webhooks():
    """{"fix": false} looks at each repository's webhook; {"fix": true} adds the missing ones and moves the ones that still call an
    old address. {"repository": "owner/name"} limits it to one."""
    error = _guard()
    if error:
        return error
    import git_hosts
    data = request.get_json(silent=True)
    data = data if isinstance(data, dict) else {}
    if set(data) - {'fix', 'repository'} or not isinstance(data.get('fix', False), bool):
        return jsonify(ok=False, error='Unknown field', code='validation'), 400
    store, node = _monitor()
    with store.db() as db:
        rows = [dict(r) for r in db.execute('SELECT * FROM routes ORDER BY repository')]
    if data.get('repository') is not None:
        rows = [r for r in rows if r['repository'] == str(data['repository']).lower()]
        if not rows:
            return jsonify(ok=False, error='That repository is not connected', code='notfound'), 404
    if not _setting_up.acquire(blocking=False):
        return jsonify(ok=False, error='The webhooks are being looked at already. Try again in a moment.', code='busy'), 409
    try:
        found = addresses(node)
        results = []
        for row in rows:
            item = {'repository': row['repository'], 'service': row['service'], 'server': store.server(row['server_id'])['name']}
            try:
                url = repository_url(store, row)
                item['state'] = git_hosts.webhook_state(url, found)
                if data.get('fix') and item['state'] != 'right':
                    git_hosts.add_webhook(url, found[0], row['secret'], also=found[1:])
                    item.update(was=item['state'], state='right')
                    security.record('push_webhook_set', row['repository'], target=row['service'], server_id=row['server_id'], server=item['server'])
            except (git_hosts.GitError, ValueError, OSError) as exc:
                item.update(state='unknown', error=str(exc)[:300])
            results.append(item)
        return jsonify(ok=True, data={'address': found[0], 'webhooks': results})
    finally:
        _setting_up.release()


def repository_url(store, row):
    """The repository's full address, which only the server that deploys it knows: the mapping holds owner/name."""
    reply = cluster_support.remote(store.server(row['server_id']), {'kind': 'http', 'method': 'GET', 'path': '/api/manage/services/' + row['service']})
    body = reply.get('body') if isinstance(reply.get('body'), dict) else {}
    data = body.get('data') if isinstance(body.get('data'), dict) else {}
    if reply.get('status') != 200 or not data.get('repo_url'):
        raise ValueError(str(body.get('error') or f"{row['service']} was not found on its server")[:200])
    return re.sub(r'^(https?://)[^/@]*@', r'\1', data['repo_url'])


# ── a new site is updated by pushes from the start ──────────────────────────
def connect_when_deployed(app, server, name, job_id, account=None):
    """After a deploy asked for through this Monitor: wait for it, then route the repository's pushes to the service and add the
    webhook. What cannot be done (a Git host that is not connected) is in the log, and the service's Git & Webhook tab offers it."""
    import public_url
    base = public_url.base()

    def work():
        with app.test_request_context(base_url=base):                    # its address, for a Monitor that is not told one
            import git_hosts
            outcome, detail = 'failed', ''
            try:
                if not _deployed(server, job_id):
                    return
                store, _ = _monitor()
                url = repository_url(store, {'server_id': server['id'], 'service': name})
                reply = cluster_support.remote(server, {'kind': 'http', 'method': 'GET', 'path': '/api/manage/services/' + name})
                git_hosts.connect_service(url, server['id'], name, reply['body']['data'].get('branch') or 'main')
                outcome = 'ok'
            except (git_hosts.GitError, ValueError, OSError, KeyError, TypeError) as exc:
                detail = str(exc)[:300]
            except Exception as exc:
                app.logger.exception('Adding the webhook of a new service failed')
                detail = type(exc).__name__
            with security.database() as db:
                security.audit(db, 'push_webhook_set', account=account, target=name, server_id=server['id'], server=server['name'], outcome=outcome,
                               detail=('Pushes update it from now on' if outcome == 'ok' else 'Not added: ' + detail), error=detail or None)
    threading.Thread(target=work, daemon=True, name='push-connect').start()


def _deployed(server, job_id, limit=6 * 3600, pause=5):
    import outbox
    end, silent, store = time.monotonic() + limit, 0, cluster_support.Store()
    while time.monotonic() < end:
        time.sleep(pause)
        try:
            status = (outbox.view(store, server, job_id, 999999999) or outbox.look(server, job_id) or {}).get('status')
        except (ValueError, OSError):
            status = None
        if status in ('done', 'failed', 'cancelled', 'expired'):
            return status == 'done'
        silent = 0 if status else silent + 1
        if silent >= 24:
            return False
    return False
