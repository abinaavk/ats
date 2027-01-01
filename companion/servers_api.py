"""Primary-only server registry and explicit selected-target routing."""
import json
import re
import sqlite3
import time
from flask import Blueprint, current_app, g, jsonify, request
import security
from cluster_support import CONTROL, Store, remote, MAX_BODY, registry, TransportError

bp = Blueprint('cluster', __name__)


def explain(exc, fallback, where=''):
    """The operator-facing reason for a failure, and a server-side log line without secrets.

    ATS validators and the signed transport write their own messages and never put a
    key, signature or remote response in them, so those are shown. Anything else
    (file, database or library errors) is logged by type only and replaced by `fallback`.
    """
    code = getattr(exc, 'code', None) if isinstance(exc, TransportError) else None
    if isinstance(exc, sqlite3.IntegrityError):
        text = str(exc)
        reason = ('Another server already uses this name.' if 'servers.name' in text else
                  'Another server already uses this HTTPS address.' if 'servers.domain' in text else
                  'That service on that server already has a webhook mapping. Delete the existing one first.' if 'routes.service' in text else
                  'That repository is already mapped. Delete the existing mapping first.' if 'routes.repository' in text else None)
    elif isinstance(exc, ValueError) and str(exc):
        reason = str(exc)[:300]
    else:
        reason = None
    current_app.logger.warning('servers_api %s failed: %s%s', where or request.endpoint,
                               reason or type(exc).__name__, f' [{code}]' if code else '')
    return (reason or fallback), code


HOST_FIELDS = ('cpu', 'ram', 'swap', 'load', 'uptime', 'cores', 'disk_root', 'disk_storage', 'disks', 'mounts', 'cpu_temp',
               'internet', 'dns', 'cloudflare', 'tunnels', 'smart', 'timestamp')
# What an ATS from before these existed answers to is not a refusal but a broken adapter. It is told apart by the question (remote_host.py
# of today says so itself, as "unsupported").
NEWER_ROUTES = ('/api/manage/databases', '/api/manage/log', '/api/manage/pushes')


def host_from_overview(server):
    """The "This server" figures of a Global whose Monitor companion predates /api/host, taken from its /api/overview (a
    superset). Without this, the panel's failed request marked the whole Global offline. Fields the older companion does not
    collect (disk health, temperature, expected disks) are simply absent. Update the companion to get them."""
    result = remote(server, {'kind': 'http', 'method': 'GET', 'path': '/api/overview', 'body': None})
    body = result.get('body') if isinstance(result.get('body'), dict) else {}
    if result.get('status') != 200:
        return result
    return {'status': 200, 'body': dict({k: body[k] for k in HOST_FIELDS if k in body}, companion_outdated=True)}


def initialize(app):
    app.register_blueprint(bp)
    import activity
    activity.install(app)

    @app.before_request
    def selected_target():
        # security.init_app's authentication hook was registered first.
        if not getattr(g, 'auth', None) or not request.path.startswith('/api/'):
            return
        from remote_host import allowed
        if not allowed(request.path):
            return
        if request.path.startswith(('/api/manage/balance/', '/api/manage/move/', '/api/manage/copy/')):
            # These answers can hold a tunnel's secret or a site's data. The Monitor asks for them itself (balance.py, moves.py); a browser never may.
            return jsonify(ok=False, error='Not found', code='notfound'), 404
        try:
            # Read-only discovery must not create a registry for legacy installations.
            store = registry(Store)
            node = store.node() if store else None
            sid = request.headers.get('X-ATS-Target')
            # Legacy local clients work only until an operator enables the registry.
            if not node:
                if sid:
                    raise ValueError('Server registry has not been configured')
                return
            if CONTROL and not sid:
                return jsonify(ok=False, code='no_server', error='Choose a server first.' if store.servers() else
                               'No server has joined this Monitor yet. Add one in Settings, Servers.'), 503
            server = store.server(sid)
            if request.method != 'GET':
                if request.headers.get('X-Requested-With') != 'ats-monitor' or not security.same_origin():
                    return jsonify(error='Cross-origin operation rejected'),403
            if request.content_length and request.content_length > MAX_BODY:
                return jsonify(error='Request body too large'),413
            if server['local']:
                return
            import access
            body = access.body() or request.get_json(silent=True)
            if request.method == 'POST' and isinstance(body, dict) and 'github_repo' in body and \
                    re.fullmatch(r'/api/manage/services(/[A-Za-z0-9_-]{1,64}/redeploy)?', request.path):
                # The Global's Monitor has no GitHub token: resolve the picked repository here, before forwarding.
                import github_api
                try:
                    body = github_api.apply_to_body(body)
                except github_api.GithubError as error:
                    return jsonify(ok=False, error=str(error), code=error.code), error.status
            # A new site is updated by pushes from the start: the Monitor adds the webhook, unless asked not to.
            webhook = CONTROL
            if request.method == 'POST' and request.path == '/api/manage/services' and isinstance(body, dict) and 'webhook' in body:
                body = dict(body)
                webhook = body.pop('webhook') is not False and CONTROL
            if isinstance(body, dict) and body.get('auto_update') is False:
                webhook = False
            result = None
            if CONTROL:
                import outbox
                result = outbox.handle(store, server, request.method, request.full_path.rstrip('?'), body, request.get_json(silent=True))      # changes are jobs
            try:
                result = result or remote(server, {'kind':'http', 'method':request.method,
                    'path':request.full_path.rstrip('?'), 'body':body})
            except TransportError as exc:
                if exc.code in ('adapter', 'transport') and 'adapter failed' in str(exc) and request.path.startswith(NEWER_ROUTES):
                    return jsonify(ok=False, code='unsupported', error=f"ATS on {server['name']} is too old for this. Update it in Settings, Servers."), 422
                if request.path != '/api/host':
                    raise
                result = host_from_overview(server)
            if request.method == 'POST' and request.path == '/api/manage/services' and result['status'] == 202 and result['body']['data'].get('status') not in ('waiting', 'confirm') and webhook and g.account and g.account['admin']:
                import push_api
                push_api.connect_when_deployed(current_app._get_current_object(), server, body['name'], result['body']['data']['job_id'], g.account)
            return jsonify(result['body']),result['status']
        except (ValueError, OSError, sqlite3.Error) as exc:
            reason, code = explain(exc, 'Selected server is unavailable or invalid.', 'selected target')
            # In control mode there is no Local that an operation could have gone to by mistake.
            return jsonify(ok=False, error=reason if CONTROL else reason + ' No operation was sent to Local.', code=code),503


def existing():
    """The registry, only if it already exists: a request about a server must never create /etc/ats/cluster.sqlite3."""
    store = registry(Store)
    if store is None:
        raise ValueError('No server registry on this Monitor; configure it with "ATS server configure" first')
    return store


@bp.route('/api/servers', methods=['GET','POST'])
def servers():
    try:
        store = registry(Store)
        node = store.node() if store else None
    except (OSError,sqlite3.Error):
        return jsonify(error='Server registry is not readable; check operator setup'),503
    if not node or node['role'] not in ('local', 'monitor'):
        return jsonify(error='Configure the primary Local with ATS server configure first'),503
    if request.method == 'GET':
        try:
            with store.db() as db:
                rows = db.execute('SELECT repository,server_id,service,branch FROM routes ORDER BY repository').fetchall()
        except sqlite3.Error:
            rows = []
        mapped = {}
        for row in rows:  # repository, service and branch only: the webhook secret never leaves the registry
            mapped.setdefault(row['server_id'], []).append(
                {'repository': row['repository'], 'service': row['service'], 'branch': row['branch']})
        listed = [dict(item, mappings=mapped.get(item['id'], [])) for item in store.servers()]
        if node['role'] == 'monitor':
            # Global-only: every server is paired, none is "this server". Say how each one is reached.
            import ats_cluster
            for item in listed:
                seen, protocol = store.agent_seen(item['id'])
                item['connection'] = 'outbound' if seen and time.time() - seen < ats_cluster.AGENT_FRESH else ('inbound' if item['domain'] else 'waiting')
                item['last_seen'] = int(seen) if seen else None
            first = next((item['id'] for item in listed if item['paired'] and item['connected']), listed[0]['id'] if listed else None)
            return jsonify(servers=listed, primary_id=first, webhook=None, mode='monitor', monitor={'id': node['id'], 'name': node['name']})
        return jsonify(servers=listed, primary_id=node['id'], webhook=node.get('webhook'), mode='local')
    error = guard()
    if error:
        return error
    value = request.get_json(silent=True)
    if not isinstance(value, dict):
        return jsonify(error='Expected a pairing object'),400
    try:
        store.pair(value.get('id'), value.get('name'), value.get('domain'), value.get('secret'))
        return jsonify(ok=True)
    except (ValueError, OSError, sqlite3.Error) as exc:
        reason, code = explain(exc, 'Check identity, HTTPS domain, credentials and duplicate names/domains.', 'pair')
        return jsonify(error='Pairing failed: ' + reason, code=code),400


@bp.post('/api/servers/join-code')
def join_code():
    """A one-time code and the command a new server runs to join this Monitor (control mode only)."""
    error = guard()
    if error:
        return error
    value = request.get_json(silent=True) or {}
    try:
        store = existing()
        node = store.node()
        if not node or node['role'] != 'monitor':
            raise ValueError('Join codes need a Monitor in control mode (MONITOR_CONTROL_DB); pair with an HTTPS address and pairing code instead')
        minutes = value.get('minutes', 30)
        label = (value.get('name') or '').strip() or None
        code, expires = store.make_join_code(minutes if isinstance(minutes, int) and not isinstance(minutes, bool) else 30, label)
    except (ValueError, OSError, sqlite3.Error) as exc:
        reason, code_ = explain(exc, 'Could not make a join code.', 'join code')
        return jsonify(error=reason, code=code_), 400
    import os as _os
    import versions                            # until ATS has a published version, the installer takes its main branch
    url = (_os.environ.get('MONITOR_PUBLIC_URL') or request.host_url).rstrip('/')
    if url.startswith('http://') and not _os.environ.get('MONITOR_PUBLIC_URL'):
        url = 'https://' + url[len('http://'):]
    security.record('join_code_created', label or '')
    return jsonify(ok=True, code=code, expires=int(expires), monitor=url,
                   command=f"sudo python3 app.py server join --monitor {url} --code {code}",
                   installer=f"curl -fsSL https://ats.abinaavk.com/install.sh | sudo bash -s -- ats{"" if versions.released(store) else " --from-git"} --monitor {url} --code {code}")


def guard():
    token = security.digest('csrf:'+getattr(g,'auth_token',''))
    if not security.same_origin() or not security.same_secret(request.headers.get('X-CSRF-Token',''), token):
        return jsonify(error='Security token invalid; refresh and retry'),403
    if request.content_length and request.content_length>MAX_BODY:
        return jsonify(error='Request too large'),413


@bp.patch('/api/servers/<sid>')
def update_server(sid):
    error = guard()
    if error:
        return error
    value = request.get_json(silent=True)
    if not isinstance(value, dict):
        return jsonify(error='Expected server name and HTTPS API origin'),400
    try:
        existing().update_server(sid, value.get('name'), value.get('domain'))
        return jsonify(ok=True)
    except (ValueError, OSError, sqlite3.Error) as exc:
        reason, code = explain(exc, 'Check the name, HTTPS origin and Global connectivity.', 'update')
        return jsonify(error='Server update failed: ' + reason + ' Existing settings were preserved.', code=code),400


@bp.post('/api/servers/<sid>/credentials')
def replace_credentials(sid):
    error = guard()
    if error:
        return error
    value = request.get_json(silent=True)
    if not isinstance(value, dict):
        return jsonify(error='Expected server ID, name, HTTPS origin and pairing secret'),400
    try:
        store = registry(Store)
        if not store or not hasattr(store, 'replace_credentials'):
            return jsonify(error='Update ATS on Local before replacing credentials'),503
        store.replace_credentials(sid, value.get('id'), value.get('name'),
                                  value.get('domain'), value.get('secret'))
        return jsonify(ok=True, server_id=value['id'])
    except (ValueError, OSError, sqlite3.Error, KeyError) as exc:
        reason, code = explain(exc, 'Verify the new Global ID, key and HTTPS origin.', 'replace credentials')
        return jsonify(error='Credential update failed: ' + reason + ' Existing pairing and routes were preserved.', code=code),400


@bp.post('/api/servers/<sid>/<action>')
def connection(sid, action):
    error = guard()
    if error:
        return error
    try:
        existing().connection(sid,action)
        return jsonify(ok=True)
    except (ValueError,OSError,sqlite3.Error) as exc:
        messages = {'disconnect': 'Disconnect failed. Check the Local registry permissions and server identity.',
                    'reconnect': 'Reconnect failed. Check that ATS is running on that server.' if CONTROL else
                                 'Reconnect failed. Check that the Global daemon, HTTPS tunnel and pairing credentials are valid.',
                    'revoke': 'Revocation could not be confirmed, so the server may still have its key.' if CONTROL else
                              'Revocation could not be confirmed. Keep this server disconnected and rotate credentials on Global before pairing again.'}
        reason, code = explain(exc, '', action)
        base = messages.get(action, 'Invalid connection action')
        return jsonify(error=base + (' Reason: ' + reason if reason else ''), code=code),400


@bp.get('/api/servers/<sid>/removal')
def removal(sid):
    """What removing a Global deletes here (its webhook mappings and mutes), shown before the operator confirms."""
    try:
        store = existing()
        if not hasattr(store, 'removal'):
            return jsonify(error='Update ATS on this server to remove servers from here'),503
        return jsonify(store.removal(sid))
    except (ValueError, OSError, sqlite3.Error) as exc:
        reason, code = explain(exc, 'This server could not be read from the registry.', 'removal')
        return jsonify(error=reason, code=code),400


@bp.post('/api/servers/<sid>/remove')
def remove(sid):
    """Remove a Global: ATS revokes its key on the Global, then forgets it, its webhook mappings and its mutes here.

    The body is {"name": <the server name typed by the operator>, "force": bool}. When the Global cannot confirm the
    revocation nothing changes and the answer is 409 with force_offered, so the page can offer "Remove anyway"."""
    error = guard()
    if error:
        return error
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or not isinstance(body.get('name'), str):
        return jsonify(error='Type the server name to confirm'),400
    force = body.get('force') is True
    try:
        store = existing()
        if not hasattr(store, 'remove'):
            return jsonify(error='Update ATS on this server to remove servers from here'),503
        result = store.remove(sid, body['name'], force=force)
    except TransportError as exc:
        reason, code = explain(exc, 'The Global could not revoke its key. Nothing was removed.', 'remove')
        return jsonify(error=reason, code=code, force_offered=True),409
    except (ValueError, OSError, sqlite3.Error) as exc:
        reason, code = explain(exc, 'The server could not be removed. Nothing was changed.', 'remove')
        return jsonify(error=reason, code=code),400
    key = {True: 'key revoked', False: 'key NOT revoked (removed anyway)', None: 'no key saved'}[result.get('revoked')]
    security.record('server_removed', f"{result.get('name')} · {key} · {result.get('routes', 0)} mappings · {result.get('mutes', 0)} mutes")
    return jsonify(result)


@bp.get('/api/servers/<sid>/health')
def health(sid):
    try:
        server=existing().server(sid)
        result = {'management_ready': True}
        if not server['local']:
            result = remote(server,{'kind':'health'})
        return jsonify(status='online',server_id=sid,management_ready=result.get('management_ready'),terminal=result.get('terminal'),terminal_reason=result.get('terminal_reason',''))
    except (ValueError,OSError,sqlite3.Error) as exc:
        reason, code = explain(exc, 'Check the Global daemon and HTTPS tunnel.', 'health')
        return jsonify(status='offline',server_id=sid,error=reason,code=code),503


@bp.get('/api/servers/<sid>/test')
def test_server(sid):
    """Step-by-step connection test: signed health, adapter readiness, then a real service read."""
    try:
        server = existing().server(sid)
    except (ValueError, OSError, sqlite3.Error):
        return jsonify(error='Unknown server'), 404
    steps = []

    def step(name, action):
        started = time.monotonic()
        try:
            value, ok, detail = action(), True, ''
        except (ValueError, OSError, sqlite3.Error) as exc:
            value, ok = None, False
            detail, _ = explain(exc, 'The check could not be completed.', 'test ' + name)
        steps.append({'name': name, 'ok': ok, 'ms': int((time.monotonic() - started) * 1000), 'detail': detail})
        return value

    if server['local']:
        steps.append({'name': 'Local control point', 'ok': True, 'ms': 0, 'detail': 'Monitor runs on this server; no network hop.'})
    elif not server['secret']:
        steps.append({'name': 'Saved credentials', 'ok': False, 'ms': 0, 'detail': 'Access was revoked. Pair this server again with a fresh pairing file.'})
    elif not server['connected']:
        steps.append({'name': 'Connection setting', 'ok': False, 'ms': 0, 'detail': 'Disconnected: no requests are sent. Use Reconnect when ready.'})
    else:
        health = step('Signed health over HTTPS', lambda: remote(server, {'kind': 'health'}))
        if health is not None:
            ready = health.get('management_ready') is True
            steps.append({'name': 'Monitor adapter', 'ok': ready, 'ms': 0, 'detail': '' if ready else
                          'Missing on that server. Update ATS there, which brings it, or run "sudo python3 app.py server setup --apply" on an older one.'})
            if ready:
                def read():
                    result = remote(server, {'kind': 'http', 'method': 'GET', 'path': '/api/manage/services'})
                    if result.get('status') != 200:
                        raise ValueError('The Global answered HTTP %s to a service list.' % result.get('status'))
                    return result
                step('Service read through the adapter', read)
    return jsonify(ok=all(item['ok'] for item in steps), steps=steps, checked=int(time.time()))
