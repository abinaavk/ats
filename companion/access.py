"""What each person, API key and connected app may do: the one check that every way in goes through.

The website, the Android app, the API (api_v1.py), the MCP server (mcp_server.py) and the live shells all end up here:

  * check() runs before every request, right after security.py found out who it is. The API and MCP do not call the operations
    themselves: they send the request through the app again, as the key's account, so it passes here like any other.
  * security.socket_authorized() is the same rule for the shells, which are for administrators only (and a
    limited one, on the servers where it was turned on for an account: limited_terminal.py).
  * filtered() goes over every answer to someone limited, so that a list holds only what they may see and no secret slips through.

A page that hides a button is a courtesy. Nothing here relies on it.

**Default: administrators only, signed in on the web or the app.** An endpoint nobody declared below cannot be used by a limited
account, nor by any API key. A new feature is therefore closed until its author says who may use it:

    import access
    access.declare('databases.create', access.database('create', body='name'))
    access.declare('reports.listing', access.SERVER, keep=lambda who, server, data: ...)      # a list needs `keep`

What can be allowed (the groups are the ones of ATS's AI access, so they mean the same everywhere): see GROUPS. A grant is for a
server, a service or a database on it (or all of them) and the groups. See docs/accounts.md.
"""
import json
import re

from flask import current_app, g, has_request_context, jsonify, redirect, request

import accounts

GROUPS = {
    'read': 'See it: status, settings, logs and history',
    'control': 'Start, stop, restart and back up',
    'deploy': 'Update to new code, change its source, roll back',
    'edit': 'Change settings and environment variables',
    'create': 'Make new ones',
    'delete': 'Delete, restore a backup over it, clear logs',
    'secrets': 'See passwords, tokens and the values of environment variables',
    'data': 'Look at the rows in its database, without changing them',
}
PEOPLE_ONLY = {'data'}         # never for an API key, a connected app or an AI, whatever account it belongs to
KEY_GROUPS = {k: v for k, v in GROUPS.items() if k not in PEOPLE_ONLY}
HIDDEN = '********'
THIS = 'this'                  # the server's id where no registry is set up: this Monitor manages only its own server
PUBLIC = {'login', 'static', 'pwa_worker', 'app_login', 'app_session', 'phone_alerts.new',
          'agent.join', 'agent.poll', 'agent.ai', 'agent.move', 'agent.backup', 'push.receive',          # each of these authorizes its own requests
          'oauth.protected_resource', 'oauth.server_metadata', 'oauth.register', 'oauth.token', 'oauth.revoke'}

# Who may use an endpoint, when it is not about one service or database.
ADMIN = 'admin'                # administrators, in the browser or the app
SELF = 'self'                  # everyone signed in: their own account, devices and password. Never an API key
SERVER = 'server'              # everyone (and every key) with something on the server the request is for; the answer is filtered
ANY = 'any'                    # everyone and every key; the answer is filtered


class Denied(Exception):
    def __init__(self, message='You do not have access to this.', status=403, code='forbidden', **extra):
        super().__init__(message)
        self.message, self.status, self.code, self.extra = message, status, code, extra


# ── who ─────────────────────────────────────────────────────────────────────
def actor():
    """Who is behind what is being done now, as ATS's log wants it. Outside a request it is the Monitor's own work."""
    if has_request_context():
        given = getattr(g, 'actor', None)               # on a server's side: the Monitor said so (remote_host.py)
        if given:
            return given
        who = getattr(g, 'who', None)
        if who:
            return {'kind': 'key' if who.key else 'person', 'name': who.label, 'via': who.via}
    return {'kind': 'system', 'name': 'Monitor', 'via': 'monitor'}


class Who:
    """A signed-in person, or an API key or connected app that acts for one and can never do more than they can."""

    def __init__(self, account, via='web', key=None, grants=None, call=None):
        self.account, self.via, self.key, self._grants, self.call, self.note = account, via, key, grants, call, None
        self._never = None
        self.admin = account['admin'] and key is None

    @property
    def label(self):
        return f"{self.key['name']} ({self.account['name']})" if self.key else self.account['name']

    @property
    def grants(self):
        if self._grants is None:
            import security
            with security.database() as db:
                self._grants = accounts.grants(db, self.account['id'])
        return self._grants

    @staticmethod
    def _covers(grants, group, kind, name, server):
        return any(x['server'] in ('*', server) and x['kind'] == kind and group in x['perms'] and (name is ANY or x['name'] == '*' or x['name'] == name)
                   for x in grants)

    def allows(self, group, kind, name, server):
        """May they do `group` to this service or database? `name` None: one the request does not name, which only a grant for
        all of them covers. ANY: is there at least one?"""
        if name is not ANY and not isinstance(name, str):
            name = None
        if not self.account['admin'] and not self._covers(self.grants, group, kind, name, server):
            return False
        if self.key:
            if group in PEOPLE_ONLY or self.key['modes'].get(group, 'off') == 'off' or group == 'secrets' and 'secrets' in self.never:
                return False
            scope = self.key['scope']
            if scope is not None and not any(x['server'] in ('*', server) and x['kind'] == kind and (name is ANY or x['name'] in ('*', name)) for x in scope):
                return False
        return True

    def asks(self, group):
        return bool(self.key) and self.key['modes'].get(group) == 'ask'

    def on(self, server):
        return any(self.allows('read', kind, ANY, server) for kind in accounts.KINDS) or self.terminal(server)

    def terminal(self, server):
        """May they open a limited terminal there? Never a key or an app: a shell is for a person at the Monitor."""
        return self.key is None and any(x['kind'] == accounts.TERMINAL and x['server'] == server for x in self.grants)

    @property
    def never(self):
        """What no AI does (ai_limits.py), for a key or app. Read once for each request."""
        if not self.key:
            return []
        if self._never is None:
            import ai_limits
            self._never = ai_limits.load()
        return self._never

    def can(self, kind, name, server):
        return [group for group in GROUPS if self.allows(group, kind, name, server)]

    def public(self):
        """What the page needs to know about the person using it."""
        return dict({k: self.account[k] for k in ('id', 'username', 'name', 'role', 'admin', 'owner', 'api')}, grants=[] if self.account['admin'] else self.grants)


# ── what a request needs ────────────────────────────────────────────────────
class Ask:
    """The request being checked. Names come from exactly where the endpoint itself reads them."""

    def __init__(self, endpoint, args):
        self.endpoint, self.args = endpoint, args or {}
        body = request.get_json(silent=True, force=True) if request.method not in ('GET', 'HEAD') and request.data else {}
        self.body = body if isinstance(body, dict) else {}
        self._server = False

    @property
    def server(self):
        if self._server is False:
            self._server = target_server()
        return self._server

    def read(self, path):
        """The same server's answer to a read, to find out which service a backup belongs to."""
        return fetch(self.server, path) if self.server and g.who.on(self.server) else {}


def _named(kind, group, arg, body, server):
    def needs(ask):
        name = ask.args.get(arg) if arg else ask.body.get(body)
        return [(group, kind, name if isinstance(name, str) else None, ask.args.get(server) if server else ask.server)]
    return needs


def service(group, arg='name', body=None, server=None):
    """Needs `group` on the service named in the path (`arg`) or in the body; on the target server, or the one in the path."""
    return _named('service', group, None if body else arg, body, server)


def database(group, arg='name', body=None):
    return _named('database', group, None if body else arg, body, None)


def some(*groups, kind='service'):
    """Needs one of the groups on anything of that kind on the server: helpers of a form, such as suggesting a free port."""
    def needs(ask):
        found = next((x for x in groups if g.who.allows(x, kind, ANY, ask.server)), groups[0])
        return [(found, kind, ANY, ask.server)]
    needs.quiet = True          # never waits for an approval: it only helps to fill in a request that does
    return needs


POLICY, KEEP = {}, {}


def declare(endpoint, needs, method=None, keep=None):
    """Say who may use an endpoint: ADMIN, SELF, SERVER, ANY, or a function from a request to [(group, kind, name, server)].
    `keep(who, server, payload)` leaves only what `who` may see in the answer; the open kinds must have one."""
    if needs in (SERVER, ANY) and keep is None:
        raise ValueError(f'{endpoint}: an endpoint open to every account needs keep=, which filters its answer')
    POLICY[(endpoint, method)] = needs
    if keep:
        KEEP[(endpoint, method)] = keep


def rule(endpoint, method):
    method = 'GET' if method == 'HEAD' else method
    return POLICY.get((endpoint, method), POLICY.get((endpoint, None), ADMIN))


def _of(table, endpoint, method):
    return table.get((endpoint, 'GET' if method == 'HEAD' else method), table.get((endpoint, None)))


# ── the target server ───────────────────────────────────────────────────────
def _store():
    import cluster_support
    return cluster_support.registry()


def target_server(sid=None):
    """The id of the server a request is for, resolved the way servers_api.selected_target does; None when it names none."""
    import sqlite3
    sid = sid or request.headers.get('X-ATS-Target')
    try:
        store = _store()
        node = store.node() if store else None
        if not node:
            return None if sid else THIS
        return store.server(sid)['id']
    except (ValueError, OSError, sqlite3.Error):
        return None


def fetch(server, path):
    """GET a path on a server on the Monitor's own behalf: {} when it cannot answer."""
    import cluster_support
    try:
        store = _store()
        node = store.node() if store else None
        row = store.server(server) if node else None
        if row is not None and not row['local']:
            answer = cluster_support.remote(row, {'kind': 'http', 'method': 'GET', 'path': path, 'body': None})
            body = answer.get('body') if answer.get('status') == 200 else None
        else:
            with current_app.test_request_context(path, headers={'X-Requested-With': 'ats-monitor'}):
                endpoint, args = current_app.url_map.bind('localhost').match(path.split('?')[0], method='GET')
                body = current_app.make_response(current_app.view_functions[endpoint](**args)).get_json()
    except Exception:
        return {}
    data = body.get('data') if isinstance(body, dict) else None
    return data if isinstance(data, dict) else {}


# ── the check ───────────────────────────────────────────────────────────────
SAFE_PATH = re.compile(r'[A-Za-z0-9/_.@:~ -]*')


def check():
    """Refuse a request its sender may not make. Returns None to let it through."""
    who = g.who
    if who is None or request.endpoint in PUBLIC:
        return None
    if who.admin:
        return None
    try:
        if request.endpoint is None:
            # Not a route here, but servers_api would still forward it, and another server's Monitor may be newer.
            raise Denied('Not found', 404, 'notfound')
        # The path is matched here and, for another server, once more over there. Characters the two could read differently (an
        # encoded "?" or "..") have no place in a name.
        if not SAFE_PATH.fullmatch(request.path) or '..' in request.path:
            raise Denied()
        wanted = rule(request.endpoint, request.method)
        if wanted == ADMIN:
            raise Denied('Only an administrator can do this' + (', signed in to the Monitor itself.' if who.key else '.'))
        if wanted == SELF:
            if who.key:
                raise Denied('This is done signed in to the Monitor, not with an API key.')
            return None
        ask = Ask(request.endpoint, request.view_args)
        g.ask = ask
        if wanted in (SERVER, ANY):
            if who.key and who.key['modes'].get('read', 'off') == 'off':
                raise Denied('This key may not read.')
            if wanted == SERVER and not who.on(ask.args.get('sid') or ask.server):
                raise Denied('You have no access to this server.' if ask.server else 'Choose a server you have access to.')
            return None
        needs = wanted(ask)
        if who.key:
            import ai_limits
            entry = ai_limits.forbidden(who.never, needs, request.endpoint, ask.body)
            if entry:
                raise Denied(ai_limits.refusal(entry), code='never')
        for group, kind, name, server in needs:
            if server is None or not who.allows(group, kind, name, server):
                what = f' of the {kind} {name}' if isinstance(name, str) and name != ANY else ''
                raise Denied(f"Your account may not do this: it needs “{GROUPS[group].split(':')[0]}”{what}." if not who.key else
                             f"This key may not do this: it needs “{group}”{what}.", need=group)
        g.needs = needs
        # A job that waited for its server keeps the approval it was given; everything else is checked again (outbox.py).
        if who.key and not getattr(wanted, 'quiet', False) and not request.environ.get('ats.job'):
            waiting = [x for x in needs if who.asks(x[0])]
            if waiting:
                import api_keys
                api_keys.require_approval(who, ask, waiting)
        _unmask(who, ask)
        return None
    except Denied as refused:
        return refuse(refused)


def refuse(refused):
    g.refused = refused.message
    if not request.path.startswith('/api/'):
        return redirect('/')
    return jsonify(dict(refused.extra, ok=False, error=refused.message, code=refused.code)), refused.status


def _unmask(who, ask):
    """Someone who sees ******** for a value and saves the form means "leave it": put the real value back before ATS gets it."""
    env = ask.body.get('env')
    if request.endpoint != 'manage_api.service_patch' or not isinstance(env, dict) or HIDDEN not in env.values():
        return
    name = ask.args.get('name')
    now = ask.read(f'/api/manage/services/{name}').get('env')
    if not isinstance(now, dict):
        raise Denied('The current values could not be read, so nothing was changed. Try again.', 502, 'failed')
    unknown = [k for k, v in env.items() if v == HIDDEN and k not in now]
    if unknown:
        raise Denied(f'{unknown[0][:64]} has no value yet, so {HIDDEN} cannot stand for it.', 400, 'validation')
    g.body = dict(ask.body, env={k: now[k] if v == HIDDEN else v for k, v in env.items()})


def body():
    """The JSON body as ATS should get it (see _unmask), or None when check() left it alone."""
    return getattr(g, 'body', None)


# ── the answers ─────────────────────────────────────────────────────────────
SECRET_KEYS = {'secret', 'password', 'token', 'unit_file', 'shown_once', 'dsn'}
URL_PASSWORD = re.compile(r'([A-Za-z][A-Za-z0-9+.-]*://)[^/@\s]+@')


def hide(value):
    """The same answer without passwords, tokens and the values of environment variables."""
    if isinstance(value, list):
        return [hide(v) for v in value]
    if isinstance(value, str):
        return URL_PASSWORD.sub(r'\1***@', value) if '://' in value else value
    if not isinstance(value, dict):
        return value
    out = {}
    for key, item in value.items():
        if key == 'env' and isinstance(item, dict):
            out[key] = {k: HIDDEN if v not in ('', None) else v for k, v in item.items()}
        elif key in SECRET_KEYS or key.endswith(('_secret', '_token', '_password')):
            out[key] = HIDDEN if item and not isinstance(item, bool) else item
        else:
            out[key] = hide(item)
    return out


def filtered(response):
    who = getattr(g, 'who', None)
    if who is None or who.admin or request.endpoint in PUBLIC or not response.is_json or getattr(g, 'pending', False):
        return response
    payload = response.get_json(silent=True)
    if response.status_code >= 400 or request.endpoint is None:
        if isinstance(payload, dict):            # an error names no command line, path or raw output of the server
            response.set_data(json.dumps({k: v for k, v in payload.items() if k in ('ok', 'error', 'code', 'approval', 'need', 'job_id')}))
        return response
    wanted = rule(request.endpoint, request.method)
    if wanted == SELF:
        return response
    ask = getattr(g, 'ask', None)
    server = (ask.args.get('sid') or ask.server) if ask else None
    keep = _of(KEEP, request.endpoint, request.method)
    try:
        if keep:
            payload = keep(who, server, payload)
        for group, kind, name, where in getattr(g, 'needs', []):
            if name is not ANY and not who.allows('secrets', kind, name, where):
                payload = hide(payload)
                break
    except Denied as refused:
        response.status_code = refused.status
        payload = {'ok': False, 'error': refused.message, 'code': refused.code}
    except Exception:
        current_app.logger.exception('the answer of %s could not be filtered', request.endpoint)
        response.status_code = 502
        payload = {'ok': False, 'error': 'This server sent an answer that could not be shown to a limited account.', 'code': 'failed'}
    response.set_data(json.dumps(payload))
    return response


def init_app(app):
    app.before_request(check)
    app.after_request(filtered)


# ── the policy ──────────────────────────────────────────────────────────────
def _data(change):
    """keep= for ATS's answers, {ok, data}: `change` gets and returns the data."""
    def keep(who, server, payload):
        return dict(payload, data=change(who, server, payload.get('data') or {}))
    return keep


def _rows(kind, field='name'):
    def only(who, server, rows, mark=False):
        out = []
        for row in rows or []:
            if isinstance(row, dict) and who.allows('read', kind, str(row.get(field)), server):
                row = row if who.allows('secrets', kind, str(row.get(field)), server) else hide(row)
                out.append(dict(row, can=who.can(kind, row.get(field), server)) if mark else row)
        return out
    return only


services, databases = _rows('service'), _rows('database')
of_service = _rows('service', 'service_name')


def _overview(who, server, d):
    rows = services(who, server, d.get('services'))
    out = {k: v for k, v in d.items() if not k.startswith('db_')}
    return dict(out, services=rows, total=len(rows), online=sum(r.get('status') == 'online' for r in rows), db_integrity=True, db_status='ok', db_exists=True, db_stats={}, db_path='')


def _stats(who, server, d):
    rows = services(who, server, d.get('services'))
    return {'services': rows, 'global': {'total_services': len(rows), 'total_deployments': sum(r.get('deploy_total') or 0 for r in rows),
            'deployment_success_rate': round(sum(r.get('deploy_ok') or 0 for r in rows) / max(1, sum(r.get('deploy_total') or 0 for r in rows)) * 100, 1),
            'total_backups': sum(r.get('backup_count') or 0 for r in rows), 'active_workers': sum(r.get('workers') or 0 for r in rows)}}


def _operations(who, server, d):
    """Alerts and activity of one or all services; what is about the server itself stays with administrators."""
    out = {k: d[k] for k in ('collector', 'health') if k in d}
    return dict(out, alerts=services(who, server, d.get('alerts')), samples=[],
                activity=[x for x in d.get('activity') or [] if isinstance(x, dict) and
                          any(who.allows('read', 'service', str(x.get(k)), server) for k in ('name', 'service', 'service_name', 'target') if x.get(k))])


SERVICE_OPS = ('services.', 'service.', 'backups.', 'webhook.', 'deployments.', 'operations.set', 'databases.where', 'log.service')


def kind_of(op):
    """Which kind of thing an ATS operation is about: 'service', 'database', or None for the server itself."""
    op = str(op or '')
    if op.startswith(SERVICE_OPS):
        return 'service'
    if op.startswith('databases.') and op.split('.')[1] not in ('setup', 'engine', 'host') and op != 'databases.rewind.set':
        return 'database'
    return None


def _job_seen(who, server, job):
    kind = kind_of(job.get('op'))
    return bool(kind) and who.allows('read', kind, str(job.get('name')), server)


def _job(who, server, d):
    import outbox
    if not _job_seen(who, server, d) and outbox.asked_by(d.get('id')) != who.account['id']:
        raise Denied('job not found', 404, 'notfound')
    return d if who.allows('secrets', kind_of(d.get('op')), str(d.get('name')), server) else hide(d)


def _own_job(ask):
    """Taking back a job, or saying yes again to one that waited (outbox.py): whoever asked for it. The yes is a person's, not a key's."""
    import outbox
    if outbox.asked_by(ask.args.get('job_id')) != g.who.account['id'] or (g.who.key and ask.endpoint.endswith('confirm')):
        raise Denied('Only the person who asked for this job, or an administrator, can do that.')
    return [('read', 'service', ANY, ask.server)] if g.who.allows('read', 'service', ANY, ask.server) else [('read', 'database', ANY, ask.server)]


def _settings(who, server, d):
    if not any(who.allows(x, 'service', ANY, server) for x in ('create', 'edit')):
        return {}
    return {k: d[k] for k in ('domains', 'main_domain', 'defaults', 'limits', 'storage_root') if k in d}


def _dependencies(who, server, d):
    """Which tools the server has, for the forms; not how to install or reach them."""
    deps = {k: {f: v[f] for f in ('ok', 'version') if f in v} for k, v in (d.get('dependencies') or {}).items() if isinstance(v, dict)}
    docker = d.get('docker')
    return {'dependencies': deps, 'docker': {k: docker[k] for k in ('available', 'version', 'access') if k in docker} if isinstance(docker, dict) else None}


def _tunnels(who, server, d):
    if not any(who.allows(x, 'service', ANY, server) for x in ('create', 'edit')):
        return {'tunnels': [], 'default': None, 'accounts': []}
    return {'tunnels': [{k: t[k] for k in ('id', 'name', 'default', 'active') if k in t} for t in d.get('tunnels') or []], 'default': d.get('default'),
            'accounts': [], 'cloudflared': d.get('cloudflared'), 'setup_needed': d.get('setup_needed')}


def _databases(who, server, d):
    out = []
    for row in _rows('database')(who, server, d.get('databases'), mark=True):
        row = dict(row, services=services(who, server, row.get('services')))
        out.append(dict(row, used_by=[]))
    engine = {k: (d.get('engine') or {}).get(k) for k in ('ready', 'running', 'installed', 'drive', 'host', 'gateway', 'version')}
    if isinstance((d.get('engine') or {}).get('rewind'), dict):
        engine['rewind'] = {'on': d['engine']['rewind'].get('on')}
    where = [x for x in d.get('services') or [] if isinstance(x, dict) and who.allows('read', 'service', str(x.get('service')), server)]
    return {'engine': engine, 'databases': out, 'services': hide(where)}


def _servers(who, _, d):
    seen = [s for s in d.get('servers') or [] if who.on(s['id'])]
    out = [dict({k: s[k] for k in ('id', 'name', 'connected', 'paired', 'local', 'connection', 'last_seen') if k in s}, domain=None,
                mappings=[m for m in s.get('mappings') or [] if who.allows('read', 'service', m.get('service'), s['id'])]) for s in seen]
    first = d.get('primary_id') if any(s['id'] == d.get('primary_id') for s in out) else out[0]['id'] if out else None
    return {'servers': out, 'primary_id': first, 'webhook': None, 'mode': d.get('mode')}


def _fleet(who, _, d):
    servers = []
    for s in d.get('servers') or []:
        if who.on(s['id']):
            m = s.get('metrics')
            servers.append(dict({k: s.get(k) for k in ('id', 'name', 'local', 'status', 'since', 'last_ok')}, domain=None, error=None, legacy=False, outdated=False,
                                outdated_reasons=[], version_known=False, updatable=False, restart_needed=False,
                                metrics={k: m[k] for k in ('at', 'cpu', 'memory', 'disk', 'cpu_temp') if k in m} if isinstance(m, dict) else None))
    return {'servers': servers, 'events': [], 'current': {}, 'watcher': d.get('watcher')}


def _balance(who, _, d):
    """The sites on several servers that they may see, on the servers they may see them on."""
    groups = []
    for x in d.get('groups') or []:
        servers = [s for s in x['servers'] if who.allows('read', 'service', x['service'], s['id'])]
        if servers:
            groups.append(dict(x, servers=servers, log=[]))
    return {'groups': groups, 'servers': [s for s in d.get('servers') or [] if who.on(s['id'])], 'working': d.get('working')}


def _balance_action(ask):
    store = _store()
    found = next((x for x in __import__('balance').groups(store) if x['id'] == ask.args.get('ident')), None) if store else None
    if not found:
        raise Denied('There is no such site.', 404, 'notfound')
    chosen = [ask.body['server']] if isinstance(ask.body.get('server'), str) else list(found['servers'])
    return [('control', 'service', found['service'], sid) for sid in chosen]


def _patch(ask):
    needs = [('edit', 'service', ask.args.get('name'), ask.server)]
    if set(ask.body) & {'repo_url', 'branch', 'entrypoint'}:
        needs.append(('deploy', 'service', ask.args.get('name'), ask.server))          # it decides which code runs next
    return needs


def _deploy(ask):
    if ask.body.get('storage_root'):
        raise Denied('Only an administrator chooses the folder. Leave the storage folder empty.')
    _no_github(ask)
    return [('create', 'service', _text(ask.body.get('name')), ask.server)]


def _redeploy(ask):
    _no_github(ask)
    return [('deploy', 'service', ask.args.get('name'), ask.server)]


def _no_github(ask):
    if 'github_repo' in ask.body:
        # The Monitor would clone it with the GitHub account an administrator connected, whatever that account can reach.
        raise Denied('Give the address of the repository. Picking one from GitHub uses the administrator\'s GitHub account.')


def _text(value):
    return value if isinstance(value, str) else None


ACTION_GROUPS = {'start': 'control', 'stop': 'control', 'restart': 'control'}


def _action(ask):
    return [(ACTION_GROUPS.get(ask.body.get('action'), 'deploy'), 'service', ask.args.get('name'), ask.server)]


def _webhook(ask):
    needs = [('edit', 'service', ask.args.get('name'), ask.server)]
    if ask.body.get('rotate_secret'):
        needs.append(('secrets', 'service', ask.args.get('name'), ask.server))
    return needs


def _backup_delete(ask):
    rows = ask.read('/api/manage/backups').get('backups') or []
    wanted = {k: ask.body[k] for k in ('id', 'filename') if k in ask.body}
    owners = {r.get('service_name') for r in rows if wanted and all(str(r.get(k)) == str(v) for k, v in wanted.items())}
    return [('delete', 'service', owners.pop() if len(owners) == 1 else None, ask.server)]


def _rename_database(ask):
    # A grant is for a name: renaming must not carry a database to a name they have no say over.
    return [('edit', 'database', ask.args.get('name'), ask.server), ('edit', 'database', _text(ask.body.get('name')), ask.server)]


def _link(ask):
    # The app gets the database's password in its settings, so whoever can run code in that app has it.
    name = ask.args.get('service') or _text(ask.body.get('service'))
    needs = [('edit', 'database', ask.args.get('name'), ask.server), ('edit', 'service', name, ask.server)]
    return needs + ([('secrets', 'database', ask.args.get('name'), ask.server)] if request.method != 'DELETE' else [])


def _database_of_backup(ask, ident):
    rows = ask.read('/api/manage/databases/backups').get('backups') or []
    owners = {r.get('name') for r in rows if ident is not None and str(r.get('id')) == str(ident)}
    return owners.pop() if len(owners) == 1 else None


def _database_backup_delete(ask):
    return [('delete', 'database', _database_of_backup(ask, ask.body.get('id')), ask.server)]


def _database_backup_test(ask):
    return [('control', 'database', _database_of_backup(ask, ask.body.get('id')), ask.server)]


def _tests(who, server, d):
    return {'settings': d.get('settings'), 'tests': [t for t in d.get('tests') or [] if isinstance(t, dict) and t.get('kind') in ('service', 'database')
                                                     and who.allows('read', t['kind'], str(t.get('name')), server)]}


def _revive(ask):
    if ask.body.get('file'):
        raise Denied('Only an administrator brings a database back from a file on the server.')
    # The new database holds everything the backup does.
    return [('create', 'database', _text(ask.body.get('name')), ask.server),
            ('secrets', 'database', _database_of_backup(ask, ask.body.get('backup_id')), ask.server)]


def _rewind(ask):
    if g.who.key:
        raise Denied('A database is rewound by a person, signed in to the Monitor.')
    name = ask.args.get('name')
    if ask.body.get('into'):                               # the new database holds everything this one held
        return [('create', 'database', _text(ask.body['into']), ask.server), ('secrets', 'database', name, ask.server)]
    return [('delete', 'database', name, ask.server)]


def _tables(ask):
    if g.who.key:
        raise Denied('The rows of a database are for people, signed in to the Monitor.')
    kind = 'service' if ask.body.get('service') else 'database'
    return [('data', kind, _text(ask.body.get(kind)), ask.server)]


def _hook_change(ask):
    name, sid = ask.args.get('service'), ask.args.get('sid')
    return [('edit', 'service', name, sid), ('secrets', 'service', name, sid)]


def _policy():
    for name in ('index', 'keepalive', 'auth_status', 'settings', 'devices', 'device_action', 'change_password', 'choose_password', 'logout', 'logout_others', 'app_lock', 'oauth.authorize'):
        declare(name, SELF)
    # what a server and its services are doing
    declare('api_host', SERVER, keep=lambda who, server, d: d)
    declare('api_overview', SERVER, keep=_overview)
    declare('api_stats', SERVER, keep=_stats)
    declare('cluster.servers', ANY, 'GET', keep=_servers)
    declare('cluster.health', SERVER, keep=lambda who, server, d: {k: d[k] for k in ('status', 'server_id', 'management_ready') if k in d})
    declare('fleet.overview', ANY, keep=_fleet)
    # services
    m = 'manage_api.'
    declare(m + 'services_list', SERVER, keep=_data(lambda who, server, d: {'services': _rows('service')(who, server, d.get('services'), mark=True)}))
    declare(m + 'service_get', service('read'), keep=_data(lambda who, server, d: dict(d, can=who.can('service', d.get('name'), server))))
    declare(m + 'service_logs', service('read'))
    declare(m + 'service_status', service('read'))
    declare(m + 'service_resources', service('read'))
    declare(m + 'service_operations', service('read'), 'GET')
    declare(m + 'service_operations', service('edit'), 'PUT')
    declare(m + 'services_deploy', _deploy)
    declare(m + 'service_patch', _patch)
    declare(m + 'service_redeploy', _redeploy)
    declare(m + 'service_build', service('deploy'))
    declare(m + 'service_rollback', service('deploy'))
    for endpoint in ('previews_list', 'previews_plan', 'preview_logs'):
        declare(m + endpoint, service('read'))
    declare(m + 'private_get', service('read'))
    declare(m + 'private_set', service('edit'))
    for endpoint in ('preview_new', 'preview_update', 'preview_extend', 'preview_delete'):      # it runs code of the repository with the service's variables
        declare(m + endpoint, service('deploy'))
    declare(m + 'background_list', service('read'))
    declare(m + 'background_preview', service('read'))
    declare(m + 'background_new', service('deploy'))                    # it decides which program runs
    declare(m + 'background_edit', service('deploy'))
    declare(m + 'background_delete', service('deploy'))
    declare(m + 'background_action', service('control'))
    declare(m + 'service_action', _action)
    declare(m + 'service_logs_clear', service('delete'))
    declare(m + 'service_delete', service('delete'))
    declare(m + 'webhook_get', service('read'))
    declare(m + 'webhook_set', _webhook)
    declare(m + 'webhook_test', service('deploy'))
    declare('fleet.global_hook', service('read', 'service', server='sid'))
    declare('fleet.global_hook_change', _hook_change)
    declare(m + 'backups_list', SERVER, keep=_data(lambda who, server, d: {'backups': of_service(who, server, d.get('backups'))}))
    declare(m + 'backups_create', service('control', body='name'))
    declare(m + 'verify_backup', service('control', body='name'))
    declare(m + 'backups_tests', SERVER, keep=_data(_tests))
    declare(m + 'backups_restore', service('delete', body='name'))
    declare(m + 'backups_delete', _backup_delete)
    declare(m + 'operations_overview', SERVER, keep=_data(_operations))
    declare(m + 'jobs_list', SERVER, keep=_data(lambda who, server, d: {'jobs': [j for j in d.get('jobs') or [] if _job_seen(who, server, j)]}))
    declare(m + 'job_get', SERVER, keep=_data(_job))
    declare(m + 'job_cancel', _own_job)
    declare(m + 'job_confirm', _own_job)
    # what the forms ask while they are filled in
    declare(m + 'settings_get', SERVER, keep=_data(_settings))
    declare(m + 'dependencies', SERVER, keep=_data(_dependencies))
    declare(m + 'tunnels_list', SERVER, keep=_data(_tunnels))
    declare(m + 'ports_suggest', some('create', 'edit'))
    declare(m + 'domains_check', some('create', 'edit'))
    declare(m + 'repo_inspect', _inspect)
    # databases
    d = 'databases.'
    declare(d + 'listing', SERVER, keep=_data(_databases))
    declare(d + 'create', database('create', body='name'))
    declare(d + 'rename', _rename_database)
    declare(d + 'delete', database('delete'))
    declare(d + 'secret', database('secrets'))
    declare(d + 'limits', database('edit'))
    declare(d + 'link', _link)
    declare(d + 'unlink', _link)
    declare(d + 'used_by', database('edit'))
    declare(d + 'backups', SERVER, keep=_data(lambda who, server, x: {'backups': databases(who, server, x.get('backups'))}))
    declare(d + 'backup', database('control'))
    declare(d + 'restore', database('delete'))          # ATS refuses a backup of another database
    declare(d + 'backup_delete', _database_backup_delete)
    declare(d + 'backup_test', _database_backup_test)
    declare(d + 'revive', _revive)
    declare(d + 'rewind', _rewind)
    declare('tables.listing', _tables)
    declare('tables.rows', _tables)
    declare(d + 'where', service('read', 'service'))
    declare(d + 'where_set', service('edit', 'service'))
    # load balancing: set up by administrators, since it deploys to other servers; whoever runs the site can take a copy out
    declare('balance.overview', ANY, keep=_data(_balance))
    declare('balance.action', _balance_action)


def _inspect(ask):
    _no_github(ask)
    return some('create', 'deploy')(ask)


_policy()
