"""Git hosts beside GitHub (Forgejo, Gitea), repository addresses, and automatic push webhooks and deploy keys.

GitHub stays the default and keeps its own connection (github_api.py, OAuth device flow). This module adds:

  * Forgejo and Gitea hosts, each connected with a personal access token the operator makes on that host
    (scopes: read:user, read:repository, write:repository for webhooks and deploy keys). Several hosts can be added.
  * parse(): one place that understands every way people paste a repository: https://host/owner/name(.git),
    git@host:owner/name(.git) and ssh://git@host[:port]/owner/name(.git).
  * add_webhook(): adds the push webhook for a service to its repository, pointing at this Monitor (push_api.py),
    with the per-repository secret the Monitor's routing table checks. It is idempotent: an existing hook with the same
    URL, or with an address an earlier setup used, is updated, never duplicated.
  * add_deploy_key(): adds a read-only deploy key (a server's public key) to a repository.

Where tokens live and what never happens, as for GitHub (each is tested):
  * Tokens are stored in this Monitor's private security database (mode 0600) and are never sent to the browser, logged,
    put in a URL or command line, or sent to any server.
  * Requests go only to the host's own https base URL, and redirects are never followed, so a token cannot leak to
    another host.

Standard library only.
"""
import http.client
import json
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request

from flask import Blueprint, jsonify, request

import security

bp = Blueprint('git_hosts', __name__, url_prefix='/api/git')

KEY = 'git_hosts'
KINDS = {'forgejo': 'Forgejo', 'gitea': 'Gitea'}
TIMEOUT = 15
MAX_BODY = 8192
MAX_HOSTS = 10
SEG = r'[A-Za-z0-9_.-]{1,100}'
HOST = r'(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}|localhost'
HTTPS_RE = re.compile(rf'https://({HOST})(?::(\d{{1,5}}))?/(?:([A-Za-z0-9_./-]{{0,200}})/)?({SEG})/({SEG}?)(?:\.git)?/?')
SCP_RE = re.compile(rf'(?:([A-Za-z0-9_-]{{1,32}})@)?({HOST}):(?:([A-Za-z0-9_./-]{{0,200}})/)?({SEG})/({SEG}?)(?:\.git)?/?')
SSH_RE = re.compile(rf'ssh://(?:([A-Za-z0-9_-]{{1,32}})@)?({HOST})(?::(\d{{1,5}}))?/(?:([A-Za-z0-9_./-]{{0,200}})/)?({SEG})/({SEG}?)(?:\.git)?/?')
TOKEN_RE = re.compile(r'[A-Za-z0-9_-]{20,255}')
KEY_RE = re.compile(r'(ssh-ed25519|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|ssh-rsa) [A-Za-z0-9+/=]{40,1200}( [ -~]{0,100})?')
ID_RE = re.compile(r'[0-9a-f]{12}')


class GitError(Exception):
    def __init__(self, message, code='failed', status=400):
        super().__init__(message)
        self.code, self.status = code, status


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


# ── repository addresses ─────────────────────────────────────────────────────
def parse(url):
    """Every usable form of a repository address. Returns host, port, owner, name, full_name, https and ssh URLs, and the
    provider: 'github' for github.com, the id of a connected Forgejo/Gitea host when the host matches, else 'other'.
    Raises GitError for anything that is not a plain repository address (no credentials, queries or fragments)."""
    text = (url or '').strip() if isinstance(url, str) else ''
    if not text or len(text) > 400 or any(c.isspace() for c in text) or '?' in text or '#' in text:
        raise GitError('Paste a repository address like https://github.com/owner/name or git@github.com:owner/name.git', 'validation')
    port, user = None, 'git'
    m = HTTPS_RE.fullmatch(text)
    if m:
        host, port, prefix, owner, name = m.groups()
    else:
        m = SSH_RE.fullmatch(text)
        if m:
            user, host, port, prefix, owner, name = m.groups()
        else:
            m = SCP_RE.fullmatch(text)
            if not m or text.startswith(('http://', 'https://', 'ssh://')):
                raise GitError('That is not a repository address. Use https://host/owner/name or git@host:owner/name.git', 'validation')
            user, host, prefix, owner, name = m.groups()
    if '@' in text.split('//', 1)[-1].split('/', 1)[0] and text.startswith('https://'):
        raise GitError('Leave the user name and password out of the address', 'validation')
    if not name or name in ('.', '..') or owner in ('.', '..') or (prefix and '..' in prefix.split('/')):
        raise GitError('That is not a repository address', 'validation')
    if port is not None and not 0 < int(port) < 65536:
        raise GitError('That port is not valid', 'validation')
    host = host.lower()
    path = '/'.join(p for p in (prefix, owner, name) if p)
    web = 'https://%s%s/%s' % (host, '' if not port or not text.startswith('https://') else ':' + port, path)
    ssh = ('ssh://%s@%s:%s/%s.git' % (user or 'git', host, port, path) if port and text.startswith('ssh://')
           else '%s@%s:%s.git' % (user or 'git', host, path))
    provider = 'github' if host == 'github.com' else 'other'
    if provider == 'other':
        for h in _load():
            if urllib.parse.urlsplit(h['base_url']).hostname == host:
                provider = h['id']
                break
    return {'host': host, 'port': int(port) if port else None, 'owner': owner if not prefix else prefix + '/' + owner, 'name': name,
            'full_name': path, 'repository': owner + '/' + name, 'https': web + '.git', 'web': web, 'ssh': ssh, 'provider': provider}


# ── storage ─────────────────────────────────────────────────────────────────
def _load():
    with security.database() as db:
        row = db.execute('SELECT value FROM security_meta WHERE key=?', (KEY,)).fetchone()
    try:
        hosts = json.loads(row['value']) if row else []
    except ValueError:
        hosts = []
    return [h for h in hosts if isinstance(h, dict) and ID_RE.fullmatch(str(h.get('id', '')))] if isinstance(hosts, list) else []


def _save(hosts):
    with security.database() as db:
        db.execute('INSERT INTO security_meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', (KEY, json.dumps(hosts)))


def public(host):
    return {k: host.get(k) for k in ('id', 'kind', 'base_url', 'login', 'added_at')} | {'label': KINDS.get(host.get('kind'), 'Git')}


def _host(host_id):
    for h in _load():
        if h['id'] == host_id:
            return h
    raise GitError('That Git host is not connected', 'notfound', 404)


def base_url(value):
    text = (value or '').strip().rstrip('/') if isinstance(value, str) else ''
    u = urllib.parse.urlsplit(text)
    if (u.scheme != 'https' or not u.hostname or u.username or u.password or u.query or u.fragment
            or not re.fullmatch(HOST, u.hostname) or len(text) > 200):
        raise GitError('Use the https address of your Forgejo or Gitea, for example https://git.example.com', 'validation')
    return text


# ── HTTP ────────────────────────────────────────────────────────────────────
def _http(method, url, token, body=None, auth='token'):
    headers = {'Accept': 'application/json', 'User-Agent': 'ats-monitor'}
    if auth == 'bearer':
        headers['Authorization'] = 'Bearer ' + token
        headers['Accept'] = 'application/vnd.github+json'
        headers['X-GitHub-Api-Version'] = '2022-11-28'
    else:
        headers['Authorization'] = 'token ' + token
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers['Content-Type'] = 'application/json'
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    status, raw = 200, b''
    try:
        with _opener.open(req, timeout=TIMEOUT) as response:
            status, raw = response.status, response.read(4_000_000)
    except urllib.error.HTTPError as error:
        try:
            status, raw = error.code, error.read(100_000)
        except (OSError, http.client.HTTPException):
            status, raw = error.code, b''
    except (urllib.error.URLError, OSError, TimeoutError, http.client.HTTPException) as error:
        reason = str(getattr(error, 'reason', error)).replace(token, '***')
        raise GitError('Cannot reach %s (%s)' % (urllib.parse.urlsplit(url).hostname, reason[:120]), 'unreachable', 502) from None
    try:
        parsed = json.loads(raw.decode('utf-8', 'replace')) if raw.strip() else None
    except ValueError:
        parsed = None
    return status, parsed


def _message(body):
    return str(body.get('message') or '')[:200] if isinstance(body, dict) else ''


def _check(status, body, what, ok=(200,)):
    if status in ok:
        return body
    if status == 401:
        raise GitError('%s rejected the saved token (revoked or expired). Connect it again.' % what, 'not_connected', 409)
    if status == 403:
        raise GitError('%s says the token is not allowed to do that. Give it repository write access.' % what, 'denied', 403)
    if status == 404:
        raise GitError('%s says that repository does not exist or the token cannot see it' % what, 'notfound', 404)
    if status in (301, 302, 307, 308):
        raise GitError('%s answered with a redirect; check the address' % what, 'failed', 502)
    raise GitError('%s returned an error (HTTP %d)%s' % (what, status, ': ' + _message(body) if _message(body) else ''), 'failed', 502)


# ── hosts ───────────────────────────────────────────────────────────────────
def add_host(kind, url, token):
    if kind not in KINDS:
        raise GitError('Choose Forgejo or Gitea', 'validation')
    url = base_url(url)
    token = (token or '').strip() if isinstance(token, str) else ''
    if not TOKEN_RE.fullmatch(token):
        raise GitError('That does not look like an access token', 'validation')
    hosts = _load()
    if any(h['base_url'].lower() == url.lower() for h in hosts):
        raise GitError('That host is already connected; remove it first to change its token', 'conflict', 409)
    if len(hosts) >= MAX_HOSTS:
        raise GitError('At most %d Git hosts can be connected' % MAX_HOSTS, 'validation')
    status, user = _http('GET', url + '/api/v1/user', token)
    user = _check(status, user, KINDS[kind])
    login = str(user.get('login') or user.get('username') or '') if isinstance(user, dict) else ''
    if not login:
        raise GitError('%s did not say who the token belongs to. Is this the right address?' % KINDS[kind], 'failed', 502)
    host = {'id': secrets.token_hex(6), 'kind': kind, 'base_url': url, 'token': token, 'login': login[:100], 'added_at': int(time.time())}
    _save(hosts + [host])
    return public(host)


def remove_host(host_id):
    hosts = _load()
    kept = [h for h in hosts if h['id'] != host_id]
    if len(kept) == len(hosts):
        raise GitError('That Git host is not connected', 'notfound', 404)
    _save(kept)
    return {'removed': host_id}


def repos(host_id, query=''):
    h = _host(host_id)
    items = []
    for page in range(1, 11):
        status, chunk = _http('GET', h['base_url'] + '/api/v1/user/repos?' + urllib.parse.urlencode({'limit': 50, 'page': page}), h['token'])
        chunk = _check(status, chunk, KINDS[h['kind']])
        if not isinstance(chunk, list):
            raise GitError('%s sent an answer that could not be understood' % KINDS[h['kind']], 'failed', 502)
        for r in chunk:
            if isinstance(r, dict) and re.fullmatch(SEG + '/' + SEG, str(r.get('full_name', ''))):
                items.append({'full_name': r['full_name'], 'private': bool(r.get('private')), 'default_branch': str(r.get('default_branch') or 'main'),
                              'description': str(r.get('description') or '')[:160], 'clone_url': str(r.get('clone_url') or ''),
                              'ssh_url': str(r.get('ssh_url') or ''), 'archived': bool(r.get('archived'))})
        if len(chunk) < 50:
            break
    q = (query or '').strip().lower()
    found = [r for r in items if not q or q in r['full_name'].lower() or q in r['description'].lower()]
    return {'repos': found[:100], 'total': len(found), 'host': public(h)}


# ── webhooks and deploy keys ───────────────────────────────────────────────
def _target(repo):
    """(api base, token, auth style, label) for the host of a parsed repository."""
    if repo['provider'] == 'github':
        import github_api
        try:
            token = github_api._token()
        except github_api.GithubError as e:
            raise GitError(str(e), e.code, e.status) from None
        return github_api.GITHUB_API + '/repos/' + repo['full_name'], token, 'bearer', 'GitHub'
    if repo['provider'] == 'other':
        raise GitError('%s is not a connected Git host. Connect it in Settings → Git, or add the webhook by hand.' % repo['host'], 'not_connected', 409)
    h = _host(repo['provider'])
    return h['base_url'] + '/api/v1/repos/' + repo['repository'], h['token'], 'token', KINDS[h['kind']]


def _hooks(repo):
    """The webhooks of a repository: (api base, token, auth style, label, list)."""
    api, token, auth, label = _target(repo)
    found = []
    for page in range(1, 11):
        status, chunk = _http('GET', api + '/hooks?' + urllib.parse.urlencode({'per_page': 100, 'limit': 50, 'page': page}), token, auth=auth)
        chunk = _check(status, chunk, label)
        found += [h for h in chunk or [] if isinstance(h, dict)]
        if len(chunk or []) < 50:
            break
    return api, token, auth, label, found


def _calls(hook, address):
    """Whether a webhook on a repository calls this address, with or without the service's name behind it."""
    url = str((hook.get('config') or {}).get('url') or hook.get('url') or '').rstrip('/')
    return url == address or bool(re.fullmatch(re.escape(address) + '/[A-Za-z0-9_-]{1,64}', url))


def _ours(hooks, addresses):
    """The webhook that calls one of our addresses, the first address first."""
    return next((h for a in addresses for h in hooks if _calls(h, a)), None)


def webhook_state(repo_url, addresses):
    """'right': an active webhook calls the first address. 'old': one calls another of them. 'off': it is there and turned off. 'missing'."""
    *_, hooks = _hooks(parse(repo_url))
    hook = _ours(hooks, addresses)
    if not hook:
        return 'missing'
    if hook.get('active') is False:
        return 'off'
    return 'right' if _calls(hook, addresses[0]) else 'old'


def add_webhook(repo_url, hook_url, secret, also=()):
    """Make sure the repository has exactly one push webhook of ours, to hook_url, with this secret. One that calls an address in
    `also` (an earlier setup's) is moved. Returns {created|updated, id}."""
    repo = parse(repo_url)
    u = urllib.parse.urlsplit(hook_url or '')
    if u.scheme != 'https' or not u.hostname or u.username or u.query or u.fragment:
        raise GitError('The webhook address must be https', 'validation')
    if not isinstance(secret, str) or not re.fullmatch('[0-9a-f]{64}', secret):
        raise GitError('A 32-byte hex webhook secret is required', 'validation')
    api, token, auth, label, hooks = _hooks(repo)
    config = {'url': hook_url, 'content_type': 'json', 'secret': secret}
    existing = _ours(hooks, [hook_url, *also])
    if auth == 'bearer':
        body = {'name': 'web', 'active': True, 'events': ['push'], 'config': dict(config, insecure_ssl='0')}
    else:
        body = {'type': 'gitea', 'active': True, 'events': ['push'], 'config': config, 'branch_filter': '*'}
    if existing:
        if auth != 'bearer':
            body.pop('type')
        status, out = _http('PATCH', api + '/hooks/%s' % int(existing['id']), token, body, auth=auth)
        out = _check(status, out, label)
        return {'updated': True, 'id': existing['id'], 'repository': repo['full_name'], 'host': label}
    status, out = _http('POST', api + '/hooks', token, body, auth=auth)
    out = _check(status, out, label, ok=(200, 201))
    return {'created': True, 'id': (out or {}).get('id'), 'repository': repo['full_name'], 'host': label}


def add_deploy_key(repo_url, title, public_key):
    """Add a read-only deploy key. An identical key already on the repository counts as done."""
    repo = parse(repo_url)
    key = (public_key or '').strip() if isinstance(public_key, str) else ''
    if not KEY_RE.fullmatch(key):
        raise GitError('That is not an SSH public key', 'validation')
    title = re.sub(r'[^ -~]', '', str(title or 'ATS'))[:60] or 'ATS'
    api, token, auth, label = _target(repo)
    status, keys = _http('GET', api + '/keys', token, auth=auth)
    keys = _check(status, keys, label)
    material = ' '.join(key.split()[:2])
    for k in keys or []:
        if isinstance(k, dict) and ' '.join(str(k.get('key', '')).split()[:2]) == material:
            return {'exists': True, 'id': k.get('id'), 'repository': repo['full_name']}
    status, out = _http('POST', api + '/keys', token, {'title': title, 'key': key, 'read_only': True}, auth=auth)
    out = _check(status, out, label, ok=(200, 201))
    return {'created': True, 'id': (out or {}).get('id'), 'repository': repo['full_name']}


def hook_addresses():
    """Where pushes to this Monitor arrive: its address first, then the one an earlier setup used."""
    import cluster_support
    import push_api
    if not cluster_support.CONTROL:
        raise GitError('Automatic webhooks need the Monitor in control mode', 'unsupported', 409)
    return push_api.addresses(cluster_support.registry().node())


def connect_service(repo_url, server_id, service, branch):
    """Route pushes on repo_url to service on server_id and add the webhook. Keeps an existing route's secret so a hook
    that already works keeps working."""
    import cluster_support
    repo = parse(repo_url)
    store = cluster_support.registry()
    hook, *also = hook_addresses()
    full = repo['repository'].lower()              # what the host calls it in a push: never with the path the host itself lives under
    with store.db() as db:
        row = db.execute('SELECT * FROM routes WHERE repository=?', (full,)).fetchone()
    if row and (row['server_id'], row['service']) != (server_id, service):
        raise GitError('%s already deploys %s on another server. Remove that first.' % (repo['full_name'], row['service']), 'conflict', 409)
    secret = row['secret'] if row else secrets.token_hex(32)
    try:
        store.mapping(full, server_id, service, branch, secret, replace=bool(row))
    except (ValueError, LookupError) as e:
        raise GitError(str(e), 'validation') from None
    result = add_webhook(repo_url, hook, secret, also=also)
    return dict(result, hook=hook, branch=branch, service=service)


# ── routes ──────────────────────────────────────────────────────────────────
def _ok(data):
    return jsonify(ok=True, data=data)


def _fail(error, code='failed', status=400):
    return jsonify(ok=False, error=error, code=code), status


@bp.errorhandler(GitError)
def _git_error(error):
    return _fail(str(error), error.code, error.status)


@bp.before_request
def _guard():
    if request.method in ('POST', 'PUT', 'PATCH', 'DELETE'):
        if request.headers.get('X-Requested-With') != 'ats-monitor' or not security.same_origin():
            return _fail('missing X-Requested-With header', 'forbidden', 403)
    if request.content_length and request.content_length > MAX_BODY:
        return _fail('request body too large', 'validation', 413)


def _json(allowed):
    data = request.get_json(silent=True, force=True) if request.data else {}
    if not isinstance(data, dict):
        raise GitError('request body must be a JSON object', 'validation')
    if set(data) - set(allowed):
        raise GitError('Unknown field', 'validation')
    return data


@bp.route('/hosts', methods=['GET'])
def route_hosts():
    return _ok({'hosts': [public(h) for h in _load()], 'kinds': KINDS})


@bp.route('/hosts', methods=['POST'])
def route_add_host():
    data = _json({'kind', 'base_url', 'token'})
    return _ok(add_host(data.get('kind'), data.get('base_url'), data.get('token')))


@bp.route('/hosts/<host_id>', methods=['DELETE'])
def route_remove_host(host_id):
    return _ok(remove_host(host_id))


@bp.route('/hosts/<host_id>/repos', methods=['GET'])
def route_repos(host_id):
    return _ok(repos(host_id, request.args.get('q', '')[:100]))


@bp.route('/parse', methods=['POST'])
def route_parse():
    return _ok(parse(_json({'url'}).get('url')))


@bp.route('/webhook', methods=['POST'])
def route_webhook():
    data = _json({'repository', 'server_id', 'service', 'branch'})
    return _ok(connect_service(data.get('repository'), data.get('server_id'), data.get('service'), data.get('branch') or 'main'))


@bp.route('/deploy-key', methods=['POST'])
def route_deploy_key():
    data = _json({'repository', 'title', 'public_key'})
    return _ok(add_deploy_key(data.get('repository'), data.get('title'), data.get('public_key')))
