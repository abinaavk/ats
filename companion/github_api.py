"""GitHub connection (OAuth device flow) and the repository picker.

The operator registers a GitHub OAuth App once (client ID only: no secret, no callback URL, "Enable Device Flow" ticked), pastes its
client ID, and approves a short code on github.com. The resulting token lets the deploy dialog list the account's repositories.
Cloning and pulling is NOT done with this token: each server's service user is logged in to GitHub with the GitHub CLI
(`sudo -u <service user> -H gh auth login`), and ATS gives git gh as its credential helper (ATS ats_github.py).

Where things live and what never happens (each is tested):
  * The token is stored in this Monitor's private security database (mode 0600) and is NEVER sent to the browser, logged,
    placed in a URL or command line, or sent to ATS on any server.
  * The browser only ever says "I picked owner/name". At deploy time the Monitor checks that the connected account can see that
    exact repository and sends ATS the plain https://github.com/owner/name.git URL, private or public.
  * A deploy to a Global server is resolved the same way by THIS Monitor before it is forwarded (the Global's Monitor has no token).
  * These routes always run on this Monitor, whichever server is selected: /api/github/ is not forwarded to Global servers.
  * Redirects are never followed, so the token cannot be sent to another host.

Standard library only (urllib): nothing to install.
"""
import http.client
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from flask import Blueprint, jsonify, request

import security

bp = Blueprint('github', __name__, url_prefix='/api/github')

GITHUB = os.environ.get('ATS_GITHUB_BASE') or 'https://github.com'              # overridden only by the test suite
GITHUB_API = os.environ.get('ATS_GITHUB_API') or 'https://api.github.com'       # overridden only by the test suite
SCOPE = 'repo'          # the narrowest scope that lets an OAuth token list and clone private repositories
KEY = 'github'
TIMEOUT = 15
MAX_PAGES = 10          # 1000 repositories
CACHE_SECONDS = 120
CLIENT_ID_RE = re.compile(r'[A-Za-z0-9._-]{10,64}')
TOKEN_RE = re.compile(r'[A-Za-z0-9_-]{20,255}')
REPO_RE = re.compile(r'([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100})')
CLONE_RE = re.compile(r'https://github\.com/([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100}?)(?:\.git)?/?')
MAX_BODY = 4096

_cache = {}             # token digest -> (time, repos)


class GithubError(Exception):
    def __init__(self, message, code='failed', status=400):
        super().__init__(message)
        self.code, self.status = code, status


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


# ── storage ────────────────────────────────────────────────────────────────
def _load():
    with security.database() as db:
        row = db.execute('SELECT value FROM security_meta WHERE key=?', (KEY,)).fetchone()
    try:
        state = json.loads(row['value']) if row else {}
    except ValueError:
        state = {}
    return state if isinstance(state, dict) else {}


def _save(state):
    with security.database() as db:
        db.execute('INSERT INTO security_meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', (KEY, json.dumps(state)))


# ── HTTP ───────────────────────────────────────────────────────────────────
def _http(method, url, token=None, form=None, accept='application/vnd.github+json'):
    headers = {'Accept': accept, 'User-Agent': 'ats-monitor', 'X-GitHub-Api-Version': '2022-11-28'}
    data = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers['Content-Type'] = 'application/x-www-form-urlencoded'
    if token:
        headers['Authorization'] = 'Bearer ' + token
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    status, raw, response_headers = 200, b'', {}
    try:
        with _opener.open(req, timeout=TIMEOUT) as response:
            raw, response_headers = response.read(8_000_000), dict(response.headers)
    except urllib.error.HTTPError as error:
        try:
            status, raw, response_headers = error.code, error.read(200_000), dict(error.headers or {})
        except (OSError, http.client.HTTPException):
            status, raw, response_headers = error.code, b'', dict(error.headers or {})
    except (urllib.error.URLError, OSError, TimeoutError, http.client.HTTPException) as error:
        # HTTPException: a reply cut short (IncompleteRead) or not HTTP at all (BadStatusLine) - still "cannot reach", never a 500.
        reason = str(getattr(error, 'reason', error))
        raise GithubError('Cannot reach GitHub (' + (reason.replace(token, '***') if token else reason)[:120] + ')', 'unreachable', 502) from None
    try:
        body = json.loads(raw.decode('utf-8', 'replace')) if raw.strip() else None
    except ValueError:
        body = None
    return status, body, response_headers


def _message(body):
    return str(body.get('message') or body.get('error_description') or body.get('error') or '')[:200] if isinstance(body, dict) else ''


# ── connection ─────────────────────────────────────────────────────────────
def status_of(state):
    pending = state.get('pending') or {}
    live = bool(pending) and pending.get('expires_at', 0) > time.time()
    return {'client_id': state.get('client_id'), 'connected': bool(state.get('token')), 'login': state.get('login'),
            'connected_at': state.get('connected_at'),
            'pending': ({'user_code': pending['user_code'], 'verification_uri': pending['verification_uri'], 'expires_at': pending['expires_at'],
                         'interval': pending['interval']} if live else None)}


def set_client(client_id):
    if not isinstance(client_id, str) or not CLIENT_ID_RE.fullmatch(client_id.strip()):
        raise GithubError("That does not look like a GitHub OAuth client ID (10 to 64 letters, digits, '.', '_' or '-')", 'validation')
    client_id = client_id.strip()
    state = _load()
    if state.get('client_id') != client_id:
        state = {'client_id': client_id}                     # a different app invalidates any sign-in made with the old one
        _cache.clear()
        _save(state)
        security.record('github_client_changed', client_id)
    return status_of(state)


def start():
    state = _load()
    if not state.get('client_id'):
        raise GithubError('Enter the OAuth app client ID first', 'validation')
    code, body, _ = _http('POST', GITHUB + '/login/device/code', form={'client_id': state['client_id'], 'scope': SCOPE}, accept='application/json')
    if code != 200 or not isinstance(body, dict) or not body.get('device_code'):
        error = (body or {}).get('error') if isinstance(body, dict) else None
        hints = {'device_flow_disabled': 'Device flow is off for this OAuth app. In its GitHub settings tick "Enable Device Flow" and try again.',
                 'incorrect_client_credentials': 'GitHub does not recognise that client ID. Check it in the OAuth app\'s settings.'}
        raise GithubError(hints.get(error) or ('GitHub refused the sign-in request' + (': ' + _message(body) if _message(body) else '')), 'failed', 400)
    try:
        interval = max(5, int(body.get('interval') or 5))
        expires = max(60, int(body.get('expires_in') or 900))
    except (TypeError, ValueError):
        interval, expires = 5, 900
    uri = str(body.get('verification_uri') or 'https://github.com/login/device')
    if not uri.startswith('https://github.com/'):
        uri = 'https://github.com/login/device'            # never show a link GitHub did not issue from github.com
    state['pending'] = {'device_code': body['device_code'], 'user_code': str(body.get('user_code', ''))[:32], 'verification_uri': uri,
                        'interval': interval, 'expires_at': time.time() + expires, 'last_poll': time.time()}      # GitHub asks clients to wait one interval before the first poll
    _save(state)
    return status_of(state)['pending']


def poll():
    state = _load()
    pending = state.get('pending')
    if not pending:
        raise GithubError('No GitHub sign-in is in progress', 'validation')
    now = time.time()
    if pending['expires_at'] <= now:
        state.pop('pending', None)
        _save(state)
        return {'status': 'expired'}
    if now < pending.get('last_poll', 0) + pending['interval']:
        return {'status': 'pending', 'interval': pending['interval']}          # asked too early: do not bother GitHub
    pending['last_poll'] = now
    _save(state)
    code, body, _ = _http('POST', GITHUB + '/login/oauth/access_token', accept='application/json',
                          form={'client_id': state['client_id'], 'device_code': pending['device_code'], 'grant_type': 'urn:ietf:params:oauth:grant-type:device_code'})
    body = body if isinstance(body, dict) else {}
    error = body.get('error')
    if error == 'authorization_pending':
        return {'status': 'pending', 'interval': pending['interval']}
    if error == 'slow_down':
        pending['interval'] = int(body.get('interval') or pending['interval'] + 5)
        _save(state)
        return {'status': 'pending', 'interval': pending['interval']}
    if error in ('expired_token', 'access_denied'):
        state.pop('pending', None)
        _save(state)
        return {'status': 'expired' if error == 'expired_token' else 'denied'}
    token = body.get('access_token')
    if error or code != 200 or not isinstance(token, str) or not TOKEN_RE.fullmatch(token):
        raise GithubError('GitHub did not complete the sign-in' + (': ' + _message(body) if _message(body) else ''), 'failed', 502)
    user_code, user, _ = _http('GET', GITHUB_API + '/user', token=token)
    if user_code != 200 or not isinstance(user, dict) or not user.get('login'):
        raise GithubError('Signed in, but GitHub would not say who you are' + (': ' + _message(user) if _message(user) else ''), 'failed', 502)
    state.pop('pending', None)
    state.update(token=token, login=str(user['login'])[:100], connected_at=int(now))
    _save(state)
    _cache.clear()
    security.record('github_connected', state['login'])
    return {'status': 'connected', 'login': state['login']}


def disconnect():
    state = _load()
    login = state.get('login')
    if state.get('token') or state.get('pending'):
        _save({'client_id': state['client_id']} if state.get('client_id') else {})
        _cache.clear()
        security.record('github_disconnected', login)
    return status_of(_load())


# ── using the connection ───────────────────────────────────────────────────
def _token():
    token = _load().get('token')
    if not token:
        raise GithubError('GitHub is not connected on this Monitor', 'not_connected', 409)
    return token


def _api(path, token, params=None):
    code, body, _ = _http('GET', GITHUB_API + path + ('?' + urllib.parse.urlencode(params) if params else ''), token=token)
    if code == 401:
        state = _load()
        if state.get('token') == token:                       # the token is dead; forget it so the UI offers to reconnect
            _save({'client_id': state['client_id']} if state.get('client_id') else {})
            _cache.clear()
        raise GithubError('GitHub rejected the saved sign-in (revoked or expired). Connect again.', 'not_connected', 409)
    if code == 403 and isinstance(body, dict) and 'rate limit' in _message(body).lower():
        raise GithubError('GitHub is rate limiting this account; try again in a few minutes', 'busy', 429)
    if code in (301, 302, 307, 308):
        raise GithubError('That repository has moved or been renamed; pick it again from the list', 'notfound', 404)
    if code == 404:
        raise GithubError('GitHub says that does not exist or the connected account cannot see it', 'notfound', 404)
    if code != 200:
        raise GithubError('GitHub returned an error (HTTP %d)%s' % (code, ': ' + _message(body) if _message(body) else ''), 'failed', 502)
    return body


def repos(query=''):
    token = _token()
    key = security.digest(token)
    cached = _cache.get(key)
    if cached and time.time() - cached[0] < CACHE_SECONDS:
        items, truncated = cached[1], cached[2]
    else:
        items, truncated = [], False
        for page in range(1, MAX_PAGES + 1):
            chunk = _api('/user/repos', token, {'per_page': 100, 'page': page, 'sort': 'pushed', 'direction': 'desc',
                                                'affiliation': 'owner,collaborator,organization_member'})
            if not isinstance(chunk, list):
                raise GithubError('GitHub sent an answer that could not be understood', 'failed', 502)
            for r in chunk:
                if not isinstance(r, dict) or r.get('disabled') or not REPO_RE.fullmatch(str(r.get('full_name', ''))):
                    continue
                items.append({'full_name': r['full_name'], 'private': bool(r.get('private')), 'default_branch': str(r.get('default_branch') or 'main'),
                              'description': str(r.get('description') or '')[:160], 'pushed_at': r.get('pushed_at'), 'language': r.get('language'),
                              'fork': bool(r.get('fork')), 'archived': bool(r.get('archived'))})
            if len(chunk) < 100:
                break
        else:
            truncated = True
        _cache[key] = (time.time(), items, truncated)
    q = (query or '').strip().lower()
    found = [r for r in items if not q or q in r['full_name'].lower() or q in r['description'].lower()]
    return {'repos': found[:100], 'total': len(found), 'truncated': truncated, 'login': _load().get('login')}


def branches(full_name):
    if not isinstance(full_name, str) or not REPO_RE.fullmatch(full_name):
        raise GithubError('Choose a repository first', 'validation')
    chunk = _api('/repos/%s/branches' % full_name, _token(), {'per_page': 100})
    if not isinstance(chunk, list):
        raise GithubError('GitHub sent an answer that could not be understood', 'failed', 502)
    return {'branches': [str(b['name']) for b in chunk if isinstance(b, dict) and b.get('name')][:100]}


def clone_url(repo_url, full_name):
    """The URL to clone `full_name`: always the plain https://github.com/owner/name.git, never with a token. A private
    repository is cloned through gh, logged in as the service user on the target server.
    `repo_url` must be the plain https://github.com/owner/name URL of that same repository, and the connected account must
    be able to see it (so a typo or a revoked connection stops the deploy here, with a reason)."""
    found = CLONE_RE.fullmatch(repo_url or '')
    if not found or not isinstance(full_name, str) or not REPO_RE.fullmatch(full_name) or '%s/%s' % found.groups() != full_name:
        raise GithubError('The repository URL does not match the repository picked from GitHub. Pick it again.', 'validation')
    token = _token()
    detail = _api('/repos/%s' % full_name, token)
    if not isinstance(detail, dict):
        raise GithubError('GitHub sent an answer that could not be understood', 'failed', 502)
    return 'https://github.com/%s.git' % full_name


def apply_to_body(body):
    """Resolve a `github_repo` hint in a deploy/redeploy request body into the real repo_url. Returns a new dict without the hint.
    Anything else in the body is passed through untouched."""
    if not isinstance(body, dict) or 'github_repo' not in body:
        return body
    body = dict(body)
    full_name = body.pop('github_repo')
    body['repo_url'] = clone_url(body.get('repo_url'), full_name)
    return body


# ── routes ─────────────────────────────────────────────────────────────────
def _ok(data):
    return jsonify(ok=True, data=data)


def _fail(error, code='failed', status=400):
    return jsonify(ok=False, error=error, code=code), status


@bp.errorhandler(GithubError)
def _github_error(error):
    return _fail(str(error), error.code, error.status)


@bp.before_request
def _guard():
    if request.method in ('POST', 'PUT', 'PATCH', 'DELETE'):
        if request.headers.get('X-Requested-With') != 'ats-monitor' or not security.same_origin():
            return _fail('missing X-Requested-With header', 'forbidden', 403)
    if request.content_length and request.content_length > MAX_BODY:
        return _fail('request body too large', 'validation', 413)


def _json():
    if not request.data:
        return {}
    data = request.get_json(silent=True, force=True)
    if not isinstance(data, dict):
        raise GithubError('request body must be a JSON object', 'validation')
    return data


@bp.route('/status', methods=['GET'])
def route_status():
    return _ok(status_of(_load()))


@bp.route('/client', methods=['PUT'])
def route_client():
    data = _json()
    if set(data) - {'client_id'}:
        raise GithubError('Unknown field', 'validation')
    return _ok(set_client(data.get('client_id')))


@bp.route('/connect', methods=['POST'])
def route_connect():
    if _json():
        raise GithubError('Unknown field', 'validation')
    return _ok(start())


@bp.route('/poll', methods=['POST'])
def route_poll():
    if _json():
        raise GithubError('Unknown field', 'validation')
    return _ok(poll())


@bp.route('/connection', methods=['DELETE'])
def route_disconnect():
    return _ok(disconnect())


@bp.route('/repos', methods=['GET'])
def route_repos():
    if set(request.args) - {'q'}:
        raise GithubError('Unknown parameter', 'validation')
    return _ok(repos(request.args.get('q', '')[:100]))


@bp.route('/branches', methods=['GET'])
def route_branches():
    if set(request.args) - {'repo'}:
        raise GithubError('Unknown parameter', 'validation')
    return _ok(branches(request.args.get('repo', '')))
