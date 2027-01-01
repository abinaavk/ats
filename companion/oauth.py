"""Connecting an app such as Claude: the app sends the person here, they sign in, see what it wants and approve it.

This is OAuth 2.1 as the MCP specification asks for it: the authorization code flow with PKCE, public clients only. An app says
who it is in one of two ways: by the address of a document about itself (a client ID metadata document, what Claude does), or by
registering first. Either way its name is only what it says about itself, so the page shows where the answer will be sent.

What an approval makes is a row in api_keys (kind 'oauth'): the same limits, list, log and "Revoke" as a key someone made by
hand. An access token lasts an hour, a refresh token changes with every use. Both are stored as hashes, and both work for the MCP
server only.
"""
import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import re
import secrets
import socket
import ssl
import time
from urllib.parse import urlencode, urlsplit

from flask import Blueprint, g, jsonify, redirect, render_template, request

bp = Blueprint('oauth', __name__)

CODE_SECONDS = 300
ACCESS_SECONDS = 3600
REFRESH_SECONDS = 90 * 86400
GRACE = 120                    # an app whose answer got lost may send the same refresh token once more within this time
DOCUMENT_BYTES = 64 * 1024
DAYS = (30, 90, 365)
LOOPBACK = ('localhost', '127.0.0.1', '[::1]')


def create_tables(db):
    db.executescript('''
      CREATE TABLE IF NOT EXISTS oauth_clients(id TEXT PRIMARY KEY, name TEXT NOT NULL, redirect_uris TEXT NOT NULL, created_at REAL, last_used REAL);
      CREATE TABLE IF NOT EXISTS oauth_codes(code_hash TEXT PRIMARY KEY, key_id TEXT NOT NULL, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL, challenge TEXT NOT NULL,
        expires_at REAL NOT NULL, used_at REAL);
      CREATE TABLE IF NOT EXISTS oauth_tokens(token_hash TEXT PRIMARY KEY, key_id TEXT NOT NULL, kind TEXT NOT NULL, expires_at REAL NOT NULL, used_at REAL);
      CREATE INDEX IF NOT EXISTS oauth_tokens_key ON oauth_tokens(key_id);
    ''')


# ── what this server offers ─────────────────────────────────────────────────
def resource():
    import public_url
    return public_url.base() + '/mcp'


@bp.before_request
def _off():
    import api_keys
    if not api_keys.enabled():
        return jsonify(error='not_found'), 404


@bp.get('/.well-known/oauth-protected-resource')
@bp.get('/.well-known/oauth-protected-resource/mcp')
def protected_resource():
    import public_url
    return jsonify(resource=resource(), authorization_servers=[public_url.base()], bearer_methods_supported=['header'], scopes_supported=['ats'], resource_name='ATS Monitor')


@bp.get('/.well-known/oauth-authorization-server')
def server_metadata():
    import public_url
    base = public_url.base()
    return jsonify(issuer=base, authorization_endpoint=base + '/oauth/authorize', token_endpoint=base + '/oauth/token', registration_endpoint=base + '/oauth/register',
                   revocation_endpoint=base + '/oauth/revoke', response_types_supported=['code'], grant_types_supported=['authorization_code', 'refresh_token'],
                   code_challenge_methods_supported=['S256'], token_endpoint_auth_methods_supported=['none'], revocation_endpoint_auth_methods_supported=['none'],
                   scopes_supported=['ats'], client_id_metadata_document_supported=True, authorization_response_iss_parameter_supported=True)


# ── who the app says it is ──────────────────────────────────────────────────
class Problem(Exception):
    """Something wrong with the request itself. `safe`: the app's address checked out, so the answer may go there."""

    def __init__(self, error, description, safe=False):
        super().__init__(description)
        self.error, self.description, self.safe = error, description, safe


def _loopback(uri):
    u = urlsplit(uri)
    return u.scheme == 'http' and u.netloc.rsplit(':', 1)[0].lower() in LOOPBACK or u.scheme == 'http' and u.netloc.lower() in LOOPBACK


def valid_redirect(uri):
    """https anywhere, or http to this very computer (an app on it that listens for the answer)."""
    if not isinstance(uri, str) or len(uri) > 500 or re.search(r'[\x00-\x20\x7f"<>\\]', uri):
        return False
    try:
        u = urlsplit(uri)
        _ = u.port
    except ValueError:
        return False
    if u.fragment or u.username is not None or not u.hostname:
        return False
    return u.scheme == 'https' or _loopback(uri)


def redirect_allowed(uri, registered):
    if not valid_redirect(uri):
        return False
    if uri in registered:
        return True
    if not _loopback(uri):
        return False
    # An app on this computer takes whatever port is free (RFC 8252), so the port is the one thing that may differ.
    mine = urlsplit(uri)
    return any(_loopback(r) and (urlsplit(r).hostname, urlsplit(r).path, urlsplit(r).query) == (mine.hostname, mine.path, mine.query) for r in registered if valid_redirect(r))


def _name(value, fallback):
    value = re.sub(r'[\x00-\x1f\x7f<>]+', ' ', value).strip()[:60] if isinstance(value, str) else ''
    return value or fallback


def fetch_document(url):
    """The JSON at the address an app gives as its identity. The app chose the address, so it may only lead to the public
    internet: the name is resolved once, every address it has must be public, and the connection goes to exactly that address."""
    u = urlsplit(url)
    try:
        ok = u.scheme == 'https' and u.port in (None, 443) and u.username is None and not u.fragment and u.hostname and len(u.path) > 1 and len(url) <= 500
    except ValueError:
        ok = False
    if not ok or '..' in u.path or re.search(r'[^!-~]', url):
        raise Problem('invalid_client', 'The app\'s address is not one that can be looked up.')
    try:
        found = {info[4][0] for info in socket.getaddrinfo(u.hostname, 443, type=socket.SOCK_STREAM)}
        if not found or not all(ipaddress.ip_address(ip.split('%')[0]).is_global for ip in found):
            raise Problem('invalid_client', 'The app\'s address leads to a private network.')
        raw = socket.create_connection((sorted(found, key=lambda ip: ':' in ip)[0], 443), timeout=5)
        try:
            connection = http.client.HTTPSConnection(u.hostname, timeout=5)
            connection.sock = ssl.create_default_context().wrap_socket(raw, server_hostname=u.hostname)
            connection.request('GET', u.path + ('?' + u.query if u.query else ''), headers={'Accept': 'application/json', 'User-Agent': 'ATS-Monitor'})
            answer = connection.getresponse()
            data = answer.read(DOCUMENT_BYTES + 1)
        finally:
            raw.close()
        if answer.status != 200 or len(data) > DOCUMENT_BYTES:
            raise Problem('invalid_client', 'The app\'s address did not answer with a document about it.')
        value = json.loads(data)
    except (OSError, ValueError, http.client.HTTPException):
        raise Problem('invalid_client', 'The app\'s address could not be read.') from None
    if not isinstance(value, dict) or value.get('client_id') != url:
        raise Problem('invalid_client', 'The document at the app\'s address is not about that address.')
    return value


def client(db, client_id):
    """{id, name, redirect_uris, host}: `host` is set when the app proved an address of its own."""
    if not isinstance(client_id, str) or not client_id or len(client_id) > 500:
        raise Problem('invalid_client', 'The app did not say who it is.')
    row = db.execute('SELECT * FROM oauth_clients WHERE id=?', (client_id,)).fetchone()
    by_address = client_id.startswith('https://')
    if row and (not by_address or time.time() - row['created_at'] < 3600):
        return {'id': row['id'], 'name': row['name'], 'redirect_uris': json.loads(row['redirect_uris']), 'host': urlsplit(client_id).hostname if by_address else None}
    if not by_address:
        raise Problem('invalid_client', 'This app is not registered here any more. Remove the connection in the app and add it again.')
    value = fetch_document(client_id)
    uris = [x for x in value.get('redirect_uris') or [] if valid_redirect(x)][:20] if isinstance(value.get('redirect_uris'), list) else []
    if not uris:
        raise Problem('invalid_client', 'The app does not say where to send the answer.')
    host = urlsplit(client_id).hostname
    name = _name(value.get('client_name'), host)
    db.execute('INSERT INTO oauth_clients VALUES(?,?,?,?,NULL) ON CONFLICT(id) DO UPDATE SET name=excluded.name,redirect_uris=excluded.redirect_uris,created_at=excluded.created_at',
               (client_id, name, json.dumps(uris), time.time()))
    return {'id': client_id, 'name': name, 'redirect_uris': uris, 'host': host}


@bp.post('/oauth/register')
def register():
    """Dynamic client registration, for apps that have no address of their own. It gives nothing by itself: a person still approves."""
    import api_keys
    import security
    if api_keys.rate.hit(('register', security.client_ip()), 20, 3600):
        return jsonify(error='slow_down', error_description='Too many registrations from this address'), 429
    data = request.get_json(silent=True)
    uris = data.get('redirect_uris') if isinstance(data, dict) else None
    if not isinstance(uris, list) or not 1 <= len(uris) <= 20 or not all(valid_redirect(u) for u in uris):
        return jsonify(error='invalid_redirect_uri', error_description='Give https addresses, or http on localhost'), 400
    ident, name = 'app_' + secrets.token_urlsafe(16), _name(data.get('client_name'), 'An app')
    with security.database() as db:
        db.execute('DELETE FROM oauth_clients WHERE last_used IS NULL AND created_at<?', (time.time() - 86400,))
        if db.execute('SELECT count(*) FROM oauth_clients').fetchone()[0] >= 500:
            return jsonify(error='temporarily_unavailable'), 503
        db.execute('INSERT INTO oauth_clients VALUES(?,?,?,?,NULL)', (ident, name, json.dumps(uris), time.time()))
    return jsonify(client_id=ident, client_id_issued_at=int(time.time()), client_name=name, redirect_uris=uris, grant_types=['authorization_code', 'refresh_token'],
                   response_types=['code'], token_endpoint_auth_method='none'), 201


# ── the person decides ──────────────────────────────────────────────────────
def _asked(db):
    """The app and its request, checked. Until the address for the answer is known to be the app's own, nothing is sent there."""
    q = request.args
    app = client(db, q.get('client_id'))
    target = q.get('redirect_uri') or (app['redirect_uris'][0] if len(app['redirect_uris']) == 1 else '')
    if not redirect_allowed(target, app['redirect_uris']):
        raise Problem('invalid_request', 'The address the app wants the answer at is not one of its own.')
    if q.get('response_type') != 'code':
        raise Problem('unsupported_response_type', 'Only the authorization code flow is supported', True)
    if q.get('code_challenge_method') != 'S256' or not re.fullmatch(r'[A-Za-z0-9_-]{43}', q.get('code_challenge', '')):
        raise Problem('invalid_request', 'PKCE with S256 is required', True)
    if q.get('resource') and q['resource'].rstrip('/') not in (resource(), resource()[:-4]):
        raise Problem('invalid_target', 'That is not this server', True)
    return app, target


def _answer(target, **values):
    import public_url
    values = {k: v for k, v in dict(values, state=request.args.get('state'), iss=public_url.base()).items() if v is not None}
    return redirect(target + ('&' if urlsplit(target).query else '?') + urlencode(values), 302)


@bp.route('/oauth/authorize', methods=['GET', 'POST'])
def authorize():
    import access
    import accounts
    import api_keys
    import security
    try:
        with security.database() as db:          # closed before the password is checked: that writes too
            app, target = _asked(db)
            own = accounts.grants(db, g.account['id'])
    except Problem as problem:
        if problem.safe and request.args.get('redirect_uri'):
            return _answer(request.args['redirect_uri'], error=problem.error, error_description=problem.description)
        return _page(problem.description)
    account, form, error = g.account, request.form, None
    if not account['api']:
        return _page('Your account may not connect apps. Ask an administrator to turn on API access for you.')
    # Only what the account itself may do somewhere is offered.
    offered = {k: v for k, v in access.KEY_GROUPS.items() if account['admin'] or any(k in x['perms'] for x in own)}
    if request.method == 'POST':
        if not security.same_origin() or not security.same_secret(form.get('csrf_token', ''), security.digest('csrf:' + g.auth_token)):
            error = 'The form was refreshed. Try again.'
        elif form.get('decision') != 'approve':
            security.record('app_refused', app['name'])
            return _answer(target, error='access_denied', error_description='The person did not approve it')
        elif not security.password_ok(form.get('password', '')):
            error = 'Password incorrect, or too many attempts. Try again later.'
        else:
            try:
                return _answer(target, code=_approve(app, target, form, offered))
            except ValueError as problem:
                error = str(problem)
    return _page(error, app=app, target=target, offered=offered), 400 if error else 200


def _approve(app, target, form, offered):
    """Make the connection and the code that the app exchanges for its first token."""
    import api_keys
    import security
    modes = api_keys.valid_modes({k: form.get('mode_' + k, 'off') for k in offered})
    days = int(form['days']) if form.get('days', '').isdigit() and int(form['days']) in DAYS else None
    code, now = secrets.token_urlsafe(32), time.time()
    with security.database() as db:
        row, _ = api_keys.make(db, g.account['id'], app['name'], modes, None, api_keys.valid_days(days), kind='oauth', client_id=app['id'])
        db.execute('DELETE FROM oauth_codes WHERE expires_at<?', (now - 86400,))
        db.execute('INSERT INTO oauth_codes VALUES(?,?,?,?,?,?,NULL)', (api_keys.hashed(code), row['id'], app['id'], target, request.args['code_challenge'], now + CODE_SECONDS))
        db.execute('UPDATE oauth_clients SET last_used=? WHERE id=?', (now, app['id']))
    security.record('app_connected', f"{app['name']} · answers go to {urlsplit(target).hostname}", target=app['name'])
    return code


def _page(error, app=None, target=None, offered=None):
    import access
    import api_keys
    import ats_config
    import security
    html = render_template('connect.html', error=error, app=app, where=urlsplit(target).hostname if target else None, local=bool(target) and _loopback(target), offered=offered,
                           defaults=api_keys.DEFAULT_MODES, days=DAYS, account=g.account, csrf=security.digest('csrf:' + g.auth_token), server_name=ats_config.server_name(),
                           chosen=request.form, groups=access.KEY_GROUPS, minutes=api_keys.APPROVAL_SECONDS // 60)
    if app:
        return html
    return html, 400


# ── tokens ──────────────────────────────────────────────────────────────────
def _issue(db, key_id):
    import api_keys
    now, row = time.time(), api_keys.find(db, key_id)
    until = row['expires_at'] or float('inf')
    out = {'token_type': 'Bearer', 'expires_in': int(min(ACCESS_SECONDS, until - now)), 'scope': 'ats'}
    for kind, prefix, seconds in (('access', 'atso_', ACCESS_SECONDS), ('refresh', 'atsr_', REFRESH_SECONDS)):
        raw = prefix + secrets.token_urlsafe(32)
        db.execute('INSERT INTO oauth_tokens VALUES(?,?,?,?,NULL)', (api_keys.hashed(raw), key_id, kind, min(now + seconds, until)))
        out[kind + '_token'] = raw
    db.execute('DELETE FROM oauth_tokens WHERE expires_at<?', (now - 86400,))
    return out


def _refuse(error, description, status=400):
    return jsonify(error=error, error_description=description), status


@bp.post('/oauth/token')
def token():
    import api_keys
    import security
    if api_keys.rate.hit(('token', security.client_ip()), 60, 60):
        return _refuse('slow_down', 'Too many requests', 429)
    form = request.form
    with security.database() as db:
        if form.get('grant_type') == 'authorization_code':
            row = db.execute('SELECT * FROM oauth_codes WHERE code_hash=?', (api_keys.hashed(form.get('code', '')),)).fetchone()
            if not row or row['expires_at'] < time.time() or row['client_id'] != form.get('client_id') or (form.get('redirect_uri') or row['redirect_uri']) != row['redirect_uri']:
                return _refuse('invalid_grant', 'This code does not work. Connect again.')
            if row['used_at']:
                # Sent twice: one of the two is not the app. Neither keeps what the code gave.
                api_keys.revoke(db, row['key_id'])
                security.audit(db, 'app_code_reused', detail='The connection was removed', outcome='denied', key_id=row['key_id'])
                return _refuse('invalid_grant', 'This code was used already. Connect again.')
            verifier = form.get('code_verifier', '')
            made = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode('utf-8', 'surrogatepass')).digest()).rstrip(b'=').decode()
            if not re.fullmatch(r'[A-Za-z0-9._~-]{43,128}', verifier) or not hmac.compare_digest(made, row['challenge']):
                return _refuse('invalid_grant', 'The code verifier does not match')
            if db.execute('UPDATE oauth_codes SET used_at=? WHERE code_hash=? AND used_at IS NULL', (time.time(), row['code_hash'])).rowcount != 1:
                return _refuse('invalid_grant', 'This code was used already. Connect again.')
            key_id = row['key_id']
        elif form.get('grant_type') == 'refresh_token':
            row = db.execute("SELECT * FROM oauth_tokens WHERE token_hash=? AND kind='refresh'", (api_keys.hashed(form.get('refresh_token', '')),)).fetchone()
            if not row or row['expires_at'] < time.time():
                return _refuse('invalid_grant', 'This connection has ended. Connect again.')
            if row['used_at'] and time.time() - row['used_at'] > GRACE:
                api_keys.revoke(db, row['key_id'])
                security.audit(db, 'app_token_reused', detail='The connection was removed', outcome='denied', key_id=row['key_id'])
                return _refuse('invalid_grant', 'This connection has ended. Connect again.')
            if form.get('client_id') and form['client_id'] != api_keys.find(db, row['key_id'])['client_id']:
                return _refuse('invalid_grant', 'This token belongs to another app')
            db.execute('UPDATE oauth_tokens SET used_at=coalesce(used_at,?) WHERE token_hash=?', (time.time(), row['token_hash']))
            key_id = row['key_id']
        else:
            return _refuse('unsupported_grant_type', 'Use authorization_code or refresh_token')
        if not api_keys.usable(db, api_keys.find(db, key_id)):
            return _refuse('invalid_grant', 'This connection has ended. Connect again.')
        return jsonify(_issue(db, key_id))


@bp.post('/oauth/revoke')
def revoke():
    """An app that is being removed gives its token back. The answer is the same whether it knew one or not (RFC 7009)."""
    import api_keys
    import security
    with security.database() as db:
        row = db.execute('SELECT key_id FROM oauth_tokens WHERE token_hash=?', (api_keys.hashed(request.form.get('token', '')),)).fetchone()
        if row:
            api_keys.revoke(db, row['key_id'])
            security.audit(db, 'app_disconnected_itself', key_id=row['key_id'])
    return '', 200


def by_token(db, raw):
    """The connection an access token belongs to, for api_keys.authenticate."""
    import api_keys
    row = db.execute("SELECT * FROM oauth_tokens WHERE token_hash=? AND kind='access' AND expires_at>?", (api_keys.hashed(raw), time.time())).fetchone()
    return api_keys.find(db, row['key_id']) if row else None
