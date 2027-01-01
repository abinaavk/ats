"""Cloudflare DNS from the Monitor: one API token kept here, used to add, change and remove DNS records for every server.

Before this, each ATS server kept its own Cloudflare token for its own services (manage_api /cloudflare/dns, still
available). With a token on the Monitor, servers need none: when a service gets a subdomain, the Monitor points it at that
server's tunnel (a proxied CNAME to <tunnel id>.cfargotunnel.com), and removes it when the service goes.

The token should be limited to Zone · DNS · Edit (and Zone · Zone · Read) on the zones you use. Where it lives and what
never happens (each is tested):
  * It is stored in this Monitor's private security database (mode 0600) and is never sent to the browser, logged, put in
    a URL or command line, or sent to any server.
  * Requests go only to api.cloudflare.com, redirects are not followed.
  * Only A, AAAA, CNAME and TXT records are changed, and only inside zones the token can see.

Standard library only.
"""
import http.client
import ipaddress
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from flask import Blueprint, jsonify, request

import security

bp = Blueprint('cloudflare_central', __name__, url_prefix='/api/cloudflare-dns')

API = 'https://api.cloudflare.com/client/v4'
KEY = 'cloudflare_token'
TIMEOUT = 15
MAX_BODY = 8192
TOKEN_RE = re.compile(r'[A-Za-z0-9_-]{20,128}')
ID_RE = re.compile(r'[0-9a-f]{32}')
TUNNEL_RE = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
NAME_RE = re.compile(r'(?:\*\.)?(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}')
TYPES = ('A', 'AAAA', 'CNAME', 'TXT')


class CloudflareError(Exception):
    def __init__(self, message, code='failed', status=400):
        super().__init__(message)
        self.code, self.status = code, status


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


# ── storage ─────────────────────────────────────────────────────────────────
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
        if state:
            db.execute('INSERT INTO security_meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', (KEY, json.dumps(state)))
        else:
            db.execute('DELETE FROM security_meta WHERE key=?', (KEY,))


def _token():
    token = _load().get('token')
    if not token:
        raise CloudflareError('Cloudflare is not connected on this Monitor', 'not_connected', 409)
    return token


# ── HTTP ────────────────────────────────────────────────────────────────────
def _call(method, path, token=None, body=None, params=None, raw=None):
    """`raw`: (content type, bytes), for the few requests whose body is not JSON."""
    token = token or _token()
    url = API + path + ('?' + urllib.parse.urlencode(params) if params else '')
    headers = {'Authorization': 'Bearer ' + token, 'Accept': 'application/json', 'User-Agent': 'ats-monitor'}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers['Content-Type'] = 'application/json'
    elif raw is not None:
        headers['Content-Type'], data = raw
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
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
        raise CloudflareError('Cannot reach Cloudflare (%s)' % reason[:120], 'unreachable', 502) from None
    try:
        parsed = json.loads(raw.decode('utf-8', 'replace')) if raw.strip() else {}
    except ValueError:
        parsed = {}
    if status == 200 and isinstance(parsed, dict) and (parsed.get('success') or path == '/graphql'):        # GraphQL says what went wrong in a 200
        return parsed
    errors = parsed.get('errors') if isinstance(parsed, dict) else None
    detail = '; '.join(str(e.get('message', ''))[:120] for e in errors or [] if isinstance(e, dict))
    if status in (401, 403) or any(isinstance(e, dict) and e.get('code') in (9109, 10000) for e in errors or []):
        raise CloudflareError('Cloudflare refused the token%s. Check that it can edit DNS on this zone.' % (': ' + detail if detail else ''), 'denied', 403)
    if status == 404:
        raise CloudflareError('Cloudflare says that does not exist%s' % (': ' + detail if detail else ''), 'notfound', 404)
    raise CloudflareError('Cloudflare returned an error (HTTP %d)%s' % (status, ': ' + detail if detail else ''), 'failed', 502)


# ── connection ─────────────────────────────────────────────────────────────
def status():
    state = _load()
    return {'connected': bool(state.get('token')), 'connected_at': state.get('connected_at'), 'zones': state.get('zones', [])}


def connect(token):
    token = (token or '').strip() if isinstance(token, str) else ''
    if not TOKEN_RE.fullmatch(token):
        raise CloudflareError('That does not look like a Cloudflare API token', 'validation')
    verified = _call('GET', '/user/tokens/verify', token)
    if (verified.get('result') or {}).get('status') != 'active':
        raise CloudflareError('Cloudflare says this token is not active', 'denied', 403)
    zones = _zones(token)
    if not zones:
        raise CloudflareError('The token works but cannot see any zone. Give it Zone · Zone · Read and Zone · DNS · Edit.', 'denied', 403)
    _save({'token': token, 'connected_at': int(time.time()), 'zones': zones})
    return status()


def disconnect():
    _save({})
    return status()


def _zones(token=None):
    out = []
    for page in range(1, 6):
        body = _call('GET', '/zones', token, params={'per_page': 50, 'page': page, 'status': 'active'})
        for z in body.get('result') or []:
            if isinstance(z, dict) and ID_RE.fullmatch(str(z.get('id', ''))) and NAME_RE.fullmatch(str(z.get('name', ''))):
                out.append({'id': z['id'], 'name': z['name']})
        info = body.get('result_info') or {}
        if page >= int(info.get('total_pages') or 1):
            break
    return out


def zone_for(hostname):
    """The connected zone that holds hostname (the longest matching zone name)."""
    hostname = _name(hostname)
    zones = sorted(_load().get('zones') or _zones(), key=lambda z: -len(z['name']))
    for z in zones:
        if hostname == z['name'] or hostname.endswith('.' + z['name']):
            return z
    raise CloudflareError('%s is not in any zone this token can edit' % hostname, 'notfound', 404)


# ── records ─────────────────────────────────────────────────────────────────
def _name(value):
    text = (value or '').strip().lower().rstrip('.') if isinstance(value, str) else ''
    if not NAME_RE.fullmatch(text) or len(text) > 253:
        raise CloudflareError('That is not a valid host name', 'validation')
    return text


def _record_body(kind, name, content, proxied=None, ttl=None):
    if kind not in TYPES:
        raise CloudflareError('Only A, AAAA, CNAME and TXT records can be changed here', 'validation')
    name = _name(name)
    content = (content or '').strip() if isinstance(content, str) else ''
    if kind == 'A':
        try:
            assert isinstance(ipaddress.ip_address(content), ipaddress.IPv4Address)
        except (ValueError, AssertionError):
            raise CloudflareError('An A record needs an IPv4 address', 'validation') from None
    elif kind == 'AAAA':
        try:
            assert isinstance(ipaddress.ip_address(content), ipaddress.IPv6Address)
        except (ValueError, AssertionError):
            raise CloudflareError('An AAAA record needs an IPv6 address', 'validation') from None
    elif kind == 'CNAME':
        content = _name(content)
    elif not content or len(content) > 2048 or any(ord(c) < 32 for c in content):
        raise CloudflareError('A TXT record needs printable text (up to 2048 characters)', 'validation')
    body = {'type': kind, 'name': name, 'content': content, 'ttl': 1}
    if ttl is not None:
        if not isinstance(ttl, int) or not (ttl == 1 or 60 <= ttl <= 86400):
            raise CloudflareError('TTL is 1 (automatic) or 60 to 86400 seconds', 'validation')
        body['ttl'] = ttl
    if kind in ('A', 'AAAA', 'CNAME'):
        body['proxied'] = True if proxied is None else bool(proxied)
    return body


def records(zone_id, kind=None, name=None):
    if not ID_RE.fullmatch(zone_id or '') or zone_id not in {z['id'] for z in _load().get('zones') or []}:
        raise CloudflareError('Choose one of the connected zones', 'validation')
    params = {'per_page': 100}
    if kind:
        params['type'] = kind
    if name:
        params['name'] = _name(name)
    out = []
    for page in range(1, 11):
        body = _call('GET', '/zones/%s/dns_records' % zone_id, params=dict(params, page=page))
        out += [{k: r.get(k) for k in ('id', 'type', 'name', 'content', 'proxied', 'ttl', 'comment')}
                for r in body.get('result') or [] if isinstance(r, dict) and r.get('type') in TYPES]
        if page >= int((body.get('result_info') or {}).get('total_pages') or 1):
            break
    return out


def create(kind, name, content, proxied=None, ttl=None, comment='Added by ATS Monitor'):
    body = _record_body(kind, name, content, proxied, ttl)
    zone = zone_for(body['name'])
    body['comment'] = str(comment)[:100]
    result = _call('POST', '/zones/%s/dns_records' % zone['id'], body=body).get('result') or {}
    return {'id': result.get('id'), 'zone': zone['name'], **{k: body[k] for k in ('type', 'name', 'content')}}


def update(record_id, kind, name, content, proxied=None, ttl=None):
    if not ID_RE.fullmatch(record_id or ''):
        raise CloudflareError('Invalid record', 'validation')
    body = _record_body(kind, name, content, proxied, ttl)
    zone = zone_for(body['name'])
    _call('PATCH', '/zones/%s/dns_records/%s' % (zone['id'], record_id), body=body)
    return {'id': record_id, 'zone': zone['name'], **{k: body[k] for k in ('type', 'name', 'content')}}


def delete(record_id, name):
    if not ID_RE.fullmatch(record_id or ''):
        raise CloudflareError('Invalid record', 'validation')
    zone = zone_for(name)
    _call('DELETE', '/zones/%s/dns_records/%s' % (zone['id'], record_id))
    return {'deleted': record_id, 'zone': zone['name']}


def point_to_tunnel(hostname, tunnel_id):
    """Make hostname a proxied CNAME to the tunnel. Updates an existing CNAME for the name; refuses to replace an A/AAAA."""
    if not TUNNEL_RE.fullmatch(str(tunnel_id or '').lower()):
        raise CloudflareError('That is not a Cloudflare tunnel ID', 'validation')
    hostname = _name(hostname)
    target = '%s.cfargotunnel.com' % tunnel_id.lower()
    zone = zone_for(hostname)
    existing = records(zone['id'], name=hostname)
    for r in existing:
        if r['type'] in ('A', 'AAAA'):
            raise CloudflareError('%s already has an %s record. Remove it first if the service should move to the tunnel.' % (hostname, r['type']), 'conflict', 409)
        if r['type'] == 'CNAME':
            if r['content'] == target and r.get('proxied'):
                return {'unchanged': True, 'id': r['id'], 'name': hostname, 'content': target}
            return dict(update(r['id'], 'CNAME', hostname, target, True), updated=True)
    return dict(create('CNAME', hostname, target, True), created=True)


def remove_tunnel_record(hostname, tunnel_id):
    """Remove hostname's CNAME only if it still points at this tunnel (never someone else's record)."""
    hostname = _name(hostname)
    target = '%s.cfargotunnel.com' % str(tunnel_id or '').lower()
    zone = zone_for(hostname)
    for r in records(zone['id'], kind='CNAME', name=hostname):
        if r['content'] == target:
            return delete(r['id'], hostname)
    return {'unchanged': True, 'name': hostname}


# ── routes ──────────────────────────────────────────────────────────────────
def _ok(data):
    return jsonify(ok=True, data=data)


def _fail(error, code='failed', status=400):
    return jsonify(ok=False, error=error, code=code), status


@bp.errorhandler(CloudflareError)
def _cf_error(error):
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
        raise CloudflareError('request body must be a JSON object', 'validation')
    if set(data) - set(allowed):
        raise CloudflareError('Unknown field', 'validation')
    return data


@bp.route('', methods=['GET'])
def route_status():
    return _ok(status())


@bp.route('', methods=['PUT'])
def route_connect():
    return _ok(connect(_json({'token'}).get('token')))


@bp.route('', methods=['DELETE'])
def route_disconnect():
    return _ok(disconnect())


@bp.route('/zones/<zone_id>/records', methods=['GET'])
def route_records(zone_id):
    return _ok({'records': records(zone_id, request.args.get('type') or None, request.args.get('name') or None)})


@bp.route('/records', methods=['POST'])
def route_create():
    d = _json({'type', 'name', 'content', 'proxied', 'ttl'})
    return _ok(create(d.get('type'), d.get('name'), d.get('content'), d.get('proxied'), d.get('ttl')))


@bp.route('/records/<record_id>', methods=['PATCH'])
def route_update(record_id):
    d = _json({'type', 'name', 'content', 'proxied', 'ttl'})
    return _ok(update(record_id, d.get('type'), d.get('name'), d.get('content'), d.get('proxied'), d.get('ttl')))


@bp.route('/records/<record_id>', methods=['DELETE'])
def route_delete(record_id):
    return _ok(delete(record_id, request.args.get('name', '')))


@bp.route('/tunnel-record', methods=['POST'])
def route_tunnel():
    d = _json({'hostname', 'tunnel_id'})
    return _ok(point_to_tunnel(d.get('hostname'), d.get('tunnel_id')))
