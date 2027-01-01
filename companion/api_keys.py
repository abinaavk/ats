"""API keys, connected apps and approvals: how something other than a browser acts for a person.

A key belongs to an account and is that account with less: every request is checked against what the account may do at that
moment and then against the key's own limits (access.Who.allows). Turning the account off, taking a grant away or revoking the
key takes effect on the next request. A key can never use what is for administrators in the browser (the terminal, Docker,
tunnels, accounts, settings), whoever it belongs to.

For each group of actions (access.KEY_GROUPS) a key has a mode: allow, ask or off. "Ask" holds the request until a person approves
it in the Monitor: the caller gets an approval id, and sends the same request again once it is approved. An approval is for that
one request, once, for APPROVAL_SECONDS.

What is stored: the SHA-256 of a key or token, never the key. Keys are shown once. They are accepted in the Authorization
header only, never in an address, where they would end up in logs and histories.

Everything here is off until an administrator turns on "API and MCP access" (Settings > API and MCP).
"""
import hashlib
import json
import re
import secrets
import threading
import time

from flask import Blueprint, g, jsonify, request

import access
import accounts

bp = Blueprint('api_keys', __name__, url_prefix='/api/keys')

PREFIX = 'atsk_'
MODES = ('allow', 'ask', 'off')
DEFAULT_MODES = {'read': 'allow', 'control': 'allow', 'deploy': 'ask', 'edit': 'ask', 'create': 'ask', 'delete': 'ask', 'secrets': 'off'}
MAX_KEYS = 50                         # per account
MAX_DAYS = 3650
APPROVAL_SECONDS = 15 * 60
MAX_WAITING = 10                      # approvals one key can have open
PER_MINUTE = 120                      # requests of one key
CHANGES_PER_MINUTE = 20
FAILURES = 20                         # wrong keys from one address in 15 minutes


def create_tables(db):
    db.executescript('''
      CREATE TABLE IF NOT EXISTS api_keys(id TEXT PRIMARY KEY, account_id TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'key', name TEXT NOT NULL, key_hash TEXT UNIQUE,
        hint TEXT, modes TEXT NOT NULL, scope TEXT, client_id TEXT, created_at REAL, expires_at REAL, last_used REAL, last_ip TEXT, last_agent TEXT, revoked_at REAL);
      CREATE INDEX IF NOT EXISTS api_keys_account ON api_keys(account_id);
      CREATE TABLE IF NOT EXISTS api_approvals(id TEXT PRIMARY KEY, key_id TEXT NOT NULL, account_id TEXT NOT NULL, fingerprint TEXT NOT NULL, op TEXT, groups TEXT,
        server_id TEXT, target TEXT, summary TEXT, created_at REAL, expires_at REAL, state TEXT NOT NULL DEFAULT 'waiting', decided_by TEXT, decided_at REAL);
      CREATE INDEX IF NOT EXISTS api_approvals_key ON api_approvals(key_id, fingerprint);
    ''')


# ── the switch ──────────────────────────────────────────────────────────────
def enabled(db=None):
    if db is None:
        import security
        with security.database() as opened:
            return enabled(opened)
    row = db.execute("SELECT value FROM security_meta WHERE key='api_enabled'").fetchone()
    return bool(row) and row['value'] == '1'


def set_enabled(db, on):
    db.execute("INSERT INTO security_meta VALUES('api_enabled',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", ('1' if on else '0',))


# ── limits on how often ─────────────────────────────────────────────────────
class Rate:
    """Counts in memory: the Monitor is one process, and a restart may forget a minute."""

    def __init__(self):
        self.seen, self.lock = {}, threading.Lock()

    def hit(self, key, limit, seconds, count=True):
        """Seconds to wait, or 0 when this one is within the limit (and is counted)."""
        now = time.monotonic()
        with self.lock:
            if len(self.seen) > 5000:
                self.seen = {k: v for k, v in self.seen.items() if v and now - v[-1] < 900}
            times = [t for t in self.seen.get(key, []) if now - t < seconds]
            if len(times) >= limit:
                self.seen[key] = times
                return max(1, int(seconds - (now - times[0])) + 1)
            if count:
                times.append(now)
            self.seen[key] = times
            return 0


rate = Rate()


# ── reading a key ───────────────────────────────────────────────────────────
def hashed(raw):
    return hashlib.sha256(raw.encode('utf-8', 'surrogatepass')).hexdigest()


def _row(row):
    return dict(row, modes={k: v for k, v in json.loads(row['modes']).items() if k in access.KEY_GROUPS and v in MODES},
                scope=json.loads(row['scope']) if row['scope'] else None)


def find(db, key_id):
    row = db.execute('SELECT * FROM api_keys WHERE id=?', (key_id,)).fetchone()
    return _row(row) if row else None


def usable(db, row, now=None):
    """The account behind a key that works right now, else None."""
    now = now or time.time()
    if not row or row['revoked_at'] or (row['expires_at'] and row['expires_at'] <= now):
        return None
    account = accounts.active(db, row['account_id'])
    return account if account and account['api'] and not account['must_change'] else None


class Refused(Exception):
    def __init__(self, status, message, code, wait=None):
        super().__init__(message)
        self.status, self.message, self.code, self.wait = status, message, code, wait


def bearer():
    kind, _, value = request.headers.get('Authorization', '').partition(' ')
    return value.strip() if kind.lower() == 'bearer' else ''


def authenticate(via, tokens=None):
    """The Who behind the request's Authorization header. `tokens(db, raw)` also accepts an app's access token (oauth.py)."""
    import security
    raw, ip = bearer(), security.client_ip()
    wait = rate.hit(('bad', ip), FAILURES, 900, count=False)
    if wait:
        raise Refused(429, 'Too many wrong keys from this address. Try again later.', 'rate_limited', wait)
    with security.database() as db:
        row = None
        if raw.startswith(PREFIX) and len(raw) <= 200:
            found = db.execute("SELECT * FROM api_keys WHERE key_hash=? AND kind='key'", (hashed(raw),)).fetchone()
            row = _row(found) if found else None
        elif raw and len(raw) <= 200 and tokens:
            row = tokens(db, raw)
        account = usable(db, row)
        if account:
            wait = rate.hit(('key', row['id']), PER_MINUTE, 60)
            now = time.time()
            if not wait and (now - (row['last_used'] or 0) > 30 or row['last_ip'] != ip):
                db.execute('UPDATE api_keys SET last_used=?,last_ip=?,last_agent=? WHERE id=?', (now, ip, request.headers.get('User-Agent', '')[:120], row['id']))
            given = accounts.grants(db, account['id'])
        elif raw:
            rate.hit(('bad', ip), FAILURES, 900)
            security.audit(db, 'api_key_refused', account=accounts.get(db, row['account_id']) if row else None, detail=row['name'] if row else None, outcome='denied', via=via,
                           **({'key_id': row['id']} if row else {}))
    # Refused only now: leaving the block above by an exception would undo what it wrote.
    if not account:
        raise Refused(401, 'This key does not work: it is unknown, expired, revoked or its account is turned off.' if raw else
                      'Send your API key in the header "Authorization: Bearer ...".', 'unauthorized')
    if wait:
        raise Refused(429, f'This key made more than {PER_MINUTE} requests in a minute. Wait {wait} seconds.', 'rate_limited', wait)
    return access.Who(account, via=via, key=row, grants=given)


# ── approvals ───────────────────────────────────────────────────────────────
def fingerprint(body, server):
    """What an approval is for: this exact request, on this server."""
    text = json.dumps([request.method, request.full_path.rstrip('?'), server, body], sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(text.encode('utf-8', 'surrogatepass')).hexdigest()


def preview(body):
    """The request in words for the person who approves it. Of environment variables only the names are shown."""
    shown = access.hide(body)
    text = ', '.join(f"{k}: {', '.join(sorted(v)) if isinstance(v, dict) else v}" for k, v in shown.items() if k not in ('confirm', 'password'))
    return re.sub(r'[\x00-\x1f\x7f]+', ' ', text)[:500]


def require_approval(who, ask, needs):
    """Let an approved request through, once. Otherwise raise access.Denied with the approval to wait for."""
    import security
    now, mark = time.time(), fingerprint(ask.body, ask.server)
    with security.database() as db:
        db.execute("UPDATE api_approvals SET state='expired' WHERE state IN ('waiting','approved') AND expires_at<?", (now,))
        db.execute('DELETE FROM api_approvals WHERE created_at<?', (now - 30 * 86400,))
        row = db.execute("SELECT * FROM api_approvals WHERE key_id=? AND fingerprint=? AND state IN ('waiting','approved') ORDER BY created_at DESC LIMIT 1",
                         (who.key['id'], mark)).fetchone()
        if row and row['state'] == 'approved':
            # Used up in the same statement that checks it, so two copies of the request cannot both run on one approval.
            if db.execute("UPDATE api_approvals SET state='used' WHERE id=? AND state='approved'", (row['id'],)).rowcount == 1:
                g.approval = row['id']
                return
        if not row:
            if db.execute("SELECT count(*) FROM api_approvals WHERE key_id=? AND state='waiting'", (who.key['id'],)).fetchone()[0] >= MAX_WAITING:
                raise access.Denied('Too many requests of this key are waiting for approval. Ask the person to decide on those first.', 429, 'rate_limited')
            target = needs[0][2] if isinstance(needs[0][2], str) else None
            ident = secrets.token_hex(8)
            db.execute('INSERT INTO api_approvals(id,key_id,account_id,fingerprint,op,groups,server_id,target,summary,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                       (ident, who.key['id'], who.account['id'], mark, who.call or f'{request.method} {request.path}', json.dumps(sorted({n[0] for n in needs})),
                        ask.server, target, who.note or preview(ask.body), now, now + APPROVAL_SECONDS))
            row = db.execute('SELECT * FROM api_approvals WHERE id=?', (ident,)).fetchone()
    raise access.Denied('This needs a person to approve it in the Monitor (Settings > API and MCP). Send exactly the same request again once it is approved.',
                        202, 'approval_needed', approval={'id': row['id'], 'state': row['state'], 'expires_at': int(row['expires_at'])})


def approval_state(db, key_id, ident):
    row = db.execute('SELECT * FROM api_approvals WHERE id=? AND key_id=?', (ident, key_id)).fetchone()
    if not row:
        return None
    state = 'expired' if row['state'] in ('waiting', 'approved') and row['expires_at'] < time.time() else row['state']
    return {'id': row['id'], 'state': state, 'expires_at': int(row['expires_at']), 'operation': row['op']}


# ── making and ending keys ──────────────────────────────────────────────────
def valid_modes(value):
    if not isinstance(value, dict) or any(k not in access.KEY_GROUPS or v not in MODES for k, v in value.items()):
        raise ValueError('Choose allow, ask or off for each kind of action')
    return dict({k: 'off' for k in access.KEY_GROUPS}, **value)


def valid_scope(value):
    """Only these servers and services, or None for everything the account has."""
    if value is None:
        return None
    if not isinstance(value, list) or not 1 <= len(value) <= 300:
        raise ValueError('Choose at least one server or service, or everything')
    out = []
    for item in value:
        if not isinstance(item, dict) or set(item) != {'server', 'kind', 'name'} or not all(isinstance(v, str) for v in item.values()) or \
                item['kind'] not in accounts.KINDS or not accounts.SERVER_RE.fullmatch(item['server']) or not accounts.NAME_RE.fullmatch(item['name']):
            raise ValueError('A server or service the key is limited to does not look right')
        out.append({k: item[k] for k in ('server', 'kind', 'name')})
    return out


def valid_days(value):
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= MAX_DAYS:
        raise ValueError(f'The key can last 1 to {MAX_DAYS} days')
    return time.time() + value * 86400


def valid_name(value):
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= 60 or re.search(r'[\x00-\x1f\x7f<>]', value):
        raise ValueError('Give it a name of 1 to 60 characters')
    return value.strip()


def make(db, account_id, name, modes, scope=None, expires_at=None, kind='key', client_id=None):
    """A new key: (its row, the key itself, which is returned here and never again). An app (kind 'oauth') has no key of its own."""
    if db.execute('SELECT count(*) FROM api_keys WHERE account_id=? AND revoked_at IS NULL', (account_id,)).fetchone()[0] >= MAX_KEYS:
        raise ValueError(f'An account can have at most {MAX_KEYS} keys. Revoke one that is not used any more.')
    raw = PREFIX + secrets.token_urlsafe(32) if kind == 'key' else None
    ident = secrets.token_hex(8)
    db.execute('INSERT INTO api_keys(id,account_id,kind,name,key_hash,hint,modes,scope,client_id,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
               (ident, account_id, kind, name, hashed(raw) if raw else None, raw[-4:] if raw else None, json.dumps(modes), json.dumps(scope) if scope is not None else None,
                client_id, time.time(), expires_at))
    return find(db, ident), raw


def revoke(db, key_id):
    db.execute('UPDATE api_keys SET revoked_at=? WHERE id=? AND revoked_at IS NULL', (time.time(), key_id))
    db.execute('DELETE FROM oauth_tokens WHERE key_id=?', (key_id,))
    db.execute("UPDATE api_approvals SET state='expired' WHERE key_id=? AND state IN ('waiting','approved')", (key_id,))


def revoke_all(db, account_id):
    for row in db.execute('SELECT id FROM api_keys WHERE account_id=? AND revoked_at IS NULL', (account_id,)).fetchall():
        revoke(db, row['id'])


def count(db, account_id):
    return db.execute('SELECT count(*) FROM api_keys WHERE account_id=? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)', (account_id, time.time())).fetchone()[0]


# ── the page's API: everyone their own keys, administrators everyone's ──────
@bp.errorhandler(ValueError)
def _invalid(error):
    return jsonify(ok=False, error=str(error)), 400


def _shown(db, row, names):
    keep = ('id', 'account_id', 'kind', 'name', 'hint', 'modes', 'scope', 'created_at', 'expires_at', 'last_used', 'last_ip', 'last_agent', 'revoked_at')
    return dict({k: row[k] for k in keep}, account=names.get(row['account_id'], 'Deleted account'), works=usable(db, row) is not None)


def _mine(row):
    return row and (g.account['admin'] or row['account_id'] == g.account['id'])


@bp.get('')
def index():
    import ai_limits
    import public_url
    import security
    with security.database() as db:
        names = {a['id']: a['name'] for a in accounts.listing(db)}
        rows = [_row(r) for r in db.execute('SELECT * FROM api_keys WHERE (? OR account_id=?) AND (revoked_at IS NULL OR revoked_at>?) ORDER BY revoked_at IS NOT NULL, created_at DESC',
                                            (g.account['admin'], g.account['id'], time.time() - 30 * 86400))]
        return jsonify(ok=True, enabled=enabled(db), allowed=g.account['api'], keys=[_shown(db, r, names) for r in rows], waiting=_waiting(db), groups=access.KEY_GROUPS,
                       defaults=DEFAULT_MODES, me=g.account['id'], admin=g.account['admin'], url=public_url.base(), limits={'per_minute': PER_MINUTE, 'changes': CHANGES_PER_MINUTE},
                       never=[{'id': n, 'text': ai_limits.NEVER[n]} for n in ai_limits.load(db)])


def _waiting(db):
    rows = db.execute("""SELECT a.*, k.name AS key_name FROM api_approvals a JOIN api_keys k ON k.id=a.key_id
                         WHERE a.state='waiting' AND a.expires_at>? AND (? OR a.account_id=?) ORDER BY a.created_at""", (time.time(), g.account['admin'], g.account['id'])).fetchall()
    names = {a['id']: a['name'] for a in accounts.listing(db)}
    from activity import server_label
    return [{'id': r['id'], 'key': r['key_name'], 'account': names.get(r['account_id']), 'op': r['op'], 'groups': json.loads(r['groups']), 'target': r['target'],
             'server': server_label(r['server_id']) if r['server_id'] != access.THIS else 'this server', 'summary': r['summary'], 'created_at': r['created_at'],
             'expires_at': r['expires_at']} for r in rows]


@bp.get('/waiting')
def waiting():
    """What the banner on every page asks for: only that, so it is cheap to ask often."""
    import security
    with security.database() as db:
        return jsonify(ok=True, waiting=_waiting(db) if enabled(db) else [], enabled=enabled(db))


@bp.put('/enabled')
def switch():
    import security
    if not g.account['admin']:
        raise access.Denied('Only an administrator can turn this on or off.')
    data, error = security.confirmed()
    if error:
        return error
    with security.database() as db:
        set_enabled(db, data.get('on') is True)
    security.record('api_turned_' + ('on' if data.get('on') is True else 'off'))
    return jsonify(ok=True, enabled=data.get('on') is True)


@bp.post('')
def create():
    import security
    data, error = security.confirmed()
    if error:
        return error
    if set(data) - {'password', 'name', 'modes', 'scope', 'days'}:
        raise ValueError('Unknown field')
    with security.database() as db:
        if not enabled(db):
            raise ValueError('API access is turned off. An administrator can turn it on here.')
        if not g.account['api']:
            raise ValueError('Your account may not make API keys. Ask an administrator.')
        row, raw = make(db, g.account['id'], valid_name(data.get('name')), valid_modes(data.get('modes', DEFAULT_MODES)), valid_scope(data.get('scope')), valid_days(data.get('days')))
        shown = _shown(db, row, {g.account['id']: g.account['name']})
    security.record('api_key_created', row['name'], target=row['name'])
    return jsonify(ok=True, key=raw, item=shown), 201


@bp.patch('/<ident>')
def update(ident):
    """Change what a key may do. Its owner's account limits it anyway, so an administrator cannot give it more either."""
    import security
    data, error = security.confirmed()
    if error:
        return error
    if set(data) - {'password', 'name', 'modes', 'scope'}:
        raise ValueError('Unknown field')
    with security.database() as db:
        row = find(db, ident)
        if not _mine(row) or row['revoked_at']:
            return jsonify(ok=False, error='That key does not exist'), 404
        name = valid_name(data['name']) if 'name' in data else row['name']
        modes = valid_modes(data['modes']) if 'modes' in data else row['modes']
        scope = valid_scope(data['scope']) if 'scope' in data else row['scope']
        db.execute('UPDATE api_keys SET name=?,modes=?,scope=? WHERE id=?', (name, json.dumps(modes), json.dumps(scope) if scope is not None else None, ident))
        db.execute("UPDATE api_approvals SET state='expired' WHERE key_id=? AND state IN ('waiting','approved')", (ident,))
    security.record('api_key_changed', name, target=name)
    return jsonify(ok=True)


@bp.delete('/<ident>')
def remove(ident):
    import security
    data, error = security.confirmed(password=False)          # taking access away should never be slowed down by a password
    if error:
        return error
    with security.database() as db:
        row = find(db, ident)
        if not _mine(row):
            return jsonify(ok=False, error='That key does not exist'), 404
        revoke(db, ident)
    security.record('api_key_revoked', row['name'], target=row['name'])
    return jsonify(ok=True)


@bp.post('/approvals/<ident>')
def decide(ident):
    import security
    data, error = security.confirmed(password=False)
    if error:
        return error
    if not isinstance(data.get('approve'), bool):
        raise ValueError('Approve or deny')
    state = 'approved' if data['approve'] else 'denied'
    with security.database() as db:
        row = db.execute('SELECT * FROM api_approvals WHERE id=?', (ident,)).fetchone()
        if not _mine(row):
            return jsonify(ok=False, error='That request does not exist'), 404
        done = db.execute("UPDATE api_approvals SET state=?,decided_by=?,decided_at=?,expires_at=? WHERE id=? AND state='waiting' AND expires_at>?",
                          (state, g.account['id'], time.time(), time.time() + APPROVAL_SECONDS, ident, time.time())).rowcount
        if not done:
            return jsonify(ok=False, error='That request is no longer waiting'), 409
    security.record('api_request_' + state, f"{row['op']} · {row['target'] or ''}", target=row['target'])
    return jsonify(ok=True, state=state)


for _name in ('index', 'waiting', 'switch', 'create', 'update', 'remove', 'decide'):
    access.declare('api_keys.' + _name, access.SELF)
bp.register_error_handler(access.Denied, access.refuse)
