"""The people who can sign in, and which servers and services each of them may use.

Two roles. An administrator may do everything. A limited account may do nothing until an administrator gives it something:
each grant names a server (or every server), a service or a database there (or all of them) and what may be done with it.
access.py is the one place that reads grants to allow or refuse a request; this module stores them and has the pages' API.

The first account is the owner: always an administrator, never turned off or deleted. It is the account every Monitor had before
there were several, so its password and name stay in security_meta, where earlier versions look for them.

A way back in from the server's own command line, also when the password is lost (accounts_cli.py):

    sudo python3 accounts_cli.py reset-password
"""
import json
import re
import secrets
import time

from flask import Blueprint, g, jsonify, request
from werkzeug.security import generate_password_hash

OWNER = 'owner'
USERNAME_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,31}')
SERVER_RE = re.compile(r'[A-Za-z0-9_-]{1,64}|\*')
NAME_RE = re.compile(r'[A-Za-z0-9_-]{1,64}|\*')
PASSWORD_RULE = 'Use at least 10 characters.'
KINDS = ('service', 'database')
TERMINAL = 'terminal'                    # a third kind of grant: a limited shell on one named server (limited_terminal.py)

bp = Blueprint('accounts', __name__, url_prefix='/api/accounts')


def create_tables(db):
    db.executescript('''
      CREATE TABLE IF NOT EXISTS accounts(id TEXT PRIMARY KEY, username TEXT NOT NULL COLLATE NOCASE UNIQUE, name TEXT, password_hash TEXT,
        role TEXT NOT NULL DEFAULT 'user', disabled INTEGER NOT NULL DEFAULT 0, must_change INTEGER NOT NULL DEFAULT 0, api INTEGER NOT NULL DEFAULT 0,
        created_at REAL, created_by TEXT, last_login REAL);
      CREATE TABLE IF NOT EXISTS grants(account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, server_id TEXT NOT NULL, kind TEXT NOT NULL,
        name TEXT NOT NULL, perms TEXT NOT NULL, PRIMARY KEY(account_id, server_id, kind, name));
    ''')
    db.execute("INSERT OR IGNORE INTO accounts(id,username,role,api,created_at) VALUES(?,'owner','admin',1,?)", (OWNER, time.time()))


# ── reading ─────────────────────────────────────────────────────────────────
def _public(db, row):
    owner = row['id'] == OWNER
    name = row['name']
    if owner:
        found = db.execute("SELECT value FROM security_meta WHERE key='display_name'").fetchone()
        name = found['value'] if found else 'Administrator'
    return {'id': row['id'], 'username': row['username'], 'name': name or row['username'], 'role': 'admin' if owner else row['role'], 'owner': owner,
            'admin': owner or row['role'] == 'admin', 'disabled': bool(row['disabled']) and not owner, 'must_change': bool(row['must_change']) and not owner,
            'api': owner or row['role'] == 'admin' or bool(row['api']), 'created_at': row['created_at'], 'last_login': row['last_login']}


def get(db, account_id):
    """An account, also one that is turned off. None means the owner: that is what a device from before accounts carries."""
    row = db.execute('SELECT * FROM accounts WHERE id=?', (account_id or OWNER,)).fetchone()
    return _public(db, row) if row else None


def active(db, account_id):
    """The account if it may be used now, else None: also for one that was deleted, whose devices are still listed."""
    account = get(db, account_id)
    return account if account and not account['disabled'] else None


def by_username(db, username):
    username = username.strip() if isinstance(username, str) else ''
    if not username:
        return get(db, OWNER)
    row = db.execute('SELECT * FROM accounts WHERE username=?', (username,)).fetchone()
    return _public(db, row) if row else None


def several(db):
    return db.execute('SELECT count(*) FROM accounts').fetchone()[0] > 1


def listing(db):
    return [_public(db, r) for r in db.execute('SELECT * FROM accounts ORDER BY id!=?, username', (OWNER,))]


def password_hash(db, account_id):
    if account_id == OWNER:
        row = db.execute("SELECT value AS h FROM security_meta WHERE key='password_hash'").fetchone()
    else:
        row = db.execute('SELECT password_hash AS h FROM accounts WHERE id=?', (account_id,)).fetchone()
    return row['h'] if row else None


def grants(db, account_id):
    return [{'server': r['server_id'], 'kind': r['kind'], 'name': r['name'], 'perms': sorted(set(json.loads(r['perms'])))}
            for r in db.execute('SELECT * FROM grants WHERE account_id=? ORDER BY server_id,kind DESC,name', (account_id,))]


# ── changing ────────────────────────────────────────────────────────────────
def good_password(value):
    return isinstance(value, str) and 10 <= len(value) <= 1024


def set_password(db, account_id, password, must_change):
    hashed = generate_password_hash(password)
    if account_id == OWNER:
        db.execute("INSERT INTO security_meta VALUES('password_hash',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (hashed,))
    else:
        db.execute('UPDATE accounts SET password_hash=?,must_change=? WHERE id=?', (hashed, int(must_change), account_id))


def rename(db, account_id, name):
    if account_id == OWNER:
        db.execute("UPDATE security_meta SET value=? WHERE key='display_name'", (name,))
    else:
        db.execute('UPDATE accounts SET name=? WHERE id=?', (name, account_id))


def signed_in(db, account_id):
    db.execute('UPDATE accounts SET last_login=? WHERE id=?', (time.time(), account_id))


def valid_grants(value):
    """The grants of a request, checked. Two for the same thing become one."""
    import access
    if not isinstance(value, list) or len(value) > 300:
        raise ValueError('grants must be a list of up to 300 entries')
    out = {}
    for item in value:
        if not isinstance(item, dict) or set(item) - {'server', 'kind', 'name', 'perms'}:
            raise ValueError('Each grant needs a server, a kind, a name and what is allowed')
        server, kind, name, perms = item.get('server'), item.get('kind'), item.get('name'), item.get('perms')
        if not isinstance(server, str) or not SERVER_RE.fullmatch(server):
            raise ValueError('A grant names a server that does not look right')
        if kind == TERMINAL:
            # Never for every server: each one makes a user for it, and a server added later should not get one by itself.
            if server == '*' or name != '*':
                raise ValueError('A terminal is given for one server at a time')
            out[(server, kind, '*')] = {'open'}
            continue
        if kind not in KINDS:
            raise ValueError('A grant is for a service or a database')
        if not isinstance(name, str) or not NAME_RE.fullmatch(name):
            raise ValueError(f'A grant names a {kind} that does not look right')
        if not isinstance(perms, list) or not perms or any(p not in access.GROUPS for p in perms):
            raise ValueError('Choose what is allowed: ' + ', '.join(access.GROUPS))
        out.setdefault((server, kind, name), set()).update(perms + ['read'])          # whoever may change something may see it
    return [{'server': s, 'kind': k, 'name': n, 'perms': sorted(p)} for (s, k, n), p in out.items()]


def set_grants(db, account_id, value):
    db.execute('DELETE FROM grants WHERE account_id=?', (account_id,))
    db.executemany('INSERT INTO grants VALUES(?,?,?,?,?)', [(account_id, x['server'], x['kind'], x['name'], json.dumps(x['perms'])) for x in value])


def _username(db, value, account_id=None):
    if not isinstance(value, str) or not USERNAME_RE.fullmatch(value.strip()):
        raise ValueError('A username has 1 to 32 letters, digits, dots, dashes or underscores')
    taken = db.execute('SELECT id FROM accounts WHERE username=?', (value.strip(),)).fetchone()
    if taken and taken['id'] != account_id:
        raise ValueError('That username is taken')
    return value.strip()


def _name(value):
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= 80 or re.search(r'[\x00-\x1f\x7f]', value):
        raise ValueError('The name must have 1 to 80 characters')
    return value.strip()


def cut_off(db, account_id):
    """Nothing the account holds works from here on: its sessions, trusted devices, API keys and connected apps."""
    import api_keys
    import security
    security.sign_out(db, account_id)
    api_keys.revoke_all(db, account_id)


# ── the pages' API (administrators only: access.py) ─────────────────────────
@bp.errorhandler(ValueError)
def _invalid(error):
    return jsonify(ok=False, error=str(error)), 400


def _change(password=True):
    """The body of a change: same origin, the CSRF token and (for what gives access) the administrator's own password."""
    import security
    return security.confirmed(password)


def _full(db, account):
    import api_keys
    return dict(account, grants=grants(db, account['id']), keys=api_keys.count(db, account['id']),
                devices=db.execute('SELECT count(*) FROM devices WHERE coalesce(account_id,?)=? AND revoked_at IS NULL', (OWNER, account['id'])).fetchone()[0])


@bp.get('')
def index():
    import access
    import security
    with security.database() as db:
        return jsonify(ok=True, accounts=[_full(db, a) for a in listing(db)], groups=access.GROUPS, me=g.account['id'], password_rule=PASSWORD_RULE)


@bp.post('')
def create():
    import security
    data, error = _change()
    if error:
        return error
    if set(data) - {'password', 'username', 'name', 'role', 'grants', 'api', 'new_password'}:
        raise ValueError('Unknown field')
    if data.get('role', 'user') not in ('admin', 'user'):
        raise ValueError('The role is admin or user')
    made = data.get('new_password')
    if made is not None and not good_password(made):
        raise ValueError(PASSWORD_RULE)
    given = valid_grants(data.get('grants', [])) if data.get('role') != 'admin' else []
    import limited_terminal
    ident, first = secrets.token_hex(8), made or secrets.token_urlsafe(12)
    with security.database() as db:
        username = _username(db, data.get('username'))
        db.execute('INSERT INTO accounts(id,username,name,password_hash,role,must_change,api,created_at,created_by) VALUES(?,?,?,?,?,1,?,?,?)',
                   (ident, username, _name(data['name']) if data.get('name') else username, generate_password_hash(first), data.get('role', 'user'),
                    int(data.get('api') is True), time.time(), g.account['id']))
        set_grants(db, ident, [x for x in given if x['kind'] != TERMINAL])
        account = get(db, ident)
    kept, told = limited_terminal.settle(account, [], given)
    with security.database() as db:
        set_grants(db, ident, kept)
        account = _full(db, get(db, ident))
    security.record('account_created', f"{username} ({account['role']})", target=username)
    return jsonify(ok=True, account=account, password=None if made else first, terminal=told), 201        # shown once: only its hash is kept


@bp.patch('/<ident>')
def update(ident):
    import security
    data, error = _change()
    if error:
        return error
    if set(data) - {'password', 'username', 'name', 'role', 'grants', 'api', 'disabled', 'new_password'}:
        raise ValueError('Unknown field')
    changed = []
    import limited_terminal
    with security.database() as db:
        account, before = get(db, ident), grants(db, ident)
        if not account:
            return jsonify(ok=False, error='That account does not exist'), 404
        # Everything that can be refused is refused here, before a server is told anything about a terminal.
        if account['owner'] and set(data) - {'password', 'username', 'name'}:
            raise ValueError('The owner is always an administrator with access to everything. Only the owner changes the owner\'s password, under Account.')
        if account['owner'] and not g.account['owner']:
            raise ValueError('Only the owner changes the owner\'s name')
        if account['id'] == g.account['id'] and (data.get('disabled') or data.get('role', account['role']) != account['role']):
            raise ValueError('You cannot turn off your own account or change its role. Ask another administrator.')
        if data.get('role', 'user') not in ('admin', 'user'):
            raise ValueError('The role is admin or user')
        if 'username' in data:
            _username(db, data['username'], ident)
        if 'name' in data:
            _name(data['name'])
        if data.get('new_password') is not None and not good_password(data['new_password']):
            raise ValueError(PASSWORD_RULE)
    after, told = valid_grants(data['grants']) if 'grants' in data else before, []
    if data.get('role', account['role']) == 'admin':
        after = [x for x in after if x['kind'] != TERMINAL]               # an administrator has the ordinary one
    if not account['owner']:
        after, told = limited_terminal.settle(account, before, after)
        if data.get('disabled') is True:
            limited_terminal.settle(account, after, [])                    # its shells end; the grants stay for when it is turned on again
        elif data.get('disabled') is False and account['disabled']:
            after, told = limited_terminal.settle(account, [x for x in after if x['kind'] != TERMINAL], after)
    with security.database() as db:
        account = get(db, ident)
        if not account:                                                    # deleted meanwhile
            return jsonify(ok=False, error='That account does not exist'), 404
        if 'username' in data:
            db.execute('UPDATE accounts SET username=? WHERE id=?', (_username(db, data['username'], ident), ident))
            changed.append('username')
        if 'name' in data:
            rename(db, ident, _name(data['name']))
            changed.append('name')
        if data.get('role', account['role']) != account['role']:
            db.execute('UPDATE accounts SET role=? WHERE id=?', (data['role'], ident))
            changed.append('now ' + ('an administrator' if data['role'] == 'admin' else 'limited'))
        if 'api' in data:
            db.execute('UPDATE accounts SET api=? WHERE id=?', (int(data['api'] is True), ident))
            changed.append('API access ' + ('on' if data['api'] is True else 'off'))
        if after != before:
            set_grants(db, ident, after)
            changed.append(f'access: {len(before)} → {len(after)} entries')
        for t in told:
            changed.append(('terminal turned on, as ' + str(t['user'])) if t['ok'] else 'terminal could not be turned on')
        if data.get('new_password') is not None:
            set_password(db, ident, data['new_password'], must_change=True)
            security.sign_out(db, ident)
            changed.append('new password')
        if 'disabled' in data:
            db.execute('UPDATE accounts SET disabled=? WHERE id=?', (int(data['disabled'] is True), ident))
            if data['disabled'] is True:
                cut_off(db, ident)
            changed.append('turned off' if data['disabled'] is True else 'turned on')
        account = _full(db, get(db, ident))
    security.record('account_changed', f"{account['username']}: {', '.join(changed) or 'nothing'}", target=account['username'])
    return jsonify(ok=True, account=account, terminal=told)


@bp.delete('/<ident>')
def delete(ident):
    import security
    data, error = _change()
    if error:
        return error
    with security.database() as db:
        account = get(db, ident)
        if not account:
            return jsonify(ok=False, error='That account does not exist'), 404
        if account['owner'] or account['id'] == g.account['id']:
            raise ValueError('The owner cannot be deleted' if account['owner'] else 'You cannot delete your own account')
        held = grants(db, ident)
        cut_off(db, ident)
        db.execute('UPDATE devices SET revoked_at=? WHERE account_id=? AND revoked_at IS NULL', (time.time(), ident))
        db.execute('DELETE FROM grants WHERE account_id=?', (ident,))
        db.execute('DELETE FROM accounts WHERE id=?', (ident,))
    security.record('account_deleted', account['username'], target=account['username'])
    import limited_terminal
    limited_terminal.settle(account, held, [])
    return jsonify(ok=True)
