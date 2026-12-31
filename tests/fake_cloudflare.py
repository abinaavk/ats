"""An in-memory Cloudflare API on 127.0.0.1 for tests. The real Cloudflare API is never contacted.

Implements only what ATS uses: list zones (paginated, optionally by account), list/create/patch/delete DNS records, list
accounts, and create/get/rename/delete Cloudflare tunnels (cfd_tunnel) and their connections. It enforces the bearer token, can deny
reads or edits per token, injects failures, and records every request so a test can prove what was (and was not) sent.
"""
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

TOKEN = 'T' * 40


class FakeCloudflare:
    def __init__(self, zones=('example.com',), token=TOKEN, accounts=None):
        self.token = token
        self.zones = {name: 'zone-%d' % i for i, name in enumerate(zones, 1)}
        # Cloudflare accounts: {account id: name}. Tokens: {token: [account ids it can see]}; zone owners: {zone name: account id}.
        self.accounts = dict(accounts or {'a' * 32: 'Main account'})
        self.tokens = {token: list(self.accounts)}
        self.zone_account = {name: next(iter(self.accounts)) for name in self.zones}
        self.tunnels = {}                    # tunnel id -> {id, name, account, config_src, secret, deleted, connections}
        self.allow_tunnels = True
        self.refuse_accounts = False         # True: listing accounts is refused outright instead of answered with an empty list
        self.allow_accounts = True           # False: a token without Account Settings > Read lists no accounts
        self.records = []                    # dicts with id, zone, type, name, content, proxied, comment
        self.requests = []                   # (method, path-with-query, authorization header)
        self.page_size = 50
        self.allow_read = True
        self.allow_edit = True
        self.fail = {}                       # 'POST'/'DELETE'/'GET'/'PATCH' -> HTTP status to answer with
        self.after_list = None               # callable run after a records listing (to simulate a race)
        self.connected = lambda tunnel_id: self.tunnels[tunnel_id]['connections']      # who holds a tunnel open right now
        self.d1 = {}                         # D1 databases: id -> (name, account, sqlite3 connection)
        self.no_d1 = set()                   # tokens without the permission for D1
        self.out = set()                     # tokens whose server cannot reach Cloudflare now
        self._next = 0
        self._lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, status, body, headers=None):
                raw = json.dumps(body).encode()
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                for key, value in (headers or {}).items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(raw)

            def _handle(self, method):
                length = int(self.headers.get('Content-Length') or 0)
                body = json.loads(self.rfile.read(length) or b'{}') if length else {}
                with outer._lock:
                    outer.requests.append((method, self.path, self.headers.get('Authorization')))
                    status, payload, headers = outer.dispatch(method, self.path, body, self.headers.get('Authorization'))
                self._send(status, payload, headers)

            do_GET = lambda self: self._handle('GET')
            do_POST = lambda self: self._handle('POST')
            do_PATCH = lambda self: self._handle('PATCH')
            do_DELETE = lambda self: self._handle('DELETE')

        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.url = 'http://127.0.0.1:%d/client/v4' % self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    # ── helpers for tests ───────────────────────────────────────────────────
    def add_record(self, zone, type, name, content, proxied=False):
        self._next += 1
        record = dict(id='rec-%d' % self._next, zone=zone, type=type, name=name, content=content, proxied=proxied, comment='')
        self.records.append(record)
        return record

    def named(self, name):
        return [r for r in self.records if r['name'] == name]

    def calls(self, method=None):
        return [r for r in self.requests if method is None or r[0] == method]

    # ── protocol ────────────────────────────────────────────────────────────
    @staticmethod
    def _fail(status, message, code=1000):
        return status, {'success': False, 'errors': [{'code': code, 'message': message}], 'result': None}, None

    def add_token(self, token, accounts):
        self.tokens[token] = list(accounts)

    def tunnel_api(self, method, path, query, body, seen):
        import uuid
        match = re.fullmatch(r'/accounts/([^/]+)/cfd_tunnel(?:/([^/]+))?(/connections)?', path)
        account, tunnel_id, connections = match.groups()
        if account not in seen:
            return self._fail(403, 'Authentication error', 10000)
        if not self.allow_tunnels:
            return self._fail(403, 'Authentication error', 10000)
        if tunnel_id is None:
            if method == 'GET':
                found = [dict(t) for t in self.tunnels.values() if t['account'] == account and not t['deleted']]
                return 200, {'success': True, 'errors': [], 'result': found, 'result_info': {'page': 1, 'total_pages': 1}}, None
            if method == 'POST':
                if 'POST-tunnel' in self.fail:
                    return self._fail(self.fail['POST-tunnel'], 'injected tunnel failure', 1234)
                if any(t['name'] == body.get('name') and t['account'] == account and not t['deleted'] for t in self.tunnels.values()):
                    return self._fail(409, 'A tunnel with that name already exists', 1013)
                new = {'id': str(uuid.uuid4()), 'name': body.get('name'), 'account': account, 'config_src': body.get('config_src'),
                       'secret': body.get('tunnel_secret'), 'deleted': False, 'connections': [], 'status': 'inactive'}
                self.tunnels[new['id']] = new
                return 200, {'success': True, 'errors': [], 'result': {k: new[k] for k in ('id', 'name', 'status')}}, None
            return self._fail(405, 'Method not allowed', 7001)
        tunnel = self.tunnels.get(tunnel_id)
        if tunnel and tunnel['account'] == account and tunnel['deleted'] and method == 'GET' and not connections:
            return 200, {'success': True, 'errors': [], 'result': dict(tunnel, deleted_at='2026-01-01T00:00:00Z', status='down')}, None
        if tunnel is None or tunnel['account'] != account or tunnel['deleted']:
            return self._fail(404, 'Tunnel not found', 1003)
        if connections and method == 'GET':
            return 200, {'success': True, 'errors': [], 'result': self.connected(tunnel_id)}, None
        if connections:
            tunnel['connections'] = []
            return 200, {'success': True, 'errors': [], 'result': None}, None
        if method == 'GET':
            return 200, {'success': True, 'errors': [], 'result': dict(tunnel)}, None
        if method == 'PATCH':
            tunnel['name'] = body.get('name', tunnel['name'])
            tunnel['secret'] = body.get('tunnel_secret', tunnel['secret'])
            return 200, {'success': True, 'errors': [], 'result': dict(tunnel)}, None
        if method == 'DELETE':
            if tunnel['connections']:
                return self._fail(400, 'Cannot delete a tunnel with active connections', 1022)
            tunnel['deleted'] = True
            return 200, {'success': True, 'errors': [], 'result': dict(tunnel)}, None
        return self._fail(405, 'Method not allowed', 7001)

    def d1_api(self, method, path, body, token, seen):
        import sqlite3
        import uuid
        account, ident, query = re.fullmatch(r'/accounts/([^/]+)/d1/database(?:/([^/]+))?(/query)?', path).groups()
        if account not in seen or token in self.no_d1:
            return self._fail(403, 'Authentication error', 10000)
        ok = lambda result: (200, {'success': True, 'errors': [], 'messages': [], 'result': result}, None)
        if ident is None:
            if method == 'GET':
                return ok([{'uuid': k, 'name': v[0]} for k, v in self.d1.items() if v[1] == account])
            if any(v[0] == body['name'] and v[1] == account for v in self.d1.values()):
                return self._fail(400, 'A database with that name already exists', 7502)
            ident = str(uuid.uuid4())
            self.d1[ident] = (body['name'], account, sqlite3.connect(':memory:', check_same_thread=False, isolation_level=None))
            self.d1[ident][2].row_factory = sqlite3.Row
            return ok({'uuid': ident, 'name': body['name']})
        if ident not in self.d1 or self.d1[ident][1] != account:
            return self._fail(404, 'The database could not be found', 7404)
        if method == 'DELETE':
            del self.d1[ident]
            return ok(None)
        db, out = self.d1[ident][2], []
        try:
            db.execute('BEGIN')                                # one request is one transaction
            for one in body.get('batch') or [body]:
                assert all(isinstance(p, str) for p in one.get('params') or []), 'D1 takes text'
                cursor = db.execute(one['sql'], one.get('params') or [])
                out.append({'success': True, 'results': [dict(r) for r in cursor.fetchall()], 'meta': {'changes': max(cursor.rowcount, 0)}})
            db.execute('COMMIT')
        except sqlite3.Error as error:
            db.execute('ROLLBACK')
            return self._fail(400, f'{error}: SQLITE_ERROR', 7500)
        return ok(out)

    def dispatch(self, method, target, body, authorization):
        token = (authorization or '')[len('Bearer '):] if (authorization or '').startswith('Bearer ') else None
        if token not in self.tokens:
            return self._fail(401, 'Invalid API Token (got %s)' % (authorization or 'nothing'), 9109)
        seen = self.tokens[token]
        if token in self.out:
            return self._fail(503, 'cannot be reached (the test says so)')
        if '/d1/database' in target:
            return self.d1_api(method, urlsplit(target).path.replace('/client/v4', '', 1), body, token, seen)
        if method in self.fail:
            return self._fail(self.fail[method], 'injected failure', 1234)
        parts = urlsplit(target)
        query = {k: v[0] for k, v in parse_qs(parts.query).items()}
        path = parts.path.replace('/client/v4', '', 1)
        if method == 'GET' and path == '/accounts':
            if self.refuse_accounts:
                return self._fail(403, 'Unauthorized to access requested resource', 9109)
            if not self.allow_accounts:
                return 200, {'success': True, 'errors': [], 'result': [], 'result_info': {'page': 1, 'total_pages': 0}}, None
            found = [{'id': x, 'name': self.accounts[x]} for x in seen]
            return 200, {'success': True, 'errors': [], 'result': found, 'result_info': {'page': 1, 'total_pages': 1}}, None
        if path.startswith('/accounts/'):
            return self.tunnel_api(method, path, query, body, seen)
        if method == 'GET' and path == '/zones':
            if not self.allow_read:
                return self._fail(403, 'Authentication error', 10000)
            names = sorted(n for n in self.zones if self.zone_account.get(n) in seen
                           and (not query.get('account.id') or self.zone_account.get(n) == query['account.id']))
            page, size = int(query.get('page', 1)), min(int(query.get('per_page', 50)), self.page_size)
            chunk = names[(page - 1) * size:page * size]
            total = max(1, -(-len(names) // size))
            return 200, {'success': True, 'errors': [], 'result': [{'id': self.zones[n], 'name': n, 'account': {'id': self.zone_account[n], 'name': self.accounts[self.zone_account[n]]}} for n in chunk],
                         'result_info': {'page': page, 'per_page': size, 'total_pages': total}}, None
        match = re.fullmatch(r'/zones/([^/]+)/dns_records(?:/([^/]+))?', path)
        if not match:
            return self._fail(404, 'No route', 7000)
        zone, record_id = match.groups()
        if zone not in self.zones.values() or self.zone_account.get(next(n for n, z in self.zones.items() if z == zone)) not in seen:
            return self._fail(404, 'Zone not found', 7003)
        if method == 'GET':
            if not self.allow_read:
                return self._fail(403, 'Authentication error', 10000)
            found = [r for r in self.records if r['zone'] == zone and (not query.get('name') or r['name'] == query['name'])]
            result = {'success': True, 'errors': [], 'result': [dict(r) for r in found]}
            if self.after_list:
                hook, self.after_list = self.after_list, None
                hook(self)
            return 200, result, None
        if not self.allow_edit:
            return self._fail(403, 'Authentication error', 10000)
        if method == 'POST':
            if any(r['zone'] == zone and r['name'] == body.get('name') and (r['type'] == 'CNAME' or body.get('type') == 'CNAME') for r in self.records):
                return self._fail(400, 'Record already exists.', 81057)
            record = self.add_record(zone, body['type'], body['name'], body['content'], body.get('proxied', False))
            record['comment'] = body.get('comment', '')
            record['ttl'] = body.get('ttl')
            return 200, {'success': True, 'errors': [], 'result': dict(record)}, None
        record = next((r for r in self.records if r['id'] == record_id and r['zone'] == zone), None)
        if record is None:
            return self._fail(404, 'Record not found', 81044)
        if method == 'PATCH':
            record.update({k: v for k, v in body.items() if k in ('proxied', 'content', 'comment')})
            return 200, {'success': True, 'errors': [], 'result': dict(record)}, None
        if method == 'DELETE':
            self.records.remove(record)
            return 200, {'success': True, 'errors': [], 'result': {'id': record_id}}, None
        return self._fail(405, 'Method not allowed', 7001)
