"""The HTTPS way into databases ATS manages: https://<database host>/<database name>, with the database's secret.

A database connection is not HTTP, so a Cloudflare tunnel cannot send https://database.example.com/shop to PostgreSQL. This small
service stands in between. It listens on 127.0.0.1 only; the tunnel is what makes it reachable, and ATS adds that route only while
at least one database has outside access turned on.

    POST /shop        Authorization: Bearer <secret>        {"sql": "select * from orders where id = $1", "params": [7]}
    POST /shop        {"transaction": [{"sql": ..., "params": [...]}, ...]}        all of them, or none
    GET  /shop        what this secret may do, and the limits

What protects a database here:
  * Only databases with outside access on exist for this service: ATS writes them to a state file it re-reads on every request, so
    turning access off, or changing a secret, works at once.
  * The state file holds SHA-256 hashes of the secrets (256 random bits each), never a secret. PostgreSQL checks the secret again
    itself: the request signs in as that database's own user, which can reach no other database.
  * A wrong secret, an unknown name and a database that is not open all get the same answer. After 10 wrong tries in 10 minutes an
    address gets nothing but "too many" until they have aged out.
  * A secret in the address is refused: addresses end up in logs and browser histories.
  * One statement per entry, with bound parameters. Time, rows, answer size, request size and parallel requests are limited here,
    from the outside, so no SQL can lift them.
  * No CORS headers: a page on another site cannot use it from a visitor's browser, where the secret would be readable.
  * The log has the time, database, outcome and duration. Never SQL, values or secrets.

Runs as its own unprivileged user from a root-owned copy (see ats_databases.install_gateway). Standard library only.
"""
import collections
import hashlib
import hmac
import ipaddress
import json
import os
import re
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import ats_pgwire as pg

NAME_RE = re.compile(r'/([a-z][a-z0-9_-]{0,39})/?')
MAX_REQUEST = 1024 * 1024
MAX_ANSWER = 5 * 1024 * 1024
MAX_STATEMENTS = 50
MAX_PARALLEL = 16
PER_DATABASE = 6
WRONG_LIMIT, WRONG_WINDOW = 10, 600
LOW_DISK = 512 * 1024 * 1024
REFUSED = 'There is no such database here, or the secret is wrong'


class Refusal(Exception):
    def __init__(self, status, message, **extra):
        super().__init__(message)
        self.status, self.message, self.extra = status, message, extra


class State:
    """ATS's state file, read again whenever it changes. Unreadable means nothing is open."""
    def __init__(self, path):
        self.path, self.seen, self.value, self.lock = path, None, {}, threading.Lock()

    def get(self):
        with self.lock:
            try:
                info = os.stat(self.path)
                mark = (info.st_mtime_ns, info.st_ino, info.st_size)
                if mark != self.seen:
                    with open(self.path) as stream:
                        value = json.load(stream)
                    self.value, self.seen = value if isinstance(value, dict) else {}, mark
            except (OSError, ValueError):
                self.value, self.seen = {}, None
            return self.value


class WrongTries:
    """Wrong secrets per address (per /64 for IPv6, which one person has whole)."""
    def __init__(self, clock=time.monotonic):
        self.clock, self.lock, self.seen = clock, threading.Lock(), collections.OrderedDict()

    @staticmethod
    def key(address):
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return 'local'
        return str(ipaddress.ip_network((ip, 64), strict=False)) if ip.version == 6 else str(ip)

    def _recent(self, key):
        times = self.seen.get(key)
        while times and times[0] <= self.clock() - WRONG_WINDOW:
            times.popleft()
        if times is not None and not times:
            del self.seen[key]
        return times

    def blocked(self, address):
        """Seconds until this address may try again, or 0."""
        with self.lock:
            times = self._recent(self.key(address))
            return max(1, int(times[0] + WRONG_WINDOW - self.clock())) if times and len(times) >= WRONG_LIMIT else 0

    def wrong(self, address):
        with self.lock:
            key = self.key(address)
            self._recent(key)
            times = self.seen.setdefault(key, collections.deque(maxlen=WRONG_LIMIT))
            times.append(self.clock())
            self.seen.move_to_end(key)
            while len(self.seen) > 20000:                 # many addresses at once must not fill the memory
                self.seen.popitem(last=False)


def find(state, name, secret):
    """(database, credential) for a name and secret, or None. Takes the same steps whether or not the name exists."""
    digest = hashlib.sha256((secret or '').encode()).hexdigest()
    database = (state.get('databases') or {}).get(name)
    found = None
    for credential in (database or {}).get('secrets') or [{'sha256': '0' * 64}]:
        if hmac.compare_digest(digest, str(credential.get('sha256') or '')) and secret and database:
            found = credential
    return (database, found) if found else None


def statements(body):
    """[(sql, params)] and whether they belong in one transaction."""
    if not isinstance(body, dict) or set(body) - {'sql', 'params', 'transaction'} or ('sql' in body) == ('transaction' in body):
        raise Refusal(400, 'Send {"sql": "...", "params": [...]} or {"transaction": [{"sql": "...", "params": [...]}, ...]}')
    entries = body['transaction'] if 'transaction' in body else [body]
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_STATEMENTS:
        raise Refusal(400, f'A transaction holds 1 to {MAX_STATEMENTS} statements')
    found = []
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get('sql'), str) or not entry['sql'].strip() or not isinstance(entry.get('params', []), list):
            raise Refusal(400, 'Every statement needs "sql" (text) and may have "params" (a list)')
        found.append((entry['sql'], entry.get('params', [])))
    return found, 'transaction' in body


def answer(result, limit):
    names, used = [], set()
    for column, _ in result.columns:                      # select a.id, b.id: both survive as id and id_2
        unique, n = column, 2
        while unique in used:
            unique, n = f'{column}_{n}', n + 1
        used.add(unique)
        names.append(unique)
    out = {'columns': [{'name': n, 'type': pg.TYPES.get(oid, 'text')} for n, (_, oid) in zip(names, result.columns)],
           'rows': [dict(zip(names, row)) for row in result.rows], 'row_count': len(result.rows) if result.truncated else result.count}
    if result.truncated:
        out.update(truncated=True, row_limit=limit)
    return out


def low_disk(state):
    try:
        info = os.statvfs(state['disk'])
        return info.f_bavail * info.f_frsize < LOW_DISK
    except (KeyError, OSError, TypeError):
        return False


def execute(state, database, credential, secret, entries, transaction):
    seconds, rows = int(database.get('seconds') or 10), int(database.get('rows') or 1000)
    where = dict(host=database.get('socket') or state['socket'], port=database.get('port') or state['port'], user=credential['role'], database=database['pg'], password=secret)
    started = time.monotonic()
    try:
        connection = pg.Connection(timeout=min(seconds, 10), name='ats-https', **where)
    except pg.PgError as error:
        # 28xxx: PostgreSQL refused the secret the state file still names (it is being changed right now).
        raise Refusal(401, REFUSED) if error.sqlstate.startswith('28') else Refusal(503, 'The database cannot take this request right now') from None
    except (pg.PgUnavailable, pg.PgTimeout):
        raise Refusal(503, 'The database is not running') from None
    done, position, readonly, broken = [], 0, credential.get('access') != 'write' or low_disk(state), False
    try:
        connection.within(seconds)
        left = MAX_ANSWER
        if transaction or readonly:
            connection.query('BEGIN READ ONLY' if readonly else 'BEGIN')
        for position, (sql, params) in enumerate(entries):
            result = connection.query(sql, params, max_rows=rows, max_bytes=left)
            done.append(answer(result, rows))
            left -= len(json.dumps(done[-1], ensure_ascii=False))
            if left <= 0:
                raise pg.PgTooLarge('')
        if connection.status != b'I':
            connection.query('COMMIT')
    except pg.PgError as error:
        message = str(error)
        if error.sqlstate == '25006':
            message = ('The disk is nearly full, so this database only takes reads for now' if credential.get('access') == 'write' and low_disk(state)
                       else 'This secret can only read')
        extra = {'sqlstate': error.sqlstate}
        if transaction:
            extra['statement'] = position
        raise Refusal(400, message, **extra) from None
    except ValueError as error:
        raise Refusal(400, str(error)) from None
    except pg.PgTooLarge as error:
        broken = True
        raise Refusal(413, str(error) if 'COPY' in str(error) else f'The answer is larger than {MAX_ANSWER // 1024 // 1024} MB. Ask for fewer rows or columns') from None
    except pg.PgTimeout:
        broken = True
        raise Refusal(408, f'Stopped after {seconds} seconds, the limit of this database') from None
    except pg.PgUnavailable:
        raise Refusal(503, 'The connection to the database broke') from None
    finally:
        if broken:
            stop(connection, where)
        connection.close()
    out = {'results': done} if transaction else done[0]
    return dict(out, ms=round((time.monotonic() - started) * 1000, 1))


def stop(connection, where):
    """End what a request left running: ask first, then end its session, which SQL cannot catch and survive."""
    connection.cancel()
    if connection.idle(1) or not connection.key:
        return
    try:
        with pg.Connection(timeout=3, name='ats-https-stop', **where) as other:
            other.query('SET ROLE NONE')         # sessions belong to the user that signed in, not to the owner role
            other.query('SELECT pg_terminate_backend($1::int)', [connection.key[0]])
    except (pg.PgError, pg.PgUnavailable, pg.PgTimeout) as error:
        note(event='stop-failed', reason=type(error).__name__)


def note(**fields):
    sys.stderr.write(json.dumps(fields) + '\n')
    sys.stderr.flush()


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    server_version, sys_version = 'ats-db', ''

    def setup(self):
        super().setup()
        self.connection.settimeout(10)
        self.reading = threading.Timer(15, self._expire)      # a request that trickles in is dropped, whatever its pace
        self.reading.daemon = True
        self.reading.start()

    def _expire(self):
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def finish(self):
        self.reading.cancel()
        try:
            super().finish()
        except OSError:
            pass

    def log_message(self, *_):
        pass                                              # one line per request is written in handle_request, without the address asked for

    def reply(self, status, body, headers=()):
        data = json.dumps(body, ensure_ascii=False).encode()
        self.send_response(status)
        for key, value in (('Content-Type', 'application/json; charset=utf-8'), ('Content-Length', str(len(data))), ('Cache-Control', 'no-store'),
                           ('X-Content-Type-Options', 'nosniff'), ('Connection', 'close'), *headers):
            self.send_header(key, value)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(data)
        self.close_connection = True

    def do_GET(self):
        self.handle_request(False)

    def do_POST(self):
        self.handle_request(True)

    def body(self):
        lengths = self.headers.get_all('Content-Length', [])
        if self.headers.get('Transfer-Encoding') or len(lengths) != 1 or not re.fullmatch(r'\d{1,9}', lengths[0]):
            raise Refusal(411, 'Send the request with a Content-Length')
        if int(lengths[0]) > MAX_REQUEST:
            raise Refusal(413, f'A request can be up to {MAX_REQUEST // 1024 // 1024} MB')
        raw = self.rfile.read(int(lengths[0]))
        self.reading.cancel()
        try:
            return json.loads(raw)
        except (ValueError, RecursionError):
            raise Refusal(400, 'The request is not JSON') from None

    def handle_request(self, post):
        started, name, status = time.monotonic(), None, 500
        address = (self.headers.get('CF-Connecting-IP') or '').strip()
        server = self.server
        headers = []
        try:
            if '?' in self.path or '#' in self.path:
                raise Refusal(400, 'Leave the address as it is and send the secret in the header "Authorization: Bearer <secret>"')
            wait = server.tries.blocked(address)
            if wait:
                headers = [('Retry-After', str(wait))]
                raise Refusal(429, 'Too many wrong tries. Wait a few minutes')
            state = server.state.get()
            host = (self.headers.get('Host') or '').rsplit(':', 1)[0].strip().lower()
            match = NAME_RE.fullmatch(self.path)
            kind, _, secret = (self.headers.get('Authorization') or '').partition(' ')
            found = find(state, match.group(1) if match else '', secret.strip() if kind.lower() == 'bearer' and len(secret) < 200 else '')
            if not found or host != state.get('host'):
                server.tries.wrong(address)
                headers = [('WWW-Authenticate', 'Bearer')]
                raise Refusal(401, REFUSED)
            database, credential = found
            name = match.group(1)
            if not post:
                status, out = 200, {'ok': True, 'database': name, 'access': credential['access'],
                                    'limits': {'seconds': database.get('seconds'), 'rows': database.get('rows'), 'statements': MAX_STATEMENTS}}
            else:
                entries, transaction = statements(self.body())
                slot = server.slot(database['id'])
                if not slot.acquire(timeout=2):
                    headers = [('Retry-After', '2')]
                    raise Refusal(429, 'This database is answering as many requests as it may at once. Try again')
                try:
                    status, out = 200, dict({'ok': True}, **execute(state, database, credential, secret.strip(), entries, transaction))
                finally:
                    slot.release()
        except Refusal as refusal:
            status, out = refusal.status, dict({'ok': False, 'error': refusal.message}, **refusal.extra)
        except OSError:
            return                                        # the caller went away
        except Exception as error:
            note(event='error', kind=type(error).__name__)       # the kind only: a message could hold data
            status, out = 500, {'ok': False, 'error': 'The request failed'}
        try:
            self.reply(status, out, headers)
        except OSError:
            pass
        note(db=name, status=status, ms=round((time.monotonic() - started) * 1000), **({'from': server.tries.key(address)} if status in (401, 429) else {}))


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, port, state_path):
        self.state, self.tries = State(state_path), WrongTries()
        self.parallel, self.slots, self.slots_lock = threading.BoundedSemaphore(MAX_PARALLEL), {}, threading.Lock()
        super().__init__(('127.0.0.1', port), Handler)

    def slot(self, ident):
        with self.slots_lock:
            return self.slots.setdefault(ident, threading.BoundedSemaphore(PER_DATABASE))

    def process_request(self, request, address):
        if not self.parallel.acquire(timeout=1):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except Exception:
            self.parallel.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.parallel.release()

    def handle_error(self, request, address):
        pass


if __name__ == '__main__':
    if len(sys.argv) != 3 or not sys.argv[1].isdigit():
        sys.exit('usage: ats_dbgate.py <port> <state file>')
    Server(int(sys.argv[1]), sys.argv[2]).serve_forever()
