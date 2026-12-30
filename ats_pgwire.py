"""A small PostgreSQL client in the standard library: what ATS needs to manage databases, and what its HTTPS gateway needs to run
queries with hard limits.

Why not psycopg2: it needs a package per Python interpreter, and it loads a whole result into memory before anything can say "too
much". Here every message is checked against a byte limit before it is read, and every wait has a deadline.

Speaks protocol 3.0 over a Unix socket or loopback TCP. Signs in with SCRAM-SHA-256, or with no password where the server asks for
none (root over the Unix socket). A server that asks for a cleartext or MD5 password is refused: the secret is never sent.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import struct
import time

MAX_MESSAGE = 64 * 1024 * 1024
ITERATIONS = 4096


class PgError(Exception):
    """An error PostgreSQL reported: its message, and its five-character code (SQLSTATE)."""
    def __init__(self, message, sqlstate='', detail=''):
        super().__init__(message)
        self.sqlstate = sqlstate
        self.detail = detail


class PgUnavailable(Exception):
    """PostgreSQL could not be reached, or the connection broke."""


class PgTimeout(Exception):
    """The deadline passed before the answer was complete."""


class PgTooLarge(Exception):
    """The answer is larger than the caller allows. The connection cannot be used any more."""


# ── passwords ─────────────────────────────────────────────────────────────
def scram_verifier(password, salt=None, iterations=ITERATIONS):
    """What PostgreSQL stores for a password. Sending this instead of the password keeps the password out of the server's logs
    and memory: it cannot be used to sign in."""
    salt = salt or secrets.token_bytes(16)
    salted = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, iterations)
    stored = hashlib.sha256(hmac.digest(salted, b'Client Key', 'sha256')).digest()
    server = hmac.digest(salted, b'Server Key', 'sha256')
    text = lambda raw: base64.b64encode(raw).decode()
    return f'SCRAM-SHA-256${iterations}:{text(salt)}${text(stored)}:{text(server)}'


class _Scram:
    """The client side of SCRAM-SHA-256 (RFC 7677), without channel binding (there is no TLS on a local connection)."""
    def __init__(self, password):
        self.password = password
        self.nonce = base64.b64encode(secrets.token_bytes(18)).decode()
        self.first = 'n=,r=' + self.nonce

    def start(self):
        return ('n,,' + self.first).encode()

    def answer(self, message):
        text = message.decode()
        fields = dict(part.split('=', 1) for part in text.split(','))
        nonce, salt, rounds = fields['r'], base64.b64decode(fields['s']), int(fields['i'])
        if not nonce.startswith(self.nonce) or len(nonce) <= len(self.nonce) or not 1 <= rounds <= 1_000_000:
            raise PgUnavailable('PostgreSQL sent an unusable sign-in answer')
        salted = hashlib.pbkdf2_hmac('sha256', self.password.encode(), salt, rounds)
        client = hmac.digest(salted, b'Client Key', 'sha256')
        bare = 'c=biws,r=' + nonce
        signed = ','.join((self.first, text, bare)).encode()
        proof = bytes(x ^ y for x, y in zip(client, hmac.digest(hashlib.sha256(client).digest(), signed, 'sha256')))
        self.expected = hmac.digest(hmac.digest(salted, b'Server Key', 'sha256'), signed, 'sha256')
        return (bare + ',p=' + base64.b64encode(proof).decode()).encode()

    def finish(self, message):
        """The server proves it knows the password too, so a stranger listening on the port learns nothing useful."""
        fields = dict(part.split('=', 1) for part in message.decode().split(','))
        if not hmac.compare_digest(base64.b64decode(fields.get('v', '')), self.expected):
            raise PgUnavailable('PostgreSQL could not prove it knows this password')


# ── values ────────────────────────────────────────────────────────────────
INTS, FLOATS, JSONS = {20, 21, 23, 26}, {700, 701}, {114, 3802}
TYPES = {16: 'bool', 17: 'bytea', 20: 'int8', 21: 'int2', 23: 'int4', 25: 'text', 26: 'oid', 114: 'json', 700: 'float4', 701: 'float8',
         1042: 'char', 1043: 'varchar', 1082: 'date', 1083: 'time', 1114: 'timestamp', 1184: 'timestamptz', 1700: 'numeric', 2950: 'uuid', 3802: 'jsonb'}


def to_text(value):
    """A parameter as PostgreSQL reads it (None stays NULL). Lists and objects are sent as JSON."""
    if value is None:
        return None
    if value is True or value is False:
        return b'true' if value else b'false'
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False)
    text = str(value)
    if '\0' in text:
        raise ValueError('A value cannot contain a zero character')
    return text.encode()


def from_text(raw, oid):
    """A column value for JSON. numeric stays text, so no digit is lost; everything ATS does not know is PostgreSQL's own text."""
    if raw is None:
        return None
    text = raw.decode('utf-8', 'replace')
    if oid == 16:
        return text == 't'
    if oid in INTS:
        return int(text)
    if oid in FLOATS:
        return text if text in ('NaN', 'Infinity', '-Infinity') else float(text)
    if oid in JSONS:
        try:
            return json.loads(text)
        except ValueError:
            return text
    return text


class Result:
    def __init__(self):
        self.columns, self.rows, self.tag, self.truncated = [], [], '', False

    @property
    def count(self):
        """Rows changed or returned, as PostgreSQL counts them ("UPDATE 3"); None for a command that has no count."""
        last = self.tag.rsplit(' ', 1)[-1]
        return int(last) if last.isdigit() else None

    def dicts(self):
        names = [c[0] for c in self.columns]
        return [dict(zip(names, row)) for row in self.rows]


# ── the connection ──────────────────────────────────────────────────────────
class Connection:
    """host: a directory holding the server's Unix socket (starts with /) or an address."""

    def __init__(self, host, port, user, database, password=None, timeout=10, name='ats', settings=None):
        self.address = (host, port)
        self.deadline = time.monotonic() + timeout
        self.key = None
        self.status = b'I'
        self.sock = self._open(self._left())
        self.buffer = bytearray()
        try:
            fields = dict({'user': user, 'database': database, 'application_name': name, 'client_encoding': 'UTF8'}, **(settings or {}))
            body = b''.join(k.encode() + b'\0' + str(v).encode() + b'\0' for k, v in fields.items()) + b'\0'
            self._write(struct.pack('!II', len(body) + 8, 196608) + body)
            self._sign_in(password)
        except BaseException:
            self.close()
            raise

    def _open(self, timeout):
        host, port = self.address
        try:
            if host.startswith('/'):
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                try:
                    sock.connect(os.path.join(host, f'.s.PGSQL.{port}'))
                except BaseException:
                    sock.close()
                    raise
                return sock
            return socket.create_connection((host, port), timeout=timeout)
        except OSError as error:
            raise PgUnavailable(f'PostgreSQL does not answer ({error.strerror or type(error).__name__})') from None

    def _left(self):
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise PgTimeout('PostgreSQL took too long')
        return left

    def within(self, seconds):
        """Everything from now on must be finished in this many seconds."""
        self.deadline = time.monotonic() + seconds
        return self

    # ── messages ──
    def _write(self, data):
        try:
            self.sock.settimeout(self._left())
            self.sock.sendall(data)
        except (TimeoutError, socket.timeout):               # two different classes before Python 3.10
            raise PgTimeout('PostgreSQL took too long') from None
        except OSError as error:
            raise PgUnavailable(f'The connection to PostgreSQL broke ({error.strerror or type(error).__name__})') from None

    def _send(self, kind, body=b''):
        self._write(kind + struct.pack('!I', len(body) + 4) + body)

    def _need(self, size):
        while len(self.buffer) < size:
            try:
                self.sock.settimeout(self._left())
                data = self.sock.recv(65536)
            except (TimeoutError, socket.timeout):
                raise PgTimeout('PostgreSQL took too long') from None
            except OSError as error:
                raise PgUnavailable(f'The connection to PostgreSQL broke ({error.strerror or type(error).__name__})') from None
            if not data:
                raise PgUnavailable('PostgreSQL closed the connection')
            self.buffer += data

    def _message(self, limit=MAX_MESSAGE):
        """(type, body) of the next message. Its length is checked before the body is read."""
        self._need(5)
        kind, length = bytes(self.buffer[:1]), struct.unpack('!I', self.buffer[1:5])[0]
        if length < 4 or length - 4 > max(limit, 65536 if kind != b'D' else 0):
            raise PgTooLarge('The answer is too large')
        self._need(length + 1)
        body = bytes(self.buffer[5:length + 1])
        del self.buffer[:length + 1]
        return kind, body

    @staticmethod
    def _error(body):
        fields = {part[:1]: part[1:].decode('utf-8', 'replace') for part in body.split(b'\0') if part}
        return PgError(fields.get(b'M', 'PostgreSQL reported an error'), fields.get(b'C', ''), fields.get(b'D', ''))

    def _sign_in(self, password):
        scram, proved = None, False
        while True:
            kind, body = self._message(65536)
            if kind == b'E':
                raise self._error(body)
            if kind == b'R':
                code = struct.unpack('!I', body[:4])[0]
                if code == 0:
                    if scram is not None and not proved:
                        raise PgUnavailable('PostgreSQL accepted the sign-in without proving who it is')
                elif code == 10:
                    if password is None or b'SCRAM-SHA-256\0' not in body[4:]:
                        raise PgUnavailable('PostgreSQL asks for a sign-in ATS does not have')
                    scram = _Scram(password)
                    first = scram.start()
                    self._send(b'p', b'SCRAM-SHA-256\0' + struct.pack('!I', len(first)) + first)
                elif code == 11 and scram:
                    self._send(b'p', scram.answer(body[4:]))
                elif code == 12 and scram:
                    scram.finish(body[4:])
                    proved = True
                else:
                    raise PgUnavailable('PostgreSQL asks for a password in a way that is not safe; ATS refused')
            elif kind == b'K':
                self.key = struct.unpack('!II', body)
            elif kind == b'Z':
                self.status = body[:1]
                return

    # ── queries ──
    def query(self, sql, params=(), max_rows=0, max_bytes=MAX_MESSAGE):
        """Run ONE statement (PostgreSQL itself refuses several here) with $1, $2... parameters, bound by the server and never
        pasted into the SQL. With max_rows, at most that many rows come back and `truncated` says there were more."""
        if '\0' in sql:
            raise ValueError('SQL cannot contain a zero character')
        values = [to_text(p) for p in params]
        if len(values) > 65535:
            raise ValueError('Too many parameters')
        bind = b'\0\0' + struct.pack('!HH', 0, len(values))
        for value in values:
            bind += struct.pack('!i', -1) if value is None else struct.pack('!i', len(value)) + value
        parts = ((b'P', b'\0' + sql.encode() + b'\0' + struct.pack('!H', 0)), (b'B', bind + struct.pack('!H', 0)), (b'D', b'P\0'),
                 (b'E', b'\0' + struct.pack('!I', max_rows + 1 if max_rows else 0)), (b'S', b''))
        self._write(b''.join(kind + struct.pack('!I', len(body) + 4) + body for kind, body in parts))
        return self._collect(max_rows, max_bytes)

    def run(self, sql):
        """Fixed SQL written by ATS (one or more statements, no parameters)."""
        self._send(b'Q', sql.encode() + b'\0')
        return self._collect(0, MAX_MESSAGE)

    def _collect(self, max_rows, max_bytes):
        result, failure, size = Result(), None, 0
        while True:
            kind, body = self._message(max_bytes - size)
            if kind == b'T':
                result.columns, result.rows = self._columns(body), []
            elif kind == b'D':
                size += len(body)
                if size > max_bytes:
                    raise PgTooLarge('The answer is too large')
                if max_rows and len(result.rows) >= max_rows:
                    result.truncated = True
                else:
                    result.rows.append(self._row(body, result.columns))
            elif kind == b'C':
                result.tag = body[:-1].decode()
            elif kind == b's':
                result.truncated = True
            elif kind == b'E':
                failure = failure or self._error(body)
            elif kind in (b'G', b'H', b'W'):
                raise PgTooLarge('COPY is not supported here')
            elif kind == b'Z':
                self.status = body[:1]
                if failure:
                    raise failure
                return result

    @staticmethod
    def _columns(body):
        count, at, found = struct.unpack('!H', body[:2])[0], 2, []
        for _ in range(count):
            end = body.index(b'\0', at)
            oid = struct.unpack('!I', body[end + 7:end + 11])[0]
            found.append((body[at:end].decode('utf-8', 'replace'), oid))
            at = end + 19
        return found

    @staticmethod
    def _row(body, columns):
        at, row = 2, []
        for _, oid in columns:
            length = struct.unpack('!i', body[at:at + 4])[0]
            at += 4
            if length < 0:
                row.append(None)
            else:
                row.append(from_text(body[at:at + length], oid))
                at += length
        return row

    # ── ending ──
    def cancel(self, timeout=2):
        """Ask the server to stop what this connection is running (a separate, short connection, as the protocol wants)."""
        if self.key:
            try:
                with self._open(timeout) as other:
                    other.sendall(struct.pack('!IIII', 16, 80877102, *self.key))
                    other.settimeout(timeout)
                    other.recv(1)
            except (PgUnavailable, OSError):
                pass

    def idle(self, seconds):
        """After cancel(): True when the statement ended in time."""
        self.within(seconds)
        try:
            while True:
                kind, _ = self._message()
                if kind == b'Z':
                    return True
        except PgUnavailable:
            return True                                  # the server closed it: also ended
        except (PgTimeout, PgTooLarge):
            return False

    def close(self):
        try:
            self.sock.settimeout(1)
            self.sock.sendall(b'X\0\0\0\4')
        except OSError:
            pass
        self.sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def name(value):
    """An identifier ATS made itself, quoted for SQL."""
    if not isinstance(value, str) or not re.fullmatch(r'[a-z_][a-z0-9_]{0,62}', value):
        raise ValueError('Unusable database or role name')
    return '"' + value + '"'


def literal(value):
    """A text value for a statement that takes no parameters (ALTER ROLE ... PASSWORD)."""
    if '\0' in value or '\\' in value:
        raise ValueError('Unusable value')
    return "'" + value.replace("'", "''") + "'"
