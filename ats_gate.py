"""Private sites: a sign-in in front of a site, without a change to its code. See docs/private-sites.md.

The tunnel leads the address of a private site to this program, and it alone leads on to the site, for people who have signed in. So when the
program is not there, a private site is closed, never open. Sites that are not private do not pass through it.

What it does with a request:
  - someone without a valid sign-in gets the sign-in page (a person) or a short JSON answer (a program), both with 401
  - a path the owner left open, such as a webhook, goes through as it came
  - everyone else's request goes to the site without the sign-in's own cookie. Cloudflare is told not to store the answer: what it has
    stored it hands to anybody

One request for each connection to the site, and only as many bytes of it as the request says it has: nothing can be slipped in behind it.

The same file is the program of ats-gate.service (user without rights) and the part of ATS that installs it and tells it the sites. The program gets
passwords only as scrypt hashes, in a file nobody else can read.
"""
import asyncio
import base64
import contextlib
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import socket
import sqlite3
import sys
import time
import unicodedata
import urllib.parse

UNIT = USER = 'ats-gate'
OPS = {'private.get', 'private.set'}
FIRST_PORT = 7950
COOKIE, PLACE, MARK = '__Host-ats-gate', '/.ats-gate/', 'X-ATS-Gate'
STAY, SHORT = 30 * 86400, 12 * 3600                      # how long a sign-in lasts, with and without "stay signed in"
HEAD, FORM = 65536, 8192
TRIES, WINDOW, ALL_TRIES = 10, 600, 300                  # wrong passwords from one address, in how many seconds, and for a whole site
COST = {'n': 2 ** 14, 'r': 8, 'p': 1}
NAME_MOST, WORD_LEAST, WORD_MOST, PEOPLE_MOST, OPEN_MOST = 40, 8, 200, 50, 20
HASH = re.compile(r'scrypt\$[0-9a-f]{32}\$[0-9a-f]{64}')
OPEN = re.compile(r"/[A-Za-z0-9._~!$&'()*+,;=:@/-]{1,199}")
TOKEN = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
NO_STORE = ((b'Cloudflare-CDN-Cache-Control', b'no-store'), (b'CDN-Cache-Control', b'no-store'))

PAGE = '''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<meta name="color-scheme" content="light dark">
<title>Sign in</title>
<style>
:root{--back:#faf9f6;--text:#1f1e1b;--soft:#66635b;--line:#c9c5ba;--field:#fff;--do:#1f1e1b;--on:#faf9f6;--bad:#a8321a}
@media (prefers-color-scheme:dark){:root{--back:#1b1a17;--text:#f0eee8;--soft:#a8a498;--line:#4c4941;--field:#24221e;--do:#f0eee8;--on:#1b1a17;--bad:#ff9d85}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;min-height:100dvh;display:grid;place-items:center;padding:24px;background:var(--back);color:var(--text);font:17px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:24rem;width:100%%}
h1{font-size:clamp(1.7rem,6vw,2.1rem);line-height:1.15;letter-spacing:-.02em;margin:0 0 .5rem;font-weight:650}
p{margin:0 0 1.4rem;color:var(--soft);overflow-wrap:anywhere}
label{display:block;font-size:.95rem;font-weight:550;margin:0 0 1rem}
input[type=text],input[type=password]{display:block;width:100%%;height:48px;margin-top:.35rem;padding:0 .8rem;font:inherit;color:var(--text);background:var(--field);border:1px solid var(--line);border-radius:10px}
.stay{display:flex;align-items:center;gap:.6rem;min-height:44px;font-weight:400;margin:0 0 .6rem}
.stay input{width:20px;height:20px;margin:0;accent-color:var(--do)}
button{width:100%%;height:50px;font:inherit;font-weight:600;color:var(--on);background:var(--do);border:0;border-radius:10px;cursor:pointer}
:focus-visible{outline:3px solid #6a8fd8;outline-offset:2px}
.bad{color:var(--bad);font-weight:550;margin:0 0 1rem}
</style>
</head>
<body>
<main>
<h1>Sign in</h1>
<p>%(host)s is private.</p>
%(problem)s<form method="post" action="%(place)sin">
<input type="hidden" name="next" value="%(next)s">
<label>Name<input type="text" name="name" value="%(name)s" autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="40" required%(first)s></label>
<label>Password<input type="password" name="password" autocomplete="current-password" maxlength="200" required%(second)s></label>
<label class="stay"><input type="checkbox" name="stay" value="1" checked>Stay signed in on this device</label>
<button type="submit">Sign in</button>
</form>
</main>
</body>
</html>
'''


OUT = PAGE.split('<body>')[0].replace('<title>Sign in</title>', '<title>Sign out</title>') + '''<body>
<main>
<h1>Sign out</h1>
<p>Sign out of %(host)s on this device?</p>
<form method="post" action="%(place)sout">
<button type="submit">Sign out</button>
</form>
</main>
</body>
</html>
'''


GONE = (ConnectionError, OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError)          # the other side is not there any more, or never was one


class Wrong(Exception):
    """A request that is not answered as it stands: (status, words)."""


# ── passwords and the sign-in's cookie ──────────────────────────────────────
def simple(name):
    return ' '.join(unicodedata.normalize('NFC', name).split()).casefold()


def hashed(word, salt=None):
    salt = salt or secrets.token_hex(16)
    return f"scrypt${salt}${hashlib.scrypt(unicodedata.normalize('NFC', word).encode(), salt=bytes.fromhex(salt), dklen=32, **COST).hex()}"


NOBODY = 'scrypt$' + '00' * 16 + '$' + '00' * 32


def fits(word, known):
    """Whether a password is the one behind a hash. Somebody unknown takes as long as somebody known."""
    known = known if known and HASH.fullmatch(known) else NOBODY
    return hmac.compare_digest(hashed(word, known.split('$')[1]), known) and known != NOBODY


def _mark(site, host, who, end):
    """The password's hash is in it: a new password, or a person taken off the list, ends every sign-in of theirs at once."""
    return hmac.new(bytes.fromhex(site['key']), json.dumps([host, who, end, site['people'].get(who)]).encode(), hashlib.sha256).hexdigest()


def ticket(site, host, who, end):
    return f"{base64.urlsafe_b64encode(who.encode()).decode().rstrip('=')}.{end}.{_mark(site, host, who, end)}"


def signed_in(site, host, value, now=None):
    """Whose valid sign-in this is, or None."""
    parts = (value or '').split('.')
    if len(parts) != 3 or not parts[1].isdigit() or len(parts[1]) > 12 or int(parts[1]) < (now or time.time()):
        return None
    try:
        who = base64.urlsafe_b64decode(parts[0] + '=' * (-len(parts[0]) % 4)).decode()
    except ValueError:
        return None
    return who if who in site['people'] and hmac.compare_digest(parts[2].encode(), _mark(site, host, who, int(parts[1])).encode()) else None


def is_open(site, path):
    """Whether the owner left this path open. Anything that could mean another path to the site than it does here stays closed."""
    path = path.split('?')[0].split('#')[0]
    plain = urllib.parse.unquote(path)
    if re.search(r'%(2e|2f|5c|25|00)', path, re.I) or '\\' in plain or '//' in plain or any(part.split(';')[0] in ('.', '..') for part in plain.split('/')):
        return False
    return any(plain == x or plain.startswith(x if x.endswith('/') else x + '/') for x in site['open'])


def onward(value):
    """The address to open after the sign-in: on this site only."""
    return value if re.fullmatch(r'/(?![/\\])[\x21-\x7e]{0,1999}', value or '') and '\\' not in value and not value.startswith(PLACE) else '/'


class Tries:
    """Wrong passwords of the last minutes, for each address and for each site."""
    def __init__(self, clock=time.monotonic):
        self.clock, self.known = clock, {}

    @staticmethod
    def place(address):
        """One home has a whole /64 of IPv6 addresses."""
        return ':'.join(address.split(':')[:4]) if ':' in address else address

    def many(self, host, address):
        now = self.clock()
        if len(self.known) > 5000:
            self.known = {k: v for k, v in self.known.items() if v[-1] > now - WINDOW}
        count = lambda key: sum(at > now - WINDOW for at in self.known.get(key, ()))
        return count((host, self.place(address))) >= TRIES or count((host, None)) >= ALL_TRIES

    def wrong(self, host, address):
        """Counts one try and returns its mark, for take_back()."""
        now = self.clock()
        for key in ((host, self.place(address)), (host, None)):
            self.known[key] = [at for at in self.known.get(key, ()) if at > now - WINDOW][-ALL_TRIES:] + [now]
        return now

    def take_back(self, host, address, mark):
        """A try that turned out to be the right password does not count."""
        for key in ((host, self.place(address)), (host, None)):
            with contextlib.suppress(ValueError):
                self.known.get(key, []).remove(mark)


# ── the sites ───────────────────────────────────────────────────────────────
class Sites:
    """What ATS wrote down, read again when it changes. A file that cannot be read changes nothing."""
    def __init__(self, path):
        self.path, self.mark, self.sites = path, None, {}

    def get(self, host):
        try:
            mark = os.stat(self.path).st_mtime_ns
            if mark != self.mark:
                with open(self.path) as stream:
                    self.sites, self.mark = json.load(stream)['sites'], mark
        except (OSError, ValueError, KeyError):
            pass
        return self.sites.get(host)


# ── HTTP, as much of it as is needed ────────────────────────────────────────
async def read_head(reader):
    try:
        return await reader.readuntil(b'\r\n\r\n')
    except asyncio.IncompleteReadError as error:
        if not error.partial:
            return None
        raise Wrong(400, 'The request was cut off') from None
    except asyncio.LimitOverrunError:
        raise Wrong(431, 'The request is too large') from None


def split_head(data):
    """(first line, [(name, value)]). Strict: what two programs could read differently is refused."""
    lines = data[:-4].split(b'\r\n')
    headers = []
    for line in lines[1:]:
        name, colon, value = line.partition(b':')
        if not colon or not TOKEN.fullmatch(name) or b'\n' in value or b'\r' in value or b'\0' in value:
            raise Wrong(400, 'The request could not be read')
        headers.append((name, value.strip(b' \t')))
    return lines[0], headers


def values(headers, name):
    return [v for n, v in headers if n.lower() == name]


def body_of(headers):
    """('none' | 'length' | 'chunked', length) of a request."""
    length, coding = values(headers, b'content-length'), values(headers, b'transfer-encoding')
    if coding:
        if length or len(coding) != 1 or coding[0].lower() != b'chunked':
            raise Wrong(400, 'The request could not be read')
        return 'chunked', 0
    if not length:
        return 'none', 0
    if len(length) != 1 or not re.fullmatch(rb'\d{1,18}', length[0]):
        raise Wrong(400, 'The request could not be read')
    return 'length', int(length[0])


async def copy(reader, writer, left=None):
    while left is None or left:
        data = await reader.read(65536 if left is None else min(65536, left))
        if not data:
            if left:
                raise ConnectionError('cut off')
            return
        writer.write(data)
        await writer.drain()
        if left is not None:
            left -= len(data)


async def copy_body(kind, length, reader, writer):
    """Exactly this request's body, and not a byte of what comes after it."""
    if kind == 'length':
        await copy(reader, writer, length)
    elif kind == 'chunked':
        while True:
            line = await reader.readuntil(b'\r\n')
            size = re.fullmatch(rb'([0-9A-Fa-f]{1,12})[ \t]*(?:;[^\r\n]*)?\r\n', line)
            if not size:
                raise ConnectionError('a broken chunk')
            size = int(size[1], 16)
            if not size:
                while await reader.readuntil(b'\r\n') != b'\r\n':      # what some send after the last chunk is dropped
                    pass
                writer.write(b'0\r\n\r\n')
                return await writer.drain()
            writer.write(b'%x\r\n' % size)
            await copy(reader, writer, size)
            if await reader.readexactly(2) != b'\r\n':
                raise ConnectionError('a broken chunk')
            writer.write(b'\r\n')


REASONS = {200: 'OK', 303: 'See Other', 400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found', 405: 'Method Not Allowed', 429: 'Too Many Requests', 431: 'Request Header Fields Too Large', 502: 'Bad Gateway'}


def answer(status, body=b'', kind='text/plain; charset=utf-8', more=(), method='GET'):
    head = [f'HTTP/1.1 {status} {REASONS[status]}', f'Content-Type: {kind}', f'Content-Length: {len(body)}', 'Cache-Control: no-store', 'X-Content-Type-Options: nosniff', 'Referrer-Policy: same-origin',
            'X-Robots-Tag: noindex', f'{MARK}: 1', 'Connection: close', *more]
    if kind.startswith('text/html'):
        head.append("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
    return '\r\n'.join(head).encode('latin-1', 'replace') + b'\r\n\r\n' + (b'' if method == 'HEAD' else body)


class Gate:
    def __init__(self, sites, clock=time.time):
        self.sites, self.tries, self.clock = sites, Tries(), clock
        self.working = asyncio.Semaphore(2)              # passwords are checked two at a time: each takes some memory

    # ── one visitor ─────────────────────────────────────────────────────────
    async def visit(self, reader, writer):
        try:
            try:
                data = await asyncio.wait_for(read_head(reader), 60)
                if data is None:
                    return
                await self.request(data, reader, writer)
            except Wrong as wrong:
                writer.write(answer(wrong.args[0], wrong.args[1].encode() + b'\n'))
                await writer.drain()
            await self.part(reader, writer)
        except GONE:
            pass
        finally:
            writer.close()

    @staticmethod
    async def part(reader, writer):
        """Whoever is still sending when the answer is there would lose it if the line were simply cut: what comes is read for a moment and thrown away."""
        if writer.is_closing():
            return
        if writer.can_write_eof():
            writer.write_eof()
        end = time.monotonic() + 3
        while time.monotonic() < end and await asyncio.wait_for(reader.read(65536), 1):
            pass

    async def request(self, data, reader, writer):
        line, headers = split_head(data)
        parts = re.fullmatch(rb'([A-Z]{1,20}) (/[\x21-\x7e]*) HTTP/1\.[01]', line)
        hosts = values(headers, b'host')
        if not parts or len(hosts) != 1:
            raise Wrong(400, 'The request could not be read')
        method, path = parts[1].decode(), parts[2].decode()
        host = hosts[0].decode('latin-1').lower().split(':')[0]
        site, (kind, length) = self.sites.get(host), body_of(headers)
        if not site:
            raise Wrong(404, 'There is no such site here')
        if path.split('?')[0].startswith(PLACE):
            return await self.own(site, host, method, path, headers, kind, length, reader, writer)
        given = [v for c in values(headers, b'cookie') for k, _, v in (x.strip().partition('=') for x in c.decode('latin-1').split(';')) if k == COOKIE]
        free = is_open(site, path)
        if not free and not any(signed_in(site, host, x, self.clock()) for x in given[:3]):
            return await self.turn_away(site, host, method, path, headers, writer)
        await self.lead_on(site, line, headers, kind, length, reader, writer, free)

    async def turn_away(self, site, host, method, path, headers, writer, problem='', name='', status=401):
        page = b'text/html' in b','.join(values(headers, b'accept')).lower()
        if page:
            following = onward(path if method in ('GET', 'HEAD') else '/')
            filled = {'host': html.escape(host), 'problem': f'<p class="bad" role="alert">{html.escape(problem)}</p>\n' if problem else '', 'place': PLACE, 'next': html.escape(following, quote=True),
                      'name': html.escape(name, quote=True), 'first': '' if name else ' autofocus', 'second': ' autofocus' if name else ''}
            body, kind = (PAGE % filled).encode(), 'text/html; charset=utf-8'
        else:
            body, kind = json.dumps({'error': problem or 'This site is private. Sign in first.', 'code': 'sign_in_needed'}).encode() + b'\n', 'application/json'
        writer.write(answer(status, body, kind, ['Vary: Accept, Cookie'], method))
        await writer.drain()

    # ── the sign-in itself ──────────────────────────────────────────────────
    async def own(self, site, host, method, path, headers, kind, length, reader, writer):
        what = path.split('?')[0].removeprefix(PLACE)
        if what == 'out' and method in ('GET', 'HEAD'):
            # A link or a picture on another site must not sign anybody out: opening the address only asks.
            body = (OUT % {'host': html.escape(host), 'place': PLACE}).encode()
            writer.write(answer(200, body, 'text/html; charset=utf-8', method=method))
            return await writer.drain()
        if what not in ('in', 'out') or method in ('GET', 'HEAD'):
            return await self.turn_away(site, host, 'GET', '/', headers, writer)
        if method != 'POST':
            raise Wrong(405, 'Not that way')
        origin = [v.decode('latin-1').lower() for v in values(headers, b'origin')]
        if any(urllib.parse.urlsplit(x).netloc.split(':')[0] != host for x in origin) or values(headers, b'sec-fetch-site')[:1] in ([b'cross-site'], [b'same-site']):
            raise Wrong(403, 'The sign-in has to come from this site')
        if what == 'out':
            writer.write(answer(303, more=['Location: /', f'Set-Cookie: {COOKIE}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax']))
            return await writer.drain()
        if kind != 'length' or length > FORM:
            raise Wrong(400, 'The request could not be read')
        text = (await asyncio.wait_for(reader.readexactly(length), 30)).decode('utf-8', 'replace')
        try:
            form = dict(urllib.parse.parse_qsl(text, keep_blank_values=True, max_num_fields=10))
        except ValueError:
            raise Wrong(400, 'The request could not be read') from None
        following, said, word = onward(form.get('next')), form.get('name', '')[:NAME_MOST * 2], form.get('password', '')[:WORD_MOST * 2]
        address = (values(headers, b'cf-connecting-ip') or [b'?'])[0].decode('latin-1')[:45]
        html_wanted = headers + [(b'Accept', b'text/html')]
        if self.tries.many(host, address):
            return await self.turn_away(site, host, 'GET', following, html_wanted, writer, 'Too many wrong passwords. Wait ten minutes and try again.', said, 429)
        # Counted before the password is checked, in the same step as the look above: tries sent all at once each find the ones before them.
        mark = self.tries.wrong(host, address)
        who = next((p for p in site['people'] if simple(p) == simple(said)), None)
        async with self.working:
            right = await asyncio.to_thread(fits, word, site['people'].get(who))
        if right:
            self.tries.take_back(host, address, mark)
        else:
            return await self.turn_away(site, host, 'GET', following, html_wanted, writer, 'The name or the password is not right.', said)
        stay = form.get('stay') == '1'
        end = int(self.clock()) + (STAY if stay else SHORT)
        cookie = f"{COOKIE}={ticket(site, host, who, end)}; Path=/; Secure; HttpOnly; SameSite=Lax" + (f'; Max-Age={STAY}' if stay else '')
        writer.write(answer(303, more=[f'Location: {following}', f'Set-Cookie: {cookie}']))
        await writer.drain()

    # ── on to the site ──────────────────────────────────────────────────────
    async def lead_on(self, site, line, headers, kind, length, reader, writer, free):
        live = any(v.lower() == b'websocket' for v in values(headers, b'upgrade'))
        send = [line]
        for name, value in headers:
            low = name.lower()
            if low in (b'connection', b'keep-alive', b'proxy-connection', b'te') or low == b'upgrade' and not live:
                continue
            if low == b'cookie':
                value = b'; '.join(x.strip() for x in value.split(b';') if x.strip() and x.strip().split(b'=')[0] != COOKIE.encode())
                if not value:
                    continue
            send.append(name + b': ' + value)
        send.append(b'Connection: ' + (b'Upgrade' if live else b'close'))
        there = None
        for place in ('127.0.0.1', '::1'):
            try:
                there = await asyncio.wait_for(asyncio.open_connection(place, site['port'], limit=HEAD), 10)
                break
            except (OSError, asyncio.TimeoutError):
                continue
        if not there:
            raise Wrong(502, 'The site does not answer right now')
        back, on = there
        sending = None
        try:
            on.write(b'\r\n'.join(send) + b'\r\n\r\n')
            await on.drain()
            sending = asyncio.create_task(copy_body(kind, length, reader, on))
            while True:
                data = await read_head(back)
                if data is None:
                    raise Wrong(502, 'The site hung up without an answer')
                first, told = split_head(data)
                code = re.match(rb'HTTP/1\.[01] (\d{3})', first)
                if not code:
                    raise Wrong(502, 'The site gave an answer that could not be read')
                if code[1] == b'101' and live:
                    writer.write(data)
                    await writer.drain()
                    return await self.both_ways(reader, writer, back, on)
                if code[1][:1] != b'1':
                    break
                writer.write(data)                       # "go on" and the like: the real answer follows
                await writer.drain()
            keep = [n + b': ' + v for n, v in told if n.lower() not in (b'connection', b'keep-alive') and (free or n.lower() not in (b'cloudflare-cdn-cache-control', b'cdn-cache-control'))]
            keep += [] if free else [n + b': ' + v for n, v in NO_STORE]
            writer.write(b'\r\n'.join([first, *keep, b'Connection: close']) + b'\r\n\r\n')
            await writer.drain()
            await self.until_gone(copy(back, writer), sending, reader)
        finally:
            if sending:
                sending.cancel()
                await asyncio.gather(sending, return_exceptions=True)
            on.close()

    @staticmethod
    async def until_gone(answering, sending, reader):
        """The rest of the answer, for as long as somebody is there to read it: a page that waits for news can be silent for hours."""
        async def gone():
            await asyncio.gather(sending, return_exceptions=True)
            if await reader.read(1):                     # something after the request: nobody is led on for it
                await asyncio.Event().wait()
        answering, gone = asyncio.create_task(answering), asyncio.create_task(gone())
        try:
            await asyncio.wait((answering, gone), return_when=asyncio.FIRST_COMPLETED)
            if answering.done():
                answering.result()
            else:
                raise ConnectionError('nobody is there any more')
        finally:
            for task in (answering, gone):
                task.cancel()
            await asyncio.gather(answering, gone, return_exceptions=True)

    async def both_ways(self, reader, writer, back, on):
        """A WebSocket: everything, until one of the two ends it."""
        ways = [asyncio.create_task(copy(reader, on)), asyncio.create_task(copy(back, writer))]
        try:
            await asyncio.wait(ways, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for way in ways:
                way.cancel()
            await asyncio.gather(*ways, return_exceptions=True)


async def serve(path, port):
    gate = Gate(Sites(path))
    server = await asyncio.start_server(gate.visit, '127.0.0.1', port, limit=HEAD, backlog=512)
    async with server:
        await server.serve_forever()


# ── ATS's part ──────────────────────────────────────────────────────────────
def _folder():
    return os.environ.get('ATS_GATE_DIR') or '/var/lib/ats-gate'


def _library():
    return os.environ.get('ATS_GATE_LIB') or '/usr/local/lib/ats-gate'


def _name(value):
    name = ' '.join(unicodedata.normalize('NFC', value).split()) if isinstance(value, str) else ''
    if not 0 < len(name) <= NAME_MOST or not name.isprintable():
        raise ValueError(f'A name has 1 to {NAME_MOST} letters')
    return name


def _opened(value):
    if not isinstance(value, list) or len(value) > OPEN_MOST or not all(isinstance(x, str) for x in value):
        raise ValueError(f'open must be a list of up to {OPEN_MOST} addresses of the site, such as /api/webhook')
    paths = sorted({x.strip() for x in value if x.strip()})
    for x in paths:
        if not OPEN.fullmatch(x) or '//' in x or any(part.split(';')[0] in ('.', '..') for part in x.split('/')) or (x + '/').startswith(PLACE):
            raise ValueError(f'{x[:80]} cannot be left open. Give the part of the address after the site\'s name, such as /api/webhook')
    return paths


def prepared(value, before=None):
    """The text ATS keeps in the service's `private` column, from what somebody asked for or from what another server sent. None: not private.
    `before`: the text there was. A person who is named without a password keeps the one they had."""
    if value in (None, '', False):
        return None
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            raise ValueError('The sign-in settings could not be read') from None
    if not isinstance(value, dict):
        raise ValueError('private must say who may sign in')
    if 'key' in value:                                       # as it is kept: from another server, or from the live site to its test copy
        people = value.get('people')
        if set(value) - {'key', 'people', 'open', 'since', 'on'} or not re.fullmatch('[0-9a-f]{64}', str(value['key'])) or not isinstance(people, dict) or len(people) > PEOPLE_MOST \
                or not all(_name(k) == k and isinstance(v, str) and HASH.fullmatch(v) for k, v in people.items()):
            raise ValueError('The sign-in settings could not be read')
        return json.dumps({'key': value['key'], 'people': people, 'open': _opened(value.get('open') or []), 'since': int(value.get('since') or time.time()), 'on': value.get('on') is not False}, sort_keys=True)
    if set(value) - {'people', 'open'} or not isinstance(value.get('people'), list):
        raise ValueError('private must say who may sign in')
    had, people = _kept(before) or {}, {}
    if not 0 < len(value['people']) <= PEOPLE_MOST:
        raise ValueError(f'Add 1 to {PEOPLE_MOST} people who may sign in')
    for person in value['people']:
        if not isinstance(person, dict) or set(person) - {'name', 'password'}:
            raise ValueError('Each person has a name and a password')
        name, word = _name(person.get('name')), person.get('password')
        if any(simple(name) == simple(x) for x in people):
            raise ValueError(f'{name} is on the list twice')
        known = next((v for k, v in (had.get('people') or {}).items() if simple(k) == simple(name)), None)
        if word in (None, ''):
            if not known:
                raise ValueError(f'Give {name} a password')
            people[name] = known
        elif not isinstance(word, str) or not WORD_LEAST <= len(word) <= WORD_MOST:
            raise ValueError(f'A password has {WORD_LEAST} to {WORD_MOST} letters')
        else:
            people[name] = hashed(word)
    return json.dumps({'key': had.get('key') or secrets.token_hex(32), 'people': people, 'open': _opened(value['open']) if 'open' in value else had.get('open') or [],
                       'since': had.get('since') if had.get('on') else int(time.time()), 'on': True}, sort_keys=True)


def _kept(text):
    """What is in the column. Something unreadable there counts as private with nobody on the list: closed, never open."""
    if not text:
        return None
    try:
        value = json.loads(text)
        return {'key': str(value['key']), 'people': dict(value['people']), 'open': list(value['open']), 'since': value.get('since'), 'on': value.get('on') is not False}
    except (ValueError, KeyError, TypeError):
        return {'key': '00' * 32, 'people': {}, 'open': [], 'since': None, 'on': True}


def known(s):
    """The sign-in of a service that has one now, or None."""
    value = _kept(s.get('private'))
    return value if value and value['on'] else None


def _rows(a):
    """Read here and not with a.db.query, which answers a database that is busy with "no services": that must not open a site."""
    with contextlib.closing(sqlite3.connect(a.DB_FILE, timeout=30)) as connection:
        connection.row_factory = sqlite3.Row
        return [dict(r) for r in connection.execute('SELECT name, port, domain, tunnel, private FROM services')]


def _host(domain):
    return (domain or '').strip().lower()


@contextlib.contextmanager
def _state(a):
    """ATS's own notes: the gate's port, and the addresses that are about to come or have just gone. One process at a time."""
    import fcntl
    import ats_manage_runtime as runtime
    path = os.path.join(a.ATS_HOME, 'gate.json')
    os.makedirs(os.path.join(a.ATS_HOME, 'locks'), mode=0o700, exist_ok=True)
    with open(os.path.join(a.ATS_HOME, 'locks', 'gate.lock'), 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            with open(path) as stream:
                state = json.load(stream)
            state = {'port': state.get('port'), 'earlier': state.get('earlier') or [], 'extra': {k: v for k, v in state['extra'].items() if v['until'] > time.time()}}
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            state = {'port': None, 'earlier': [], 'extra': {}}
        before = json.dumps(state, sort_keys=True)
        yield state
        if json.dumps(state, sort_keys=True) != before or not os.path.exists(path):
            runtime.atomic(path, json.dumps(state, sort_keys=True))


def _extra(a, domain, port, private, seconds, coming):
    with _state(a) as state:
        state['extra'][_host(domain)] = {'port': int(port), 'key': private['key'], 'people': private['people'], 'open': private['open'], 'until': time.time() + seconds, 'coming': coming}


def expect(a, s):
    """A service is about to get this address and port, before its row says so. When it is private, the route may only lead to the gate."""
    private = known(s)
    if private and s.get('domain'):
        _extra(a, s['domain'], s['port'], private, 3600, True)
    elif s.get('domain') and os.path.exists(os.path.join(a.ATS_HOME, 'gate.json')):
        arrived(a, s['domain'])                              # nothing is left of a private site that had this address before


def arrived(a, domain):
    """The row says it now, or it did not come to that."""
    with _state(a) as state:
        if (state['extra'].get(_host(domain)) or {}).get('coming'):
            del state['extra'][_host(domain)]


def port(a):
    """The gate's port while there is a private site, for the "Back soon" page (ats_soon.py)."""
    if not os.path.exists(os.path.join(a.ATS_HOME, 'gate.json')) or not os.path.exists(a._unit_path(UNIT)):
        return None
    with _state(a) as state:
        return state['port']


def address(a):
    """Where the tunnel leads private sites."""
    with _state(a) as state:
        return f"http://localhost:{state['port']}" if state['port'] else None


def leads_here(a, target):
    here = address(a)
    return bool(here) and target in (here, here.replace('localhost', '127.0.0.1'))


def target(a, domain, port):
    """What a tunnel's rule for `domain` has to say when the site listens on `port`: the port, or for a private site the gate's whole address, once
    the gate is there and asks for a sign-in. Every route ATS writes comes past here, so none can lead around the sign-in by mistake."""
    if not isinstance(port, int):
        return port
    try:
        rows = _rows(a)
    except sqlite3.OperationalError as error:
        if 'no such' not in str(error):                      # no services yet, or a database from before this version: none is private
            raise
        return port
    private = next((known(s) for s in rows if known(s) and (_host(s['domain']) == _host(domain) or s['port'] == port)), None)
    if private:
        if not any(_host(s['domain']) == _host(domain) and known(s) for s in rows):
            _extra(a, domain, port, private, 600, True)      # the service is getting this name
    else:
        with _state(a) as state:
            if not (state['extra'].get(_host(domain)) or {}).get('coming'):
                return port
    return ready(a, _host(domain))


def right(a, s, found):
    """Whether a route leads where it has to for this service."""
    return leads_here(a, found) if known(s) else found in (f"http://localhost:{s['port']}", f"http://127.0.0.1:{s['port']}")


def _unit_text(port):
    return f"""[Unit]
Description=The sign-in in front of the private sites managed by ATS
After=network.target

[Service]
Type=simple
User={USER}
ExecStart=/usr/bin/python3 -sEB {_library()}/ats_gate.py {_folder()}/sites.json {port}
Restart=always
RestartSec=1
MemoryMax=512M
LimitNOFILE=65536
NoNewPrivileges=true
CapabilityBoundingSet=
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictNamespaces=true
RestrictSUIDSGID=true

[Install]
WantedBy=multi-user.target
"""


def _taken(port):
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(('127.0.0.1', port))
        except OSError:
            return True
    return False


def sync(a):
    """Keep the gate as this ATS version has it, and tell it the sites. Its port, or None when no site is private."""
    import ats_databases
    import ats_manage_runtime as runtime
    import pwd
    unit, rows = a._unit_path(UNIT), _rows(a)
    with _state(a) as state:
        sites = {k: {x: v[x] for x in ('port', 'key', 'people', 'open')} for k, v in state['extra'].items()}
        for s in rows:
            private = known(s)
            if private and s['domain']:
                sites[_host(s['domain'])] = {'port': int(s['port']), **{x: private[x] for x in ('key', 'people', 'open')}}
        if not sites:
            if os.path.exists(unit):
                a.run_root(['systemctl', 'disable', '--now', UNIT])
                os.unlink(unit)
                a.run_root(['systemctl', 'daemon-reload'])
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(os.path.join(_folder(), 'sites.json'))
            return None
        try:
            pwd.getpwnam(USER)
        except KeyError:
            a.run_root(['useradd', '--system', '--user-group', '--no-create-home', '--home-dir', '/nonexistent', '--shell', '/usr/sbin/nologin', USER])
        for folder in (_folder(), _library()):
            os.makedirs(folder, mode=0o755, exist_ok=True)

        def put(path, text, mode, group=None):
            try:
                with open(path) as stream:
                    if stream.read() == text:
                        return False
            except OSError:
                pass
            runtime.atomic(path, text, mode)
            if group:
                os.chown(path, -1, pwd.getpwnam(group).pw_gid)
            return True
        put(os.path.join(_folder(), 'sites.json'), json.dumps({'sites': sites}, sort_keys=True), 0o640, USER)
        running = a.check_systemd_active(UNIT)
        if not state['port'] or not running and _taken(state['port']):
            used = {s['port'] for s in rows}
            state['earlier'] = sorted({*state['earlier'], *([state['port']] if state['port'] else [])})       # tunnels still lead there: see _mine
            state['port'] = next((p for p in range(FIRST_PORT, FIRST_PORT + 200) if p not in used and not _taken(p)), None)
            if not state['port']:
                raise OSError('There is no free port for the sign-in')
            state['earlier'] = [p for p in state['earlier'] if p != state['port']]
        with open(__file__) as stream:
            changed = put(os.path.join(_library(), 'ats_gate.py'), stream.read(), 0o644)
        changed = ats_databases._write_unit(a, UNIT, _unit_text(state['port'])) or changed
        if changed:
            a.run_root(['systemctl', 'enable', UNIT])
        if changed or not running:
            a.run_root(['systemctl', 'restart', UNIT])
        return state['port']


def asks(port, host):
    """Whether the gate is there and asks for a sign-in at this address."""
    import http.client
    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
    try:
        connection.request('GET', PLACE + 'in', headers={'Host': host})
        reply = connection.getresponse()
        return reply.status == 401 and reply.headers.get(MARK) == '1'
    except (OSError, http.client.HTTPException):
        return False
    finally:
        connection.close()


def ready(a, host, wait=20):
    port, end = sync(a), time.monotonic() + wait
    while port:
        if asks(port, host):
            return f'http://localhost:{port}'
        if time.monotonic() > end:
            break
        time.sleep(.2)
    raise a.ServiceOpError(f'The sign-in for {host} did not start, so its address was not changed. The reason is in: journalctl -u {UNIT}', 'failed')


def _managers(a, s):
    """Every tunnel of this server that has a rule for this service's address: [(manager, where the rule leads)]."""
    import ats_tunnels
    own = ats_tunnels.for_service(a, s)
    found = [(own, own.route_for(s['domain']))]
    for t, service in ats_tunnels.routed_by(a, s['domain']):
        if os.path.realpath(t['config']) != os.path.realpath(own.config_path):
            found.append((ats_tunnels.manager(a, t['id']), service))
    return [(cf, service) for cf, service in found if service is not None]


def _mine(a, s, service):
    """A rule that ATS may change: it leads to the site or to the gate, and nowhere else."""
    import ats_global_setup
    with _state(a) as state:
        gates = [state['port'], *state['earlier']]
    return any(ats_global_setup.same_loopback_service(service, p) for p in (int(s['port']), *gates) if p)


def lead(a, s):
    """Make every rule for this service's address lead where it has to. True when one was changed."""
    changed = False
    for cf, service in _managers(a, s):
        if _mine(a, s, service) and not right(a, s, service):
            cf.add_route(s['domain'], int(s['port']), dns=False)
            changed = True
    return changed


def other_ways(a, s):
    """Other addresses of this server's tunnels that lead straight to a private site's port, and so past the sign-in."""
    import ats_global_setup
    import ats_tunnels
    listed = ats_tunnels.tunnels(a)
    files = {t['config'] for t in listed} or {a.CLOUDFLARE_CONFIG}
    return sorted({str(r.get('hostname') or 'every other address') for f in files for r in ats_tunnels.routes_of(f)
                   if ats_global_setup.same_loopback_service(r.get('service'), int(s['port']))} - {_host(s['domain'])})


async def worker(a):
    told, rest = None, {}
    while True:
        try:
            await asyncio.to_thread(sync, a)
            told = None
        except Exception as error:
            if str(error) != told:
                told = str(error)
                a.logger.warning(f'The sign-in of the private sites: {told[:300]}')
        try:
            await asyncio.to_thread(mend, a, rest)
        except Exception as error:
            a.logger.warning(f'The routes of the private sites were not checked: {str(error)[:300]}')
        await asyncio.sleep(5)


def mend(a, rest):
    """A tunnel file that somebody edited or restored must not leave a private site open, nor a site that is not private at the gate."""
    import ats_manage_runtime as runtime
    import ats_tunnels
    rows = _rows(a)
    if not address(a):
        return
    files = [t['config'] for t in ats_tunnels.tunnels(a)] or [a.CLOUDFLARE_CONFIG]
    mark = json.dumps([address(a), [(s['name'], s['domain'], s['port'], s['tunnel'], bool(known(s))) for s in rows], [(f, os.stat(f).st_mtime_ns if os.path.exists(f) else 0) for f in files]])
    if rest.get('') == mark:                                 # nothing changed since everything was right
        return
    fine = True
    for row in rows:
        if not row['domain']:
            continue
        if rest.get(row['name'], 0) > time.monotonic():
            fine = False
            continue
        if all(right(a, row, service) or not _mine(a, row, service) for _, service in _managers(a, row)):
            continue
        fine = False
        try:
            with runtime.global_lock(a), a.service_lock(row['name']):
                if lead(a, runtime.row(a, row['name'])):
                    a.logger.warning(f"The tunnel's route of {row['domain']} was corrected: the site is {'private' if known(row) else 'not private'}")
        except a.ServiceBusyError:                           # somebody is changing it right now
            pass
        except Exception as error:
            rest[row['name']] = time.monotonic() + 300       # each try can restart a tunnel
            a.logger.warning(f"The tunnel's route of {row['domain']} could not be corrected: {str(error)[:300]}")
    rest[''] = mark if fine else None


def get(a, args):
    import ats_manage_runtime as runtime
    if set(args) - {'name'}:
        raise a.ServiceOpError('Only the name of a service is needed', 'validation')
    s = runtime.row(a, args.get('name'))
    kept, on, problem = _kept(s.get('private')), known(s), None
    try:
        routes = _managers(a, s)
    except Exception:
        routes = []
    if on:
        with _state(a) as state:
            port = state['port']
        if not port or not asks(port, _host(s['domain'])):
            problem = 'The sign-in is not running, so nobody gets in. ATS starts it again by itself within a few seconds.'
        elif not routes:
            problem = "No tunnel of this server leads to this site's address, so ATS cannot say whether the sign-in is in front of it."
        elif not all(right(a, s, x) for _, x in routes):
            problem = "A tunnel of this server leads this site's address somewhere else, past the sign-in."
    return {'name': s['name'], 'domain': s['domain'], 'on': bool(on), 'people': sorted((kept or {}).get('people') or {}, key=simple), 'open': (kept or {}).get('open') or [],
            'since': on and on['since'], 'problem': problem, 'other_ways': other_ways(a, s) if on else [], 'can': bool(routes), 'sign_out': PLACE + 'out'}


def set_(a, args):
    import ats_balance
    import ats_copies
    import ats_manage_runtime as runtime
    if set(args) - {'name', 'on', 'people', 'open'} or not isinstance(args.get('on'), bool):
        raise a.ServiceOpError('on must be true or false', 'validation')
    name = a.validate_service_name(args.get('name', ''))
    with runtime.global_lock(a), a.service_lock(name):
        s = runtime.row(a, name)
        if not any(name in rec['names'] for rec in ats_copies.read(a).values()):      # a live copy follows within a minute, a load-balanced one does not
            ats_balance.guard(a, s.get('tunnel'), name, 'Its sign-in can be changed')
        before, was = s.get('private'), known(s)
        if args['on']:
            text = prepared({'people': args.get('people', [{'name': x} for x in (_kept(before) or {}).get('people') or {}]), **({'open': args['open']} if 'open' in args else {})}, before)
        else:
            text = json.dumps(dict(_kept(before), on=False), sort_keys=True) if before else None
        new = dict(s, private=text)
        routes = _managers(a, s)
        if args['on'] and not was:
            if not s['domain'] or not routes:
                raise a.ServiceOpError(f"No tunnel of this server leads to {s['domain'] or name}, so a sign-in could not be put in front of it. Correct its route first (Cloudflare tab).", 'conflict')
            if not all(_mine(a, s, x) for _, x in routes):
                raise a.ServiceOpError(f"The tunnel leads {s['domain']} somewhere else than to this service, so a sign-in could not be put in front of it. Correct its route first (Cloudflare tab).", 'conflict')
        if was and not args['on']:
            _extra(a, s['domain'], s['port'], was, 180, False)           # who still comes by the old way is let through as before

        def store(value):
            runtime.sql(a, 'UPDATE services SET private=?, updated_at=CURRENT_TIMESTAMP WHERE name=?', (value, name))
        store(text)
        try:
            if known(new):
                runtime.step(a, 'sign_in', lambda: ready(a, _host(s['domain'])))
            if bool(was) != args['on']:
                runtime.step(a, 'cloudflare', lambda: lead(a, new))
        except Exception:
            store(before)
            try:
                lead(a, s)
                sync(a)
            except Exception as error:
                runtime.log(a, f'The route could not be put back right now ({str(error)[:160]}). ATS tries again by itself.', 'warn')
            raise
        a.audit_log('PRIVATE_ON' if args['on'] else 'PRIVATE_OFF', name, {'people': len((known(new) or {}).get('people') or {}), 'open': (known(new) or {}).get('open') or []})
    return get(a, {'name': name})


def run(a, op, args):
    try:
        return {'private.get': get, 'private.set': set_}[op](a, args)
    except ValueError as error:
        raise a.ServiceOpError(str(error), 'validation') from None


if __name__ == '__main__':
    try:
        asyncio.run(serve(sys.argv[1], int(sys.argv[2])))
    except KeyboardInterrupt:
        pass
