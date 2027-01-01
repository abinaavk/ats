"""Receiving pushes on a primary Local that has not moved to a Monitor in Docker yet.

The Monitor receives every push now and sends each to its server. This module only keeps an older setup deploying until its ATS
joins such a Monitor (ats-monitor, docs/docker.md): the daemon starts it while this server's role is "local", and a new server can
no longer get that role. ats_routing.py goes with it. Once nobody runs a primary Local, both can be deleted.
"""
import asyncio
import os
import re
import secrets

import ats_cluster

PORT = 9999
MAX_BODY = 1024 * 1024
MAX_HEADERS = 100
READ_TIMEOUT = 10                        # seconds, for the whole request (line + headers + body)
BIND_RETRY = 15


def bind_address():
    """127.0.0.1 unless ATS_WEBHOOK_BIND overrides it."""
    return os.environ.get('ATS_WEBHOOK_BIND', '').strip() or '127.0.0.1'


def local(store=None):
    """This server's identity while it is still a primary Local, else None."""
    try:
        node = (store or ats_cluster.Store()).node()
    except Exception:
        return None
    return node if node and node['role'] == 'local' else None


# ── a service's address and secret, shown by the old Monitor ────────────────
def info(a, name):
    """{"url", "secret"} to enter at the Git host, or {} on a server that has joined a Monitor (which keeps them)."""
    node = local()
    row = a.db.query('SELECT webhook_secret FROM services WHERE name=?', (name,), fetch_one=True) if node else None
    return {'url': f"https://{node['webhook']}/webhook/{name}", 'secret': row['webhook_secret'] or ''} if row else {}


def rotate_secret(a, name):
    """Replace the service's webhook secret with a fresh random one and return it."""
    if not a.db.query('SELECT 1 FROM services WHERE name=?', (name,), fetch_one=True):
        raise ValueError(f"Service '{name}' not found")
    store = ats_cluster.Store()
    node = local(store)
    if not node:
        raise ValueError('The Monitor keeps the secret of this webhook; change it there')
    fresh = secrets.token_hex(32)
    # Deliveries are verified against the MAPPING's secret in the cluster registry, not the service's own copy. Change it first (and let a
    # failure stop the rotation), otherwise GitHub, updated with the new secret, would be rejected with 401 until the mapping was fixed by hand.
    store.set_mapping_secret(node['id'], name, fresh)
    a.db.query('UPDATE services SET webhook_secret=?, updated_at=CURRENT_TIMESTAMP WHERE name=?', (fresh, name))
    a.audit_log('WEBHOOK_SECRET_ROTATED', name)
    return fresh


# ── the listener ────────────────────────────────────────────────────────────
REASONS = {
    200: "OK", 202: "Accepted", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden",
    404: "Not Found", 405: "Method Not Allowed", 408: "Request Timeout", 411: "Length Required",
    413: "Payload Too Large", 431: "Request Header Fields Too Large", 500: "Internal Server Error",
}


class BadRequest(Exception):
    """Malformed/oversized request: carries the HTTP status to answer with."""

    def __init__(self, status: int, detail: str = ""):
        super().__init__(detail or REASONS.get(status, ""))
        self.status = status


async def reply(writer, status: int, body: str = "") -> None:
    """Write a minimal HTTP/1.1 response and close-delimit it. Bodies never carry detail on 4xx."""
    reason = REASONS.get(status, "")
    payload = (body or reason).encode()
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        "Content-Type: text/plain\r\n"
        f"Content-Length: {len(payload)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode()
    writer.write(head + payload)
    await writer.drain()


SINGLE_HEADERS = frozenset({'content-length', 'transfer-encoding', 'content-type', 'host', 'x-hub-signature-256', 'x-github-event', 'x-github-delivery'})


async def read_request(reader) -> tuple:
    """Read request line, headers and (size-limited) body. Raises BadRequest."""
    try:
        request_line = (await reader.readline()).decode("latin-1").strip()
    except (ValueError, asyncio.LimitOverrunError):
        raise BadRequest(431)
    parts = request_line.split(" ")
    if len(parts) != 3 or not parts[2].startswith("HTTP/"):
        raise BadRequest(400)
    method, target = parts[0].upper(), parts[1]

    headers: dict = {}
    while True:
        try:
            line = (await reader.readline()).decode("latin-1").strip()
        except (ValueError, asyncio.LimitOverrunError):
            raise BadRequest(431)
        if not line:
            break                                        # blank line = end of headers
        if len(headers) >= MAX_HEADERS:
            raise BadRequest(431)
        if ":" in line:
            key, _, val = line.partition(":")
            key = key.strip().lower()
            if key in headers:
                if key in SINGLE_HEADERS:
                    raise BadRequest(400, f"duplicate {key}")     # ambiguity here would be a request-smuggling or signature trick
                continue                                                  # a harmless header repeated by a proxy: the first one wins
            headers[key] = val.strip()

    if "transfer-encoding" in headers:
        raise BadRequest(411)
    raw_len = headers.get("content-length", "0")
    if not re.fullmatch(r"[0-9]{1,12}", raw_len):        # integer, >= 0 (no sign, no spaces)
        raise BadRequest(400, "bad content-length")
    content_length = int(raw_len)
    if content_length > MAX_BODY:
        raise BadRequest(413)

    body = b""
    if content_length:
        try:
            body = await reader.readexactly(content_length)
        except asyncio.IncompleteReadError:
            raise BadRequest(400, "truncated body")
    return method, target, headers, body


def handler(a):
    async def handle(reader, writer):
        """One delivery: read it within limits, then ats_routing checks the signature against its mapping, records it and runs it."""
        try:
            try:
                method, target, headers, body = await asyncio.wait_for(read_request(reader), timeout=READ_TIMEOUT)
            except asyncio.TimeoutError:
                a.logger.warning('Webhook: timed out reading request')
                await reply(writer, 408)
                return
            except BadRequest as e:
                a.logger.warning(f'Webhook: rejected malformed request ({e.status})')
                await reply(writer, e.status)
                return
            if method != 'POST':
                await reply(writer, 405)
                return
            import ats_routing
            await reply(writer, *await ats_routing.receive(a, target, headers, body))
        except ConnectionError:
            pass                                  # client went away mid-reply
        except Exception as e:
            a.logger.error(f'Webhook error: {a.sanitize_for_log(e, 300)}')
            try:
                await reply(writer, 500)
            except Exception:
                pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
    return handle


async def start(a, bind=None, port=PORT):
    """Listen until the daemon ends. A port in use is tried again: it is usually an older ATS that is still stopping."""
    if not local():
        raise ValueError('Only a primary Local receives pushes itself; on any other server the Monitor does')
    bind = bind or bind_address()
    failures = 0
    while True:
        try:
            server = await asyncio.start_server(handler(a), bind, port)
        except OSError as e:
            failures += 1
            if failures == 1:
                a.print_status(f'Webhook listener cannot use {bind}:{port}: {e.strerror or e}. Trying again every {BIND_RETRY} seconds.', 'error')
                await asyncio.to_thread(_alert, a, f'Webhooks are not received: port {port} is in use or not available ({e.strerror or e})', True)
            a.logger.error(f'Webhook listener cannot use {bind}:{port} (attempt {failures}): {e}')
            await asyncio.sleep(BIND_RETRY)
            continue
        await asyncio.to_thread(_alert, a, '', False)           # the database may be busy; the pushes that arrive now are not kept waiting for it
        a.logger.info(f'Webhook listener active on {bind}:{port}')
        if bind not in ('127.0.0.1', '::1', 'localhost'):
            a.logger.warning(f'Webhook listener is bound to {bind}, not loopback; deliveries are still checked by their signature')
        async with server:
            await server.serve_forever()


def _alert(a, message, active):
    try:
        import ats_operations
        ats_operations.init(a)
        ats_operations.alert(a, 'host:webhook', 'SYSTEM', 'webhook', message, active)
    except Exception as e:
        a.logger.debug(f'Webhook alert not recorded: {e}')
