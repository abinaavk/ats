"""Outbound connection from this ATS to its Monitor (global-only mode).

Instead of the Monitor reaching every server through a public `/v1/request` tunnel route, this ATS keeps an HTTPS
long-poll open to the Monitor it joined, and the Monitor hands its requests down that connection. Nothing about the
security of a request changes: each one is signed by the Monitor with this server's key exactly as an inbound request is,
and goes through the same `ats_cluster.authenticate` (time window, one-use nonce, constant-time HMAC) and the same
`ats_remote.dispatch`. The poll itself is signed with the same key, so the Monitor knows which server is asking and can
trust the results it carries.

Joining:   sudo python3 app.py server join --monitor https://monitor.example.com --code ABCD-EFGH-JKLM
The code is made in the Monitor (Settings → Servers → Add a server) and works once. This server keeps its own identity and
key; the key travels to the Monitor once, over verified HTTPS, inside the join request the code authorizes.

The Monitor this server joined (address, ID and name) is stored in the private registry. Requests and replies naming any
other Monitor are refused, so a server always knows which Monitor controls it.
"""
import http.client
import json
import logging
import os
import re
import socket
import ssl
import threading
import time
from urllib.parse import urlsplit

import ats_cluster as cluster

log = logging.getLogger('ats.agent')

PROTOCOL = 2      # 2: a request that changes this server's key (rotate, revoke) is answered with the key it came in with
JOIN_PATH = '/agent/v1/join'
POLL_PATH = '/agent/v1/poll'
AI_PATH = '/agent/v1/ai'
MOVE_PATH = '/agent/v1/move'
AI_SECONDS = 50 * 60            # as long as the Monitor lets a target take (its own Ask, then a deploy)
HOLD = 25                    # seconds the Monitor may hold a poll open when it has nothing to send
WORKERS = threading.BoundedSemaphore(8)
KV_KEY = 'monitor'
_ID = re.compile(r'^[0-9a-f]{32}$')


class AgentError(ValueError):
    """A failure whose message is written here and safe to show an operator."""


def knows_jobs():
    """Does this server take changes as jobs with an id that never runs twice (docs/jobs.md in ats-monitor)? That is the adapter's work: a
    separate, older copy of it (ATS_MONITOR_ADAPTER) does not, and a Monitor that thought it did would send a request twice."""
    import ats_adapter
    from pathlib import Path
    adapter = ats_adapter.path()
    return bool(adapter) and (Path(adapter).parent / 'job_run.py').is_file()


def monitor_origin(value):
    """The Monitor's HTTPS origin. Plain http is accepted only for a loopback address when ATS_AGENT_ALLOW_HTTP=1 (tests)."""
    if not isinstance(value, str):
        raise AgentError('Monitor address required, for example https://monitor.example.com')
    text = value.strip().rstrip('/')
    u = urlsplit(text)
    if u.scheme == 'http' and os.environ.get('ATS_AGENT_ALLOW_HTTP') == '1' and u.hostname in ('127.0.0.1', 'localhost', '::1'):
        return f'http://{u.hostname}:{u.port or 80}'
    try:
        return cluster.domain(text)
    except ValueError as exc:
        raise AgentError(f'Monitor address: {exc}') from None


def monitor(store):
    """The Monitor this server joined: {'url', 'id', 'name', 'joined'} or None."""
    value = store.kv_get(KV_KEY)
    return value if isinstance(value, dict) and value.get('url') and _ID.fullmatch(str(value.get('id', ''))) else None


def _connection(origin, timeout):
    u = urlsplit(origin)
    if u.scheme == 'http':
        return http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout)
    return http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout, context=ssl.create_default_context())


def _post(origin, path, body, headers, timeout):
    """One POST to the Monitor; every failure is explained in words an operator can act on. Redirects are never followed."""
    host = urlsplit(origin).hostname
    conn = _connection(origin, timeout)
    try:
        try:
            conn.request('POST', path, body, dict(headers, **{'Content-Type': 'application/json', 'Accept': 'application/json',
                                                             'User-Agent': cluster.USER_AGENT}))
            r = conn.getresponse()
            data = r.read(cluster.MAX_OUTPUT + 1)
        except ssl.SSLCertVerificationError as exc:
            raise AgentError(f'The HTTPS certificate of {host} could not be verified ({exc.verify_message}); certificate checks are never turned off.') from None
        except ssl.SSLError:
            raise AgentError(f'TLS handshake with {host} failed.') from None
        except socket.gaierror:
            raise AgentError(f'Cannot resolve {host}. Check the Monitor address and this server\'s DNS.') from None
        except (socket.timeout, TimeoutError):
            raise AgentError(f'Timed out waiting for {host}.') from None
        except OSError as exc:
            raise AgentError(f'Network error contacting {host}: {exc.strerror or type(exc).__name__}') from None
        except (http.client.HTTPException, UnicodeError):
            raise AgentError(f'{host} returned an incomplete response.') from None
        if len(data) > cluster.MAX_OUTPUT:
            raise AgentError(f'{host} returned an oversized response.')
        try:
            value = json.loads(data) if data else {}
        except ValueError:
            value = {}
        return r.status, value if isinstance(value, dict) else {}
    finally:
        conn.close()


def ai_request(store, op, args, server=None, who='', *, on_wait=None, deadline=AI_SECONDS):
    """Send an AI session's request through the Monitor (ATS → Monitor → target ATS) and return its result event.
    `server` names the target (its name or ID); None means this server. on_wait(message) is told while it waits."""
    node, target = store.node(), monitor(store)
    if not node or node['role'] != 'global' or not target:
        raise AgentError('This server has not joined a Monitor')
    payload = {'kind': 'ai', 'op': op, 'args': args, 'target': server, 'who': who}
    end = time.monotonic() + deadline
    waited = 0
    while True:
        body = json.dumps(payload, separators=(',', ':')).encode()
        headers = cluster.signed_headers(node['secret'], node['id'], body, path=AI_PATH)
        headers['X-ATS-Monitor'] = target['id']
        status, reply = _post(target['url'], AI_PATH, body, headers, timeout=60)
        if status == 401:
            raise AgentError('The Monitor rejected this server\'s key')
        if status == 404 and payload['kind'] == 'ai':
            raise AgentError('The Monitor does not take AI requests yet (update it)')
        if status != 200 or reply.get('ok') is not True or reply.get('monitor_id') != target['id']:
            raise AgentError(f'The Monitor answered HTTP {status} instead of a signed reply.')
        if reply.get('state') in ('done', 'failed', 'refused') and isinstance(reply.get('result'), dict):
            return reply['result']
        if time.monotonic() >= end:
            return {'t': 'result', 'ok': False, 'code': 'failed', 'error': 'The request is still running on the other server; '
                    'check Monitor → Settings → AI access for its result.'}
        waited += 1
        if on_wait and waited % 4 == 1:
            on_wait(f"Still working on {server or 'this server'}…")
        payload = {'kind': 'ai.result', 'id': reply.get('id')}


class Refused(Exception):
    """The other server answered, and the answer is no."""
    def __init__(self, message, code='failed'):
        super().__init__(message)
        self.code = code


def move_request(store, ident, what, args, timeout=150, wait=None):
    """One question to the server a service is being moved away from (ats_move.py), through the Monitor, which passes on only what
    belongs to that move. AgentError: no answer, ask again. Refused: the other server said no."""
    node, target = store.node(), monitor(store)
    if not node or not target:                       # asking again changes nothing
        raise Refused('This server has no connection of its own to the Monitor. Run "server join --monitor https://..." on it and restart its ATS', 'unsupported')
    body = json.dumps({'kind': 'move', 'id': ident, 'what': what, 'args': args, 'timeout': timeout}, separators=(',', ':')).encode()
    headers = cluster.signed_headers(node['secret'], node['id'], body, path=MOVE_PATH)
    headers['X-ATS-Monitor'] = target['id']
    status, reply = _post(target['url'], MOVE_PATH, body, headers, timeout=wait or timeout + 15)
    if status == 404 and reply.get('monitor_id') != target['id']:
        raise Refused('The Monitor cannot move services yet. Update it first.', 'unsupported')
    if reply.get('monitor_id') != target['id']:
        raise AgentError(f'The Monitor answered HTTP {status} instead of a signed reply.')
    if status != 200 or reply.get('ok') is not True:
        raise Refused(str(reply.get('error') or f'The Monitor refused (HTTP {status})')[:300], 'conflict')
    result = reply.get('result')
    if not isinstance(result, dict) or result.get('unreachable'):
        raise AgentError('The old server does not answer the Monitor right now')
    if result.get('ok') is not True:
        raise Refused(str(result.get('error') or 'The old server refused')[:900], result.get('code') or 'failed')
    return result.get('data')


def ask(store, path, question, timeout=60):
    """One signed question to the Monitor itself: its answer. AgentError: no answer, ask again. Refused: the Monitor said no."""
    node, target = store.node(), monitor(store)
    if not node or not target:
        raise Refused('This server has not joined a Monitor', 'unsupported')
    body = json.dumps(question, separators=(',', ':')).encode()
    headers = cluster.signed_headers(node['secret'], node['id'], body, path=path)
    headers['X-ATS-Monitor'] = target['id']
    status, reply = _post(target['url'], path, body, headers, timeout)
    if reply.get('monitor_id') != target['id']:
        if status == 404:
            raise Refused('The Monitor cannot do this yet. Update it first.', 'unsupported')
        raise AgentError(f'The Monitor answered HTTP {status} instead of a signed reply.')
    if status != 200 or reply.get('ok') is not True:
        raise Refused(str(reply.get('error') or f'The Monitor refused (HTTP {status})')[:300], 'conflict')
    return reply


def join(store, origin, code=None, *, name=None, timeout=15):
    """Pair this server with a Monitor using a one-time code made in that Monitor.

    This server becomes (or stays) a Global with its existing identity and key; no inbound address is needed."""
    origin = monitor_origin(origin)
    node = store.node()
    if node and node['role'] == 'local':
        raise AgentError('This ATS is still a primary Local. Move its Monitor into Docker first (docs/docker.md in ats-monitor); its last step joins this server.')
    if code is None and (not node or node['role'] != 'global'):
        raise AgentError('Only a configured Global the Monitor already knows can join without a code; pass --code')
    if not node:
        label = name or socket.gethostname().split('.')[0][:64] or 'server'
        label = re.sub(r'[^A-Za-z0-9 ._-]', '-', label).lstrip(' ._-') or 'server'
        node = store.configure_outbound(label)
    elif name and name != node['name']:
        cluster.name(name)
        with store.db() as db:
            db.execute('UPDATE node SET name=?', (name,))
        node = store.node()
    if code is None:
        # A server the Monitor already knows (paired the old way, or copied by its "migrate" command) switches to the
        # outbound connection by signing the join with its current key instead of presenting a code. The key is not sent.
        body = json.dumps({'kind': 'join', 'protocol': PROTOCOL, 'id': node['id'], 'name': node['name']}, separators=(',', ':')).encode()
        headers = cluster.signed_headers(node['secret'], node['id'], body, path=JOIN_PATH)
    elif not isinstance(code, str) or not 4 <= len(code) <= 64:
        raise AgentError('A one-time join code from the Monitor is required')
    else:
        body = json.dumps({'kind': 'join', 'code': code, 'protocol': PROTOCOL, 'id': node['id'], 'name': node['name'],
                           'secret': node['secret'], 'domain': node.get('domain')}, separators=(',', ':')).encode()
        headers = {}
    status, reply = _post(origin, JOIN_PATH, body, headers, timeout)
    if status == 403:
        if code is None:
            raise AgentError('The Monitor does not know this server\'s key. Make a join code in the Monitor and pass it with --code.')
        raise AgentError('The Monitor did not accept the code: it is wrong, already used or expired. Make a new one in the Monitor.')
    if status == 409:
        raise AgentError(reply.get('error') if isinstance(reply.get('error'), str) else 'The Monitor already has a server with this name.')
    if status == 429:
        raise AgentError('Too many join attempts. Wait a minute and try again.')
    if status == 404:
        raise AgentError(f'{urlsplit(origin).hostname} is not an ATS Monitor that accepts servers (no join address). Update the Monitor.')
    info = reply.get('monitor') if isinstance(reply.get('monitor'), dict) else {}
    if status != 200 or reply.get('ok') is not True or not _ID.fullmatch(str(info.get('id', ''))):
        raise AgentError(f'The Monitor refused to join (HTTP {status}).')
    saved = {'url': origin, 'id': info['id'], 'name': str(info.get('name') or 'Monitor')[:64], 'joined': int(time.time())}
    store.kv_set(KV_KEY, saved)
    return saved


def leave(store):
    """Forget the Monitor. The key stays; joining again needs a new code."""
    store.kv_set(KV_KEY, None)


class Agent:
    """The long-poll loop. One thread holds a poll open; each received request runs in its own thread and posts its
    reply straight back (a poll that does not wait), so a slow deploy never delays a terminal keystroke."""

    def __init__(self, store, dispatch=None, hold=HOLD):
        self.store = store
        self.hold = hold
        if dispatch is None:
            import ats_remote
            dispatch = ats_remote.dispatch
        self.dispatch = dispatch
        self.stop = threading.Event()
        self.answering = threading.local()      # the key of the request this thread is working on
        self.last_ok = None
        self.last_error = None

    def _poll(self, results, wait, secret=None):
        """One signed poll. `secret` is the key the answered request came in with: after "rotate" or "revoke" the Monitor still has
        that one until it reads the answer, so an answer signed with the new key would be refused and never arrive."""
        node = self.store.node()
        target = monitor(self.store)
        if not node or node['role'] != 'global' or not target:
            raise AgentError('This server has not joined a Monitor')
        body = json.dumps({'protocol': PROTOCOL, 'jobs': knows_jobs(), 'results': results, 'wait': wait, 'address': node.get('domain')}, separators=(',', ':')).encode()
        # The key before the last change is tried too while it is valid (KEY_GRACE): the Monitor may not have saved the new one yet.
        for key in dict.fromkeys(k for k in (secret, node['secret'], self.store.previous_key()) if k):
            headers = cluster.signed_headers(key, node['id'], body, path=POLL_PATH)
            headers['X-ATS-Monitor'] = target['id']
            status, reply = _post(target['url'], POLL_PATH, body, headers, timeout=(self.hold + 20) if wait else 30)
            if status != 401:
                break
        if status == 401:
            raise AgentError('The Monitor rejected this server\'s key. It may have been disconnected or removed there; if it was removed, join again with a new code.')
        if status == 409:
            raise AgentError('The address answered for a different Monitor than the one this server joined.')
        if status != 200 or reply.get('ok') is not True or reply.get('monitor_id') != target['id']:
            raise AgentError(f'The Monitor answered HTTP {status} instead of a signed reply.')
        self.last_ok, self.last_error = time.time(), None
        requests = reply.get('requests')
        return requests if isinstance(requests, list) else []

    def handle(self, item):
        """Authenticate one request exactly as the inbound listener does, run it, and return its reply record."""
        rid = item.get('id') if isinstance(item, dict) else None
        if not isinstance(rid, str) or not re.fullmatch(r'[0-9a-f]{32}', rid):
            return None
        body, headers = item.get('body'), item.get('headers')
        if not isinstance(body, str) or not isinstance(headers, dict) or len(body) > cluster.MAX_BODY:
            return {'id': rid, 'status': 400, 'reply': {'ok': False}}
        raw = body.encode()
        try:
            authenticated = cluster.authenticate(self.store, 'POST', '/v1/request', raw, {str(k): str(v) for k, v in headers.items()})
        except ValueError:
            return {'id': rid, 'status': 401, 'reply': {'ok': False, 'error': 'unauthorized', 'server_time': int(time.time())}}
        self.answering.secret = authenticated['secret']
        import ats_remote
        try:
            data = self.dispatch(self.store, json.loads(raw), authenticated)
            reply = {'ok': True, 'server_id': self.store.node()['id'], 'data': data}
            return {'id': rid, 'status': 200, 'reply': reply}
        except ats_remote.PublicError as exc:
            return {'id': rid, 'status': ats_remote.FAILED, 'reply': {'ok': False, 'error': str(exc)}}
        except (ValueError, OSError) as exc:
            log.info('Request from the Monitor failed: %s', type(exc).__name__)
            return {'id': rid, 'status': ats_remote.FAILED, 'reply': {'ok': False, 'error': 'Global operation failed'}}
        except Exception:
            log.exception('Request from the Monitor failed')
            return {'id': rid, 'status': ats_remote.FAILED,
                    'reply': {'ok': False, 'error': 'Global operation failed unexpectedly; see the ATS journal on this server'}}

    def _run(self, item):
        try:
            result = self.handle(item)
            if result is None:
                return
            if len(json.dumps(result)) > cluster.MAX_OUTPUT:
                result = {'id': result['id'], 'status': 502, 'reply': {'ok': False, 'error': 'Response too large'}}
            for attempt in range(3):
                try:
                    self.spawn(self._poll([result], False, getattr(self.answering, 'secret', None)))
                    return
                except AgentError as exc:
                    self.last_error = str(exc)
                    time.sleep(1 + attempt)
        finally:
            WORKERS.release()

    def spawn(self, items):
        for item in items:
            if not WORKERS.acquire(timeout=30):
                log.warning('Too many requests from the Monitor at once; one was dropped')
                continue
            threading.Thread(target=self._run, args=(item,), daemon=True, name='ats-agent-request').start()

    def run(self):
        # At most 15 seconds between tries: a restart of the Monitor's tunnel takes a few seconds, and a longer wait after it
        # only keeps the server cut off.
        delay = 1
        while not self.stop.is_set():
            try:
                self.spawn(self._poll([], True))
                delay = 1
            except AgentError as exc:
                if self.last_error != str(exc):
                    log.warning('Monitor connection: %s', exc)
                self.last_error = str(exc)
                self.stop.wait(delay)
                delay = min(delay * 2, 15)
            except Exception:
                log.exception('Monitor connection failed')
                self.stop.wait(delay)
                delay = min(delay * 2, 15)


def start(store):
    """Run the agent in a background thread when this server has joined a Monitor. Returns the Agent or None."""
    if not monitor(store):
        return None
    agent = Agent(store)
    threading.Thread(target=agent.run, daemon=True, name='ats-agent').start()
    return agent
