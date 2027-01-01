"""Global management listener. Bind loopback behind an operator-managed TLS proxy."""
import json
import logging
import os
from pathlib import Path
import re
import subprocess
import sys
import socket
import secrets
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ats_adapter
import ats_cluster as cluster

log = logging.getLogger("ats.remote")

SLOTS = threading.BoundedSemaphore(8)
MISSING_MODULE = re.compile(r"No module named '([A-Za-z0-9_.]+)'")


LOG_APP = None     # the daemon sets this to ATS itself so requests from the Monitor are written to the log (ats_oplog.py)
LOGGED = {'update', 'rotate', 'revoke', 'ai.start', 'ai.stop', 'ai.send', 'ai.adopt', 'term.open', 'term.close', 'term.allow', 'term.forbid', 'backup.put', 'backup.get'}
OPS_DB = None      # the daemon sets this to ATS's own database so `status` can report collector alerts


class PublicError(ValueError):
    """A failure whose message is written here and safe to return to the signed caller."""


def adapter_failure(stderr_text):
    """Explain an adapter exit without relaying its stderr (which could hold secrets)."""
    match = MISSING_MODULE.search(stderr_text or '')
    if match:
        return PublicError(f"Monitor adapter cannot start: Python module '{match.group(1)}' is missing for the ATS "
                           f"interpreter {sys.executable}. Install the Monitor requirements for that interpreter "
                           "and retry; run \"server doctor\" on the Global for the full check.")
    return PublicError('Monitor adapter failed; run "server doctor" on the Global and inspect its journal.')


def execute(argv, value, timeout=60, env=None):
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=out, stderr=err, env=env)
        deadline = time.monotonic()+timeout
        first = True
        try:
            while True:
                try:
                    process.communicate(json.dumps(value).encode() if first else None, timeout=0.1)
                    break
                except subprocess.TimeoutExpired:
                    first = False
                    if time.monotonic() >= deadline or os.fstat(out.fileno()).st_size > cluster.MAX_OUTPUT or os.fstat(err.fileno()).st_size > cluster.MAX_OUTPUT:
                        raise PublicError('Operation exceeded time or output limit; inspect the originating server before retrying')
        except Exception:
            process.kill(); process.wait()
            raise
        out.seek(0)
        data = out.read(cluster.MAX_OUTPUT+1)
        if len(data) > cluster.MAX_OUTPUT:
            raise PublicError('Operation output exceeded limit')
        # stderr may contain credentials; only a recognised module name is relayed.
        if process.returncode:
            err.seek(max(0, os.fstat(err.fileno()).st_size - 8192))
            raise adapter_failure(err.read(8192).decode('utf-8', 'replace'))
        return json.loads(data)


def dispatch(store, data, authenticated=None):
    """Run one signed request. Those that do something are written to the log here; 'http' and 'ai.op' run an operation of
    their own, which is written with the person, key or AI session the Monitor names."""
    if LOG_APP is None or not isinstance(data, dict) or data.get('kind') not in LOGGED:
        return _dispatch(store, data, authenticated)
    import ats_oplog
    args = {key: data.get(key) for key in ('tool', 'targets', 'name') if data.get(key)}
    if data['kind'].startswith('term.') and isinstance(data.get('account'), dict):
        args['name'] = str(data['account'].get('name') or '')[:80]
    if data.get('target') == 'limited':
        args['kind'] = 'limited'
    with ats_oplog.operation(LOG_APP, 'monitor.' + data['kind'], 'SYSTEM', args,
                             ats_oplog.actor(data.get('actor'), {'kind': 'system', 'name': 'Monitor', 'via': 'monitor'})):
        return _dispatch(store, data, authenticated)


def _dispatch(store, data, authenticated=None):
    if not isinstance(data, dict):
        raise ValueError('JSON object required')
    kind = data.get('kind')
    if kind == 'health':
        import ats_terminal
        terminal, reason = ats_terminal.available()
        import ats_agent
        joined = ats_agent.monitor(store)
        import ats_limited_shell
        cannot = ats_limited_shell.problem()
        return {'server_id': store.node()['id'], 'role': 'global', 'terminal': terminal, 'terminal_reason': reason,
                'limited_terminal': not cannot, 'limited_reason': cannot,
                'management_ready': ats_adapter.path() is not None, 'ai_sessions': True, 'ai_launch': True,
                'agent_protocol': ats_agent.PROTOCOL, 'monitor': {'id': joined['id'], 'name': joined['name']} if joined else None}
    if kind == 'revoke':
        with store.db() as db:
            current = authenticated or store.node()
            if db.execute('UPDATE node SET secret=? WHERE id=? AND secret=?',
                          (secrets.token_hex(32), current['id'], current['secret'])).rowcount != 1:
                raise ValueError('Credential changed before revocation; authenticate again')
            store.clear_previous_key(db)
        # The exported pairing file must carry the replacement key, never the revoked one.
        try:
            import ats_server_cli
            ats_server_cli.save_pairing(store)
        except Exception:
            pass
        return {'revoked': True}
    if kind in ('backup.put', 'backup.list', 'backup.get'):
        import ats_registry_backup as offsite
        try:
            if kind == 'backup.put':
                return offsite.receive(store, data)
            if kind == 'backup.list':
                return {'backups': offsite.list_offsite(store)}
            return offsite.read_part(store, data.get('name'), data.get('index'))
        except ValueError as exc:
            raise PublicError(str(exc)) from None
    if kind == 'rotate':
        fresh = store.rotate_own_secret(authenticated or store.node())
        try:
            import ats_server_cli
            ats_server_cli.save_pairing(store)
        except Exception:
            pass
        return {'secret': fresh, 'grace_seconds': cluster.KEY_GRACE}
    if kind == 'http':
        adapter = ats_adapter.path()
        if not adapter:
            raise PublicError('Monitor host adapter is missing on this server; update ATS on it')
        return execute([sys.executable, adapter], data, env=ats_adapter.environment(store, adapter))
    if kind in ('ai.start', 'ai.stop', 'ai.send', 'ai.adopt'):
        import ats_ai_launch
        try:
            asked = data.get('actor') if isinstance(data.get('actor'), dict) else {}
            by = str(asked.get('name') or '')[:80] or None
            if kind == 'ai.start':
                return ats_ai_launch.start(data.get('tool'), data.get('cwd'), data.get('resume'), data.get('rows', 40), data.get('cols', 120), by)
            if kind == 'ai.send':
                return ats_ai_launch.send(data.get('name'), data.get('text'))
            if kind == 'ai.adopt':
                return ats_ai_launch.adopt(data.get('pid'), data.get('resume'), data.get('cwd'), data.get('tool'), data.get('rows', 40), data.get('cols', 120), by)
            return ats_ai_launch.stop(data.get('name'))
        except ats_ai_launch.LaunchError as exc:
            raise PublicError(str(exc)[:300]) from None
    if kind == 'ai.op':
        # An AI request the Monitor passed on after checking its rules for the two servers. This server's own AI access
        # rules (Allow / Ask / Off) still apply here.
        import ats_ai_access
        source = data.get('source') if isinstance(data.get('source'), dict) else {}
        return {'result': ats_ai_access.run_remote(data.get('op'), data.get('args'), str(data.get('who') or '')[:64],
                                                   str(source.get('name') or '')[:64])}
    if kind == 'ai.access':
        # The owner reads and changes this server's own AI rules, and answers its waiting requests, from the Monitor.
        import ats_ai_access
        try:
            return ats_ai_access.manage(store, data)
        except ValueError as exc:
            raise PublicError(str(exc)[:300]) from None
    if kind in ('ai.sessions', 'ai.session'):
        # Claude Code, Codex and Antigravity (agy) sessions on this server, for the Monitor's AI Sessions tab: summaries, or one session's
        # latest messages as masked, clipped text. Read-only; ATS's own reader, so no Monitor companion is needed.
        import ats_ai_sessions
        try:
            if kind == 'ai.sessions':
                limit = data.get('limit', ats_ai_sessions.DEFAULT_LIMIT)
                if not isinstance(limit, int) or isinstance(limit, bool):
                    raise ValueError('limit must be a whole number')
                return ats_ai_sessions.collect(limit)
            found = ats_ai_sessions.session(data.get('tool'), data.get('id'))
            return found if found is not None else {'missing': True}
        except ValueError as exc:
            raise PublicError(str(exc)[:200]) from None
    if kind == 'status':
        import ats_status
        return ats_status.collect(ats_adapter.separate(), ops_db=OPS_DB)
    if kind == 'update':
        import ats_update
        if not isinstance(data.get('restart', True), bool):
            raise PublicError('restart must be true or false')
        if not isinstance(data.get('back', False), bool):
            raise PublicError('back must be true or false')
        try:
            return ats_update.update(data.get('targets', 'both'), restart=data.get('restart', True), **({'back': True} if data.get('back') else {}))
        except ats_update.UpdateError as exc:
            raise PublicError(str(exc)) from None
    if isinstance(kind, str) and kind.startswith('term.'):
        import ats_terminal
        try:
            return ats_terminal.handle(kind, data, store)
        except ats_terminal.TerminalError as exc:
            raise PublicError(str(exc)) from None
    raise PublicError('Unsupported request: update ATS on this server')


FAILED = 422  # a signed request that reached this Global and failed here; the body carries the reason


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def setup(self):
        super().setup()
        self.connection.settimeout(10)
        self.read_deadline = threading.Timer(10, self.expire_read)
        self.read_deadline.daemon = True
        self.read_deadline.start()

    def expire_read(self):
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def finish(self):
        self.read_deadline.cancel()
        super().finish()

    def log_message(self, *_):
        pass  # Do not log request payloads, credentials or URLs.

    def unauthorized(self):
        # The time is not secret and lets the caller tell clock skew from a wrong key.
        return self.reply(401, {'ok': False, 'error': 'unauthorized', 'server_time': int(time.time())})

    def pairing(self, body):
        try:
            data = json.loads(body)
        except ValueError:
            return self.unauthorized()
        if not isinstance(data, dict) or data.get('kind') != 'pair' or not isinstance(data.get('code'), str) or len(data['code']) > 64:
            return self.unauthorized()
        try:
            bundle = self.server.store.redeem_pair_code(data['code'])
        except cluster.RateLimited:
            return self.reply(429, {'ok': False, 'error': 'Too many attempts'})
        except ValueError:
            return self.reply(403, {'ok': False, 'error': 'Invalid or expired pairing code'})
        return self.reply(200, {'ok': True, 'server_id': bundle['id'], 'data': bundle})

    def reply(self, code, data):
        payload = json.dumps(data).encode()
        if len(payload) > cluster.MAX_OUTPUT:
            code, payload = 502, b'{"ok":false,"error":"Response too large"}'
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(payload)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(payload)
        self.close_connection = True

    def do_POST(self):
        acquired = False
        try:
            if self.path != '/v1/request' or self.headers.get('Transfer-Encoding'):
                return self.reply(400, {'ok': False})
            lengths = self.headers.get_all('Content-Length', [])
            if len(lengths) != 1 or not lengths[0].isdigit() or not 0 < int(lengths[0]) <= cluster.MAX_BODY:
                return self.reply(413, {'ok': False})
            if not self.headers.get('X-ATS-Signature') and not self.headers.get('X-ATS-Server'):
                body = self.rfile.read(int(lengths[0]))
                self.read_deadline.cancel()
                return self.pairing(body)       # the only request accepted without a signature: a one-time pairing code
            for key in ('X-ATS-Server', 'X-ATS-Time', 'X-ATS-Nonce', 'X-ATS-Signature'):
                if len(self.headers.get_all(key, [])) != 1:
                    return self.unauthorized()
            body = self.rfile.read(int(lengths[0]))
            self.read_deadline.cancel()
            if len(body) != int(lengths[0]):
                return self.reply(400, {'ok': False})
            try:
                authenticated = cluster.authenticate(self.server.store, 'POST', self.path, body, self.headers)
            except ValueError:
                return self.unauthorized()
            acquired = SLOTS.acquire(blocking=False)
            if not acquired:
                return self.reply(503, {'ok': False})
            result = dispatch(self.server.store, json.loads(body), authenticated)
            return self.reply(200, {'ok': True, 'server_id': self.server.store.node()['id'], 'data': result})
        # 422, not 502: Cloudflare swaps an origin's 502 body for its own error page, so the caller would lose this message
        # and could only say "unreachable through its tunnel". Every other status passes through the tunnel unchanged.
        except PublicError as exc:
            self.reply(FAILED, {'ok': False, 'error': str(exc)})
        except (ValueError, OSError, subprocess.SubprocessError):
            self.reply(FAILED, {'ok': False, 'error': 'Global operation failed'})
        except Exception:
            # Anything else (a KeyError in a collector, say) must still get an answer: without one the connection is dropped
            # and the Local can only report "unreachable through its tunnel" and count a failed probe.
            log.exception('Signed request failed')
            self.reply(FAILED, {'ok': False, 'error': 'Global operation failed unexpectedly; see the ATS journal on this server'})
        finally:
            if acquired:
                SLOTS.release()


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 16

    def process_request(self, request, address):
        if not self.connections.acquire(blocking=False):
            request.close()
            return
        try:
            super().process_request(request, address)
        except Exception:
            self.connections.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.connections.release()

    def __init__(self, address, store):
        if not store.node() or store.node()['role'] != 'global':
            raise ValueError('Configure this instance as Global first')
        self.connections = threading.BoundedSemaphore(16)
        self.store = store
        super().__init__(address, Handler)


def serve(store, port=9997):
    Server(('127.0.0.1', port), store).serve_forever()
