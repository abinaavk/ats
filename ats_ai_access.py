"""AI access: AI sessions (Claude Code, Codex... running as the ai_user) manage this server's services through ATS.

The owner decides what they may do in ATS Monitor → Settings → AI access. Each kind of action is Allow, Ask or Off:

  read     see services, their settings, logs and deploy history
  create   deploy a new service from a repository
  edit     change a service's settings: domain, port, branch, workers, limits, environment variables
  deploy   pull and redeploy, or roll back to an earlier deploy
  control  start, stop, restart; take a backup
  delete   remove a service (its folder, unit and route; the database folder is kept by ATS's own delete rules)
  secrets  Allow or Off: whether what the AI reads includes environment values and webhook secrets

Above those rules stands a list of what no AI session does, whatever a rule or an approval says: NEVER. It starts with opening
databases, and seeing or changing passwords and environment values. The owner edits it in the Monitor (for all servers at once,
under Settings → API and MCP there), and this server enforces its own copy.

"Ask" puts the request in Monitor (and sends the alert channels a note); the AI's command waits until the owner
approves or denies it, or 15 minutes pass. Nothing else is reachable: AI sessions cannot update ATS, change the
tunnel, restore backups, start other AI sessions or touch ATS's own settings.

How it works: the root daemon listens on a Unix socket (SOCKET_DIR/ats.sock) that only root and the ai_user's group can
open, checks the caller's uid with SO_PEERCRED, applies the rules, and runs the same `app.py --api <operation>` that
Monitor runs. Every request is kept in a short history Monitor shows. The client is tools/ats-ai (linked as
/usr/local/bin/ats-ai), one JSON line in and NDJSON events out:

Through the Monitor: once this server has joined a Monitor (global-only mode), every request goes ATS → Monitor → the
target server's ATS, even one for this same server. The Monitor checks its rules for that pair of servers (Settings →
AI access → Between servers), and the target's own Allow / Ask / Off rules still apply there. A request may name another
server with "server": "<name>" ({"op": ..., "args": ..., "server": "web-2"}; ats-ai --server web-2 ...).

  {"op": "services.list", "args": {}}
  → {"t": "log", "m": "..."} ... {"t": "pending", "id": "...", "m": "..."} ... {"t": "result", "ok": true, "data": {...}}
"""
import asyncio
import contextvars
import json
import os
import re
import secrets as _secrets
import shutil
import socket
import struct
import sys
import time

KV_POLICY = 'ai_access'
KV_REQUESTS = 'ai_requests'
SOCKET_DIR = os.environ.get('ATS_AI_SOCKET_DIR', '/run/ats-ai')
SOCKET_NAME = 'ats.sock'
CLIENT_LINK = '/usr/local/bin/ats-ai'
ASK_TIMEOUT = 15 * 60
RUN_TIMEOUT = 30 * 60
MAX_REQUEST = 262144
KEEP = 200
RULES = ('allow', 'ask', 'off')

GROUPS = {
    'read': ('See services, settings, logs and deploy history', (
        'services.list', 'services.get', 'services.status_text', 'services.logs', 'operations.get', 'ports.suggest',
        'domains.check', 'webhook.get', 'system.dependencies', 'docker.info', 'cloudflare.status', 'cloudflare.dns.get',
        'cloudflare.dns.check', 'backups.list', 'background.list', 'background.preview', 'preview.list', 'preview.plan', 'preview.logs')),
    'create': ('Deploy a new service from a repository', ('services.deploy',)),
    'edit': ('Change settings and environment variables', (
        'services.config.set', 'services.env.set', 'services.resources', 'webhook.set', 'cloudflare.dns.set')),
    'deploy': ('Pull and redeploy, or roll back', ('services.redeploy', 'services.build', 'deployments.rollback', 'background.save', 'background.delete', 'preview.create', 'preview.update', 'preview.extend', 'preview.delete')),
    'control': ('Start, stop, restart, back up', ('services.action', 'backups.create', 'background.action')),
    'delete': ('Remove a service', ('services.delete', 'services.logs.clear')),
}
SECRETS = 'secrets'
# What the owner can put on the list of things no AI does. The Monitor has the same list for API keys and connected apps.
NEVER = {
    'databases': 'Open a database, or change, restore, link or delete one',
    'secrets': 'See passwords, tokens or the values of environment variables',
    'secrets_edit': 'Set or change passwords, tokens or environment variables',
    'deploy': 'Put new code on a service',
    'create': 'Make a new service',
    'delete': 'Delete a service',
}
NEVER_DEFAULT = ['databases', 'secrets', 'secrets_edit']
DEFAULT = {'enabled': False, 'never': NEVER_DEFAULT,
           'rules': {'read': 'allow', 'create': 'allow', 'edit': 'allow', 'deploy': 'allow', 'control': 'allow',
                     'delete': 'ask', SECRETS: 'off'}}
HIDDEN = '••••••'
ID = re.compile(r'[0-9a-f]{12}')


class Refused(Exception):
    def __init__(self, message, code='denied'):
        super().__init__(message)
        self.code = code


def group_of(op):
    if op in ('ai.policy', 'ai.whoami'):
        return 'policy'
    return next((g for g, (_, ops) in GROUPS.items() if op in ops), None)


# ── rules ──────────────────────────────────────────────────────────────────────────────────────────────────────────

def validate(value):
    if not isinstance(value, dict):
        raise ValueError('AI access settings must be an object')
    result = json.loads(json.dumps(DEFAULT))
    if 'enabled' in value:
        if not isinstance(value['enabled'], bool):
            raise ValueError('enabled must be true or false')
        result['enabled'] = value['enabled']
    rules = value.get('rules', {})
    if not isinstance(rules, dict):
        raise ValueError('rules must be an object')
    for key, rule in rules.items():
        if key not in result['rules']:
            raise ValueError(f'Unknown kind of action: {str(key)[:40]}')
        allowed = ('allow', 'off') if key == SECRETS else RULES
        if rule not in allowed:
            raise ValueError(f'{key} must be one of: {", ".join(allowed)}')
        result['rules'][key] = rule
    if 'never' in value:
        never = value['never']
        if not isinstance(never, list) or any(n not in NEVER for n in never):
            raise ValueError('never is a list of: ' + ', '.join(NEVER))
        result['never'] = [n for n in NEVER if n in never]
    return result


def never_words(policy):
    return [NEVER[n] for n in policy['never']]


def for_note():
    """(this server's name, what AI never does here) for the note a session starts with."""
    try:
        from ats_cluster import Store
        store = Store()
        return (store.node() or {}).get('name') or socket.gethostname(), never_words(load(store))
    except Exception:
        return socket.gethostname(), never_words(DEFAULT)


def forbidden(policy, op, args):
    """Which entry of the owner's list this request falls under, or None."""
    def hits():
        if op.startswith('databases.') or op == 'backups.restore':
            yield 'databases'
        if op == 'services.env.set' or args.get('env') or args.get('rotate_secret'):
            yield 'secrets_edit'
        if group_of(op) == 'deploy' or op == 'services.action' and args.get('action') not in ('start', 'stop', 'restart'):
            yield 'deploy'
        if op == 'services.deploy':
            yield 'create'
        if op == 'services.delete':
            yield 'delete'
    return next((n for n in hits() if n in policy['never']), None)


def shows_secrets(policy):
    return policy['rules'][SECRETS] == 'allow' and SECRETS not in policy['never']


def load(store):
    saved = store.kv_get(KV_POLICY)
    try:
        return validate(saved) if saved else json.loads(json.dumps(DEFAULT))
    except ValueError:
        return json.loads(json.dumps(DEFAULT))


def save(store, incoming):
    """Change some of the settings: what is not sent keeps its current value."""
    if not isinstance(incoming, dict) or not isinstance(incoming.get('rules', {}), dict):
        raise ValueError('AI access settings must be {"enabled": bool, "rules": {kind: rule}}')
    current = load(store)
    value = validate({'enabled': incoming.get('enabled', current['enabled']), 'never': incoming.get('never', current['never']),
                      'rules': dict(current['rules'], **incoming.get('rules', {}))})
    store.kv_set(KV_POLICY, value)
    return value


def describe(policy):
    """What an AI session can see about the rules: every kind of action, its rule and its operations."""
    return {'enabled': policy['enabled'],
            'groups': [{'id': g, 'label': label, 'rule': policy['rules'][g], 'operations': list(ops)} for g, (label, ops) in GROUPS.items()],
            'secrets': 'allow' if shows_secrets(policy) else 'off',
            'never': never_words(policy),
            'ask_timeout_seconds': ASK_TIMEOUT}


def whoami(policy, session=None):
    """Who an AI session acts for here and what it may do, for `ats-ai ai.whoami`."""
    told = describe(policy)
    by = {rule: [g['label'] for g in told['groups'] if g['rule'] == rule] for rule in RULES}
    return {'through': 'ATS', 'server': for_note()[0], 'account': (session or {}).get('by') or None, 'session': (session or {}).get('name'),
            'you_are': 'an AI session' + (' that ATS started for this account' if session else ' that ATS did not start, so it does not know for whom'),
            'allowed': by['allow'], 'needs_approval': by['ask'], 'off': by['off'], 'never': told['never'], 'sees_secrets': told['secrets'] == 'allow',
            'note': 'If a task needs something that is off or under "never", say so before you start and do not look for another way.'}


# ── what the AI is shown ───────────────────────────────────────────────────────────────────────────────────────────

def redact(data, show_secrets):
    """Environment values and webhook secrets are hidden unless the owner allows secrets."""
    if show_secrets:
        return data
    if isinstance(data, list):
        return [redact(v, False) for v in data]
    if not isinstance(data, dict):
        return data
    out = {}
    for key, value in data.items():
        if key == 'env' and isinstance(value, dict):
            out[key] = {k: HIDDEN if v not in ('', None) else v for k, v in value.items()}
        elif key in ('secret', 'webhook_secret') and isinstance(value, str):
            out[key] = HIDDEN if value else value
        else:
            out[key] = redact(value, False)
    return out


def preview(op, args):
    """The request as Monitor shows it for approval and in the history: environment values never appear."""
    shown = redact(args, False)
    if op == 'services.env.set' and isinstance(args.get('set'), dict):
        shown = dict(shown, set={k: HIDDEN for k in args['set']})
    text = json.dumps(shown, ensure_ascii=False, sort_keys=True)
    return text if len(text) <= 2000 else text[:1997] + '...'


def merged_env(current, change):
    """services.env.set: change some variables without knowing (or resending) the others' values."""
    if not isinstance(change.get('set', {}), dict) or not isinstance(change.get('unset', []), list):
        raise ValueError('services.env.set takes {"name": ..., "set": {NAME: value}, "unset": [NAME, ...]}')
    env = dict(current)
    for key, value in (change.get('set') or {}).items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise ValueError('Environment names and values must be strings')
        env[key] = value
    for key in change.get('unset') or []:
        env.pop(key, None)
    return env


# ── requests: the history Monitor shows, and the approvals ─────────────────────────────────────────────────────────

def _change(store, edit):
    with store.db() as db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT value FROM kv WHERE key=?', (KV_REQUESTS,)).fetchone()
        try:
            items = json.loads(row['value']) if row else []
        except ValueError:
            items = []
        items = [i for i in items if isinstance(i, dict) and ID.fullmatch(str(i.get('id', '')))]
        now = time.time()
        for item in items:
            if item.get('status') == 'pending' and now - item.get('created', now) > ASK_TIMEOUT:
                item.update(status='expired', decided=now)
        result = edit(items, now)
        db.execute('INSERT INTO kv(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                   (KV_REQUESTS, json.dumps(items[-KEEP:])))
    return result


def history(store):
    """Newest first: every request, with its status (pending, approved, denied, expired, done, failed, refused)."""
    return list(reversed(_change(store, lambda items, now: [dict(i) for i in items])))


def pending(store):
    return [i for i in history(store) if i.get('status') == 'pending']


def record(store, op, args, group, status, who='', error=''):
    entry = {'id': _secrets.token_hex(6), 'op': op, 'group': group, 'service': str(args.get('name', ''))[:64],
             'args': preview(op, args), 'status': status, 'created': time.time(), 'decided': None, 'who': who[:64],
             'error': error[:500]}
    _change(store, lambda items, now: items.append(entry))
    return entry


def update(store, rid, **fields):
    def edit(items, now):
        for item in items:
            if item['id'] == rid:
                item.update(fields)
                return dict(item)
        return None
    return _change(store, edit)


def decide(store, rid, approve, by=''):
    """Monitor's Approve / Deny. Only a pending request can be decided."""
    if not ID.fullmatch(str(rid)):
        raise ValueError('Unknown request')

    def edit(items, now):
        for item in items:
            if item['id'] == rid:
                if item.get('status') != 'pending':
                    raise ValueError(f"This request is already {item.get('status')}")
                item.update(status='approved' if approve else 'denied', decided=now, decided_by=str(by)[:64])
                return dict(item)
        raise ValueError('Unknown request')
    return _change(store, edit)


def manage(store, data):
    """The Monitor's AI access page for a server that joined it: the same calls the Monitor makes on its own machine otherwise."""
    action = data.get('action')
    if action == 'pending':
        return {'pending': pending(store)}
    if action == 'get':
        return {'policy': load(store), 'requests': history(store)[:80], 'ask_timeout': ASK_TIMEOUT, 'never': NEVER,
                'groups': [{'id': g, 'label': label, 'operations': list(ops)} for g, (label, ops) in GROUPS.items()],
                'socket': os.path.exists(os.path.join(SOCKET_DIR, SOCKET_NAME))}
    if action == 'set':
        before = load(store)
        return {'before': before, 'policy': save(store, data.get('policy'))}
    if action == 'decide':
        if not isinstance(data.get('approve'), bool):
            raise ValueError('approve must be true or false')
        return {'request': decide(store, data.get('id'), data['approve'], 'Monitor')}
    raise ValueError('Unknown AI access action')


def status(store, rid):
    return next((i for i in history(store) if i['id'] == rid), None)


# ── the socket ─────────────────────────────────────────────────────────────────────────────────────────────────────

def peer_uid(writer):
    sock = writer.get_extra_info('socket')
    raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i'))
    return struct.unpack('3i', raw)[1]


def peer_pid(writer):
    try:
        raw = writer.get_extra_info('socket').getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i'))
        return struct.unpack('3i', raw)[0]
    except (OSError, AttributeError):
        return None


def app_command(app_path):
    return [sys.executable, app_path, '--api']


async def run_op(app_path, op, args, emit, timeout=RUN_TIMEOUT):
    """Run `app.py --api <op>` as Monitor does, in its own systemd scope so an ATS restart does not cut a deploy short."""
    argv = app_command(app_path) + [op]
    if shutil.which('systemd-run') and os.geteuid() == 0:
        argv = ['systemd-run', '--scope', '--quiet', '--collect', f'--unit=ats-ai-{_secrets.token_hex(4)}'] + argv
    proc = await asyncio.create_subprocess_exec(*argv, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                                                stderr=asyncio.subprocess.PIPE, cwd=os.path.dirname(app_path) or None,
                                                limit=4 * 1024 * 1024)
    proc.stdin.write(json.dumps(args).encode())
    proc.stdin.close()
    result = None

    async def read():
        nonlocal result
        async for line in proc.stdout:
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if event.get('t') == 'result':
                result = event
            else:
                await emit(event)
    try:
        await asyncio.wait_for(read(), timeout)
        await proc.wait()
    except asyncio.TimeoutError:
        proc.kill()
        return {'t': 'result', 'ok': False, 'code': 'failed', 'error': f'{op} took longer than {timeout // 60} minutes'}
    if result is None:
        tail = (await proc.stderr.read()).decode(errors='replace')[-800:]
        return {'t': 'result', 'ok': False, 'code': 'failed', 'error': f'ATS gave no result (exit {proc.returncode}) {tail}'.strip()}
    return result


ASKING = contextvars.ContextVar('ats_ai_asking', default=None)        # the AI session whose request is being run


def actor_of(who):
    return {'kind': 'ai', 'name': who or 'AI session', 'via': 'ats-ai'}


def session_name(pid, said):
    """Who asks, for the log and the Monitor: the account that started the session when ATS started it, which is found from the
    process itself. Otherwise only what the program calls itself, marked as that, so that no session passes for an account."""
    import ats_ai_launch
    import ats_ai_note
    found = ats_ai_note.session_of(SOCKET_DIR, pid) if pid else None
    if found:
        return f"{ats_ai_launch.LABELS.get(found.get('tool'), 'AI session')} for {found.get('by') or 'the owner'}"[:64], found
    said = ats_ai_note.label(said)
    return (f'AI session "{said}"' if said else 'AI session'), None


class Server:
    """The daemon side. `runner(op, args, emit)` runs an ATS operation and returns its result event."""

    def __init__(self, store, runner, allowed_uids, read_env=None, notify=None, ask_timeout=ASK_TIMEOUT, poll=1.0, relay=None, denied=None):
        self.store, self.runner, self.allowed = store, runner, set(allowed_uids)
        self.read_env, self.notify = read_env, notify
        self.ask_timeout, self.poll = ask_timeout, poll
        self.denied = denied            # denied(op, args, actor, reason): writes a refused request to the ATS log
        # relay(op, args, server, who, emit) -> result event: sends the request through the Monitor. None: local only.
        self.relay = relay

    async def handle(self, reader, writer):
        async def emit(event):
            writer.write((json.dumps(event, ensure_ascii=False) + '\n').encode())
            await writer.drain()
        try:
            try:
                uid = peer_uid(writer)
            except OSError:
                uid = None
            try:
                # Read the request first even from a stranger, so the client gets the refusal instead of a broken pipe.
                line = await asyncio.wait_for(reader.readuntil(b'\n'), 30)
            except asyncio.IncompleteReadError as e:
                line = e.partial
            except asyncio.LimitOverrunError:
                raise Refused('Request is larger than 256 KiB', 'validation')
            except asyncio.TimeoutError:
                raise Refused('No request received', 'validation')
            if uid not in self.allowed:
                await emit({'t': 'result', 'ok': False, 'code': 'denied', 'error': 'Only the AI sessions account may use this socket'})
                return
            await emit(await self.serve_one(line, emit, uid, peer_pid(writer)))
        except Refused as e:
            await emit({'t': 'result', 'ok': False, 'code': e.code, 'error': str(e)})
        except (ConnectionError, asyncio.CancelledError):
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def serve_one(self, line, emit, uid=None, pid=None):
        try:
            request = json.loads(line or b'{}')
        except ValueError:
            raise Refused('Send one JSON line: {"op": "...", "args": {...}}', 'validation')
        op, args = request.get('op'), request.get('args') or {}
        who, session = session_name(pid, request.get('who'))
        target = request.get('server')
        if not isinstance(op, str) or not isinstance(args, dict) or (target is not None and not isinstance(target, str)):
            raise Refused('Send one JSON line: {"op": "...", "args": {...}}', 'validation')
        policy = load(self.store)
        if not policy['enabled']:
            raise Refused('AI access is off on this server. The owner can turn it on in ATS Monitor → Settings → AI access.', 'off')
        if op == 'ai.whoami' and not target:
            return {'t': 'result', 'ok': True, 'data': whoami(policy, session)}
        if self.relay is not None:
            relayed = await self.relay(op, args, target, who, emit)
            if relayed is not None:
                return relayed
        if target:
            raise Refused('This server has not joined a Monitor, so AI sessions here can only manage this server.', 'unsupported')
        return await self.local(op, args, who, emit, policy)

    async def remote(self, op, args, who, source_name):
        """A request the Monitor hands over from an AI session (on this or another server). This server's own rules apply."""
        events = []

        async def emit(event):
            if len(events) < 200:
                events.append(event)
        if not isinstance(op, str) or not isinstance(args, dict):
            raise Refused('Send an operation and its arguments', 'validation')
        policy = load(self.store)
        if not policy['enabled']:
            raise Refused('AI access is off on this server. The owner can turn it on in ATS Monitor → Settings → AI access.', 'off')
        label = (str(who or '') + ' via ' + str(source_name or 'another server'))[:64]
        result = await self.local(op, args, label, emit, policy)
        return dict(result, log=[e.get('m') for e in events if e.get('m')][-50:])

    async def local(self, op, args, who, emit, policy):
        args = {k: v for k, v in args.items() if k != '_actor'}         # an AI session never says in whose name it asks
        group = group_of(op)
        if group == 'policy':
            return {'t': 'result', 'ok': True, 'data': describe(policy)}
        never = forbidden(policy, op, args)
        if never:
            record(self.store, op, args, group or '', 'refused', who, 'on the list of what AI never does')
            self.log_denied(op, args, who, f'AI never does this here: {NEVER[never].lower()}')
            raise Refused(f'The owner does not let any AI do this: {NEVER[never].lower()}. Say so to the person you work for, and do not look for another way. '
                          'Only the owner can change it, in ATS Monitor → Settings → API and MCP.', 'denied')
        if group is None:
            record(self.store, op, args, '', 'refused', who, 'not available to AI sessions')
            self.log_denied(op, args, who, 'not available to AI sessions')
            raise Refused(f'{op[:60]} is not available to AI sessions. Run "ats-ai ai.policy" to see what is.', 'unsupported')
        rule = policy['rules'][group]
        if rule == 'off':
            record(self.store, op, args, group, 'refused', who, f'{group} is off')
            self.log_denied(op, args, who, f'{group} is off for AI sessions')
            raise Refused(f'The owner has turned "{GROUPS[group][0]}" off for AI sessions.', 'denied')
        if rule == 'ask':
            entry = record(self.store, op, args, group, 'pending', who)
            await emit({'t': 'pending', 'id': entry['id'],
                        'm': f'Waiting for the owner to approve this in ATS Monitor → Settings → AI access (up to {self.ask_timeout // 60} minutes)'})
            if self.notify:
                try:
                    self.notify(f'AI asks to run {op}', f"{entry['service'] or ''} {entry['args']}".strip())
                except Exception:
                    pass
            decision = await self.wait(entry['id'])
            if decision != 'approved':
                self.log_denied(op, args, who, {'denied': 'the owner denied it', 'expired': 'nobody approved it in time'}.get(decision, 'not approved'))
                raise Refused({'denied': 'The owner denied this request.', 'expired': 'Nobody approved this request in time.'}.get(decision, 'The request was not approved.'), 'denied')
            rid = entry['id']
        else:
            rid = record(self.store, op, args, group, 'approved', who)['id']
        update(self.store, rid, status='running')
        call_op, call_args = op, args
        if op == 'services.env.set':
            if not self.read_env:
                raise Refused('services.env.set is not available here', 'unsupported')
            call_op = 'services.config.set'
            try:
                call_args = {'name': args.get('name'), 'env': merged_env(self.read_env(args.get('name')), args)}
            except (ValueError, LookupError) as e:
                update(self.store, rid, status='failed', error=str(e)[:500], decided=time.time())
                raise Refused(str(e), 'validation')
        ASKING.set(actor_of(who))
        result = await self.runner(call_op, call_args, emit)
        update(self.store, rid, status='done' if result.get('ok') else 'failed', error=str(result.get('error') or '')[:500],
               finished=time.time())
        if result.get('ok'):
            result = dict(result, data=redact(result.get('data'), shows_secrets(policy)))
        return result

    def log_denied(self, op, args, who, reason):
        if self.denied:
            self.denied(op, args, actor_of(who), reason)

    async def wait(self, rid):
        end = time.monotonic() + self.ask_timeout
        while time.monotonic() < end:
            item = status(self.store, rid)
            if item and item.get('status') != 'pending':
                return item['status']
            await asyncio.sleep(self.poll)
        update(self.store, rid, status='expired', decided=time.time())
        return 'expired'


async def listen(server, path, gid=None):
    folder = os.path.dirname(path)
    os.makedirs(folder, mode=0o750, exist_ok=True)
    if gid is not None:
        os.chown(folder, 0, gid)
        os.chmod(folder, 0o750)
    if os.path.lexists(path):
        os.unlink(path)
    unix = await asyncio.start_unix_server(server.handle, path=path, limit=MAX_REQUEST + 2)
    os.chmod(path, 0o660)
    if gid is not None:
        os.chown(path, 0, gid)
    return unix


REMOTE = {}        # {'server': Server, 'loop': event loop}: how requests the Monitor hands over are run here


def run_remote(op, args, who, source_name, timeout=ASK_TIMEOUT + RUN_TIMEOUT + 60):
    """Called from the agent's worker thread for a request the Monitor handed over ("ai.op")."""
    server, loop = REMOTE.get('server'), REMOTE.get('loop')
    if not server or not loop:
        return {'t': 'result', 'ok': False, 'code': 'unsupported', 'error': 'AI access is not running on this server (the ATS daemon has not started it)'}
    future = asyncio.run_coroutine_threadsafe(server.remote(op, args, who, source_name), loop)
    try:
        return future.result(timeout)
    except Refused as e:
        return {'t': 'result', 'ok': False, 'code': e.code, 'error': str(e)}


async def serve(app, store):
    """Started by the daemon: listen for the ai_user's AI sessions, and run requests the Monitor hands over.
    The socket is not started when no ai_user is set; requests from the Monitor are still served."""
    import ats_ai_launch
    log = getattr(app, 'logger', None)
    app_path = os.path.abspath(app.__file__)
    try:
        entry = ats_ai_launch.ai_user()
    except Exception as e:
        entry = None
        if log:
            log.info(f'AI access socket not started: {e}')
    tool = os.path.join(os.path.dirname(app_path), 'tools', 'ats-ai')
    try:
        if os.path.isfile(tool) and (not os.path.lexists(CLIENT_LINK) or os.path.islink(CLIENT_LINK)):
            if os.path.islink(CLIENT_LINK) and os.readlink(CLIENT_LINK) != tool:
                os.unlink(CLIENT_LINK)
            if not os.path.lexists(CLIENT_LINK):
                os.symlink(tool, CLIENT_LINK)
    except OSError:
        pass

    def read_env(name):
        import ats_api
        row = app.db.query('SELECT * FROM services WHERE name=?', (str(name or ''),), fetch_one=True)
        if not row:
            raise LookupError(f'No service named {str(name)[:64]}')
        return ats_api.read_env(app, dict(row))

    def notify(title, message):
        import ats_notify
        ats_notify.send(ats_notify.load(store), title, message, 'warn')

    async def runner(op, args, emit):
        return await run_op(app_path, op, dict(args, _actor=ASKING.get()), emit)      # who asked, for the log (ats_oplog.py)

    async def relay(op, args, target, who, emit):
        import ats_agent
        if not ats_agent.monitor(store):
            return None
        loop = asyncio.get_running_loop()
        try:
            return await loop.run_in_executor(None, lambda: ats_agent.ai_request(store, op, args, target, who, on_wait=lambda m: asyncio.run_coroutine_threadsafe(emit({'t': 'log', 'm': m}), loop)))
        except ats_agent.AgentError as e:
            raise Refused(f'Cannot reach the Monitor: {e}', 'unreachable')

    def denied(op, args, actor, reason):
        import ats_oplog
        ats_oplog.denied(app, op, args, actor, reason)

    server = Server(store, runner, {0} | ({entry.pw_uid} if entry else set()), read_env=read_env, denied=denied,
                    notify=lambda t, m: asyncio.get_running_loop().run_in_executor(None, notify, t, m), relay=relay)
    REMOTE.update(server=server, loop=asyncio.get_running_loop())
    if entry is None:
        await asyncio.Event().wait()           # keep serving the Monitor's requests; there is no local socket
    path = os.path.join(SOCKET_DIR, SOCKET_NAME)
    unix = await listen(server, path, entry.pw_gid)
    if log:
        log.info(f'AI access socket ready at {path} for {entry.pw_name}')
    async with unix:
        await unix.serve_forever()
