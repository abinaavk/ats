"""Manage API for ATS Monitor: a thin bridge to the `ats` CLI headless mode.

The monitor never re-implements ats logic. It validates the *shape* of the
input, runs `<ATS_CLI> --api <op>` with the arguments as JSON on stdin, parses
the NDJSON the CLI prints and relays the result. See docs/manage.md.

Safety rules kept throughout this module:
  * subprocesses are always started with an argument list, never a shell;
  * the only thing that ever reaches argv is the fixed `--api <op>` pair, where
    <op> is a literal from this file; user data travels as JSON on stdin;
  * every identifier is validated against a strict pattern before use;
  * state-changing requests need `X-Requested-With: ats-monitor` (same CSRF
    guard as docker_api.py); session auth is the app-wide check in app.py.

Long operations (deploy, update, backups, ...) run as detached jobs
(`start_new_session=True`) whose output goes straight to a file under
ATS_MONITOR_JOBS_DIR, so they survive a monitor restart and any worker change.
No threads are used: status is derived by reading the files on each poll.
On a server that joined a Monitor every change is such a job, with an id the
Monitor chose, so nothing depends on the connection. See docs/jobs.md.
"""
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone

from flask import Blueprint, g, has_request_context, jsonify, request

import job_run
import warm

bp = Blueprint('manage_api', __name__, url_prefix='/api/manage')

def default_cli():
    """`sudo -n python3 <ATS checkout>/app.py`: the checkout this Monitor already uses for the multi-server transport
    (cluster_support), else the one ATS's settings point to. Resolved when first needed, never assumed."""
    try:
        import cluster_support
        return 'sudo -n python3 ' + str(cluster_support._transport / 'app.py')
    except Exception:
        import ats_config
        return 'sudo -n python3 ' + os.path.join(ats_config.ats_home() or '/nonexistent-ats', 'app.py')
SYNC_TIMEOUT = 60
JOB_ANSWER = 40                   # seconds a request waits for a job that is normally done in a moment
JOB_TTL = 72 * 3600               # longer than a Monitor may still send the same job (outbox.py), so that no job runs twice
JOB_LIST_LIMIT = 30
MAX_BODY = 256 * 1024
MAX_LOG_BYTES = 4 * 1024 * 1024
MAX_POLL_LINES = 2000

# ── validation tables (mirror the ats rules, spec section 2/3) ────────────
NAME_RE = re.compile(r'^[A-Za-z0-9_-]{1,64}$')
ENV_KEY_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]{0,127}$')
HOST_RE = re.compile(r'^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$', re.I)
BRANCH_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$')
FILENAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$')
BACKUP_ID_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$')
UNIT_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}$')
JOB_ID_RE = re.compile(r'^[0-9a-f]{16}$')
REPO_RE = re.compile(r'^(?:https://|git@)[^\s\x00-\x1f\x7f]{1,2040}$')

RUNTIMES = ('python', 'node', 'static', 'docker', 'compose')
ACTIONS = ('start', 'stop', 'restart', 'update', 'reinstall_deps', 'rebuild')
JOB_ACTIONS = ('update', 'reinstall_deps', 'rebuild')
LOG_SOURCES = ('stdout', 'stderr', 'access', 'error', 'journal')
JOB_NAME_RE = re.compile(r'[a-z0-9][a-z0-9-]{0,30}')          # a worker or scheduled task of a service; its log is the source "job:NAME"
BACKUP_SOURCES = ('local', 'gdrive')

RANGES = {
    'port': (1, 65535),
    'container_port': (1, 65535),
    'workers': (1, 32),
    'max_memory_mb': (64, 65536),
    'cpu_quota': (5, 800),
}
ENTRYPOINT_RE = re.compile(r'[A-Za-z_./][A-Za-z0-9_./]{0,150}:[A-Za-z_][A-Za-z0-9_]{0,60}(?:\(\))?')
INSTALLABLE = ('cloudflared', 'docker', 'docker-compose', 'git', 'nftables', 'node', 'nodejs-lts', 'npm', 'postgresql', 'rclone')      # what ATS's system.install knows
DEPLOY_KEYS = {'name', 'domain', 'port', 'repo_url', 'branch', 'runtime', 'storage_root', 'workers', 'database_mode',
               'max_memory_mb', 'cpu_quota', 'container_port', 'env', 'auto_update', 'tunnel', 'new_tunnel', 'entrypoint',
               'build_command', 'start_command', 'static_dir', 'app_server', 'compose_file', 'compose_service'}
BUILD_KEYS = {'build_command', 'start_command', 'static_dir', 'app_server', 'compose_file', 'compose_service'}        # how a service is built and started (ATS docs/app-types.md, docs/compose.md)
PATCH_KEYS = {'domain', 'port', 'branch', 'repo_url', 'workers', 'max_memory_mb', 'cpu_quota',
              'container_port', 'env', 'auto_update', 'tunnel', 'entrypoint'}
TUNNEL_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')       # a tunnel's ID (UUID) or name on its ATS server
ACCOUNT_RE = re.compile(r'^[0-9a-f]{8}$')                          # an account added on an ATS server
CF_ACCOUNT_RE = re.compile(r'^[0-9a-f]{32}$')                      # a Cloudflare account ID
DEFAULTS_KEYS = {'runtime', 'branch', 'workers', 'max_memory_mb', 'cpu_quota', 'container_port'}
SETTINGS_KEYS = {'storage_root', 'domains', 'main_domain', 'defaults', 'cloudflare_config', 'cloudflared_service'}
SETTINGS_READONLY = {'service_user', 'ats_home', 'webhook', 'gdrive', 'limits'}

HTTP_STATUS = {
    'validation': 400, 'forbidden': 403, 'notfound': 404, 'conflict': 409, 'busy': 409,
    'unsupported': 422, 'denied': 422, 'not_configured': 503, 'unreachable': 503, 'failed': 500,
    'cancelled': 409, 'expired': 410, 'interrupted': 500,
}

_CRED_RE = re.compile(r'(https?://)[^/\s@]+@')


# ── helpers ────────────────────────────────────────────────────────────────
class ApiError(Exception):
    def __init__(self, error, code='validation', **extra):
        super().__init__(error)
        self.error = error
        self.code = code
        self.extra = extra


class StillRunning(Exception):
    """The job goes on after the request that asked for it: answered with its id (see _still_running)."""

    def __init__(self, jid, op, name):
        super().__init__(jid)
        self.job = jid, op, name


def _fail(error, code='validation', status=None, **extra):
    body = {'ok': False, 'error': error, 'code': code}
    body.update(extra)
    return jsonify(body), status or HTTP_STATUS.get(code, 500)


def _ok(data=None, status=200):
    return jsonify({'ok': True, 'data': data if data is not None else {}}), status


@bp.errorhandler(ApiError)
def _on_api_error(e):
    return _fail(e.error, e.code, **e.extra)


def _redact(s):
    """Never echo URL credentials, even if a CLI line contains one."""
    return _CRED_RE.sub(r'\1***@', s) if isinstance(s, str) else s


def _now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def ats_command():
    raw = os.environ.get('ATS_CLI') or default_cli()
    try:
        argv = shlex.split(raw)
    except ValueError:
        argv = []
    return raw, argv


@bp.before_request
def _guard():
    if request.method in ('POST', 'PUT', 'PATCH', 'DELETE'):
        if request.headers.get('X-Requested-With') != 'ats-monitor':
            return _fail('missing X-Requested-With header', 'forbidden')
    if request.content_length and request.content_length > MAX_BODY:
        return _fail('request body too large', 'validation', 413)


def _body():
    import access
    if access.body() is not None:
        return dict(access.body())
    if not request.data:
        return {}
    d = request.get_json(silent=True, force=True)
    if not isinstance(d, dict):
        raise ApiError('request body must be a JSON object')
    return d


def _name(value, field='name'):
    if not isinstance(value, str) or not NAME_RE.fullmatch(value):
        raise ApiError(f'{field} must match [A-Za-z0-9_-], 1-64 characters')
    return value


def _int(value, field, lo=None, hi=None):
    if isinstance(value, bool):
        raise ApiError(f'{field} must be an integer')
    if isinstance(value, str) and re.fullmatch(r'\d{1,9}', value.strip()):
        value = int(value.strip())
    if not isinstance(value, int):
        raise ApiError(f'{field} must be an integer')
    lo, hi = (lo, hi) if lo is not None else RANGES.get(field, (None, None))
    if lo is not None and not (lo <= value <= hi):
        raise ApiError(f'{field} must be between {lo} and {hi}')
    return value


def _bool(value, field):
    if not isinstance(value, bool):
        raise ApiError(f'{field} must be true or false')
    return value


def _host(value, field='domain'):
    if not isinstance(value, str) or not HOST_RE.fullmatch(value.strip()):
        raise ApiError(f'{field} must be a valid hostname such as app.example.com')
    return value.strip().lower()


def _repo(value):
    if not isinstance(value, str) or not REPO_RE.fullmatch(value.strip()):
        raise ApiError('repo_url must start with https:// or git@ and contain no spaces')
    return value.strip()


def _branch(value):
    if not isinstance(value, str) or not BRANCH_RE.fullmatch(value) or '..' in value or value.endswith(('/', '.lock')):
        raise ApiError('branch contains characters that are not allowed')
    return value


def _runtime(value, field='runtime'):
    if value not in RUNTIMES:
        raise ApiError(f'{field} must be one of: ' + ', '.join(RUNTIMES))
    return value


def _abs_path(value, field):
    if (not isinstance(value, str) or not value.startswith('/') or len(value) > 255
            or '\x00' in value or '\n' in value or '\r' in value
            or any(seg == '..' for seg in value.split('/'))):
        raise ApiError(f'{field} must be an absolute path without ".." segments')
    return value


def _env(value):
    if not isinstance(value, dict):
        raise ApiError('env must be an object of KEY: value strings')
    if len(value) > 200:
        raise ApiError('env has too many entries (max 200)')
    out = {}
    for k, v in value.items():
        if not isinstance(k, str) or not ENV_KEY_RE.fullmatch(k):
            raise ApiError(f'env key {str(k)[:40]!r} must match [A-Za-z_][A-Za-z0-9_]*')
        if not isinstance(v, str) or len(v) > 4096 or any(c in v for c in '\x00\r\n'):
            raise ApiError(f'env value for {k} must be a single-line string (max 4096 characters)')
        out[k] = v
    return out


def _resource_fields(src, out, keys):
    for k in keys:
        if k in src:
            out[k] = _int(src[k], k)


def _reject_unknown(src, allowed, what):
    extra = sorted(set(src) - allowed)
    if extra:
        raise ApiError(f'unknown {what} field: ' + ', '.join(str(x)[:40] for x in extra))


def _validate_deploy(src):
    _reject_unknown(src, DEPLOY_KEYS, 'deploy')
    out = {'name': _name(src.get('name'))}
    if not src.get('repo_url'):
        raise ApiError('repo_url is required')
    out['repo_url'] = _repo(src['repo_url'])
    if not src.get('domain'):
        raise ApiError('domain is required')
    out['domain'] = _host(src['domain'])
    if src.get('port') not in (None, ''):
        out['port'] = _int(src['port'], 'port')
    if src.get('branch') not in (None, ''):
        out['branch'] = _branch(src['branch'])
    if src.get('runtime') not in (None, ''):
        out['runtime'] = 'auto' if src['runtime'] == 'auto' else _runtime(src['runtime'])      # auto: ATS reads it from the code
    if src.get('storage_root') not in (None, ''):
        out['storage_root'] = _abs_path(src['storage_root'], 'storage_root')
    if src.get('runtime') == 'compose' and src.get('container_port') in (None, ''):        # left open: the Compose file says it
        src = {k: v for k, v in src.items() if k != 'container_port'}
    _resource_fields(src, out, ('workers', 'max_memory_mb', 'cpu_quota', 'container_port'))
    if 'env' in src:
        out['env'] = _env(src['env'])
    if 'auto_update' in src:
        out['auto_update'] = _bool(src['auto_update'], 'auto_update')
    if src.get('database_mode') not in (None, ''):
        if src['database_mode'] not in ('local', 'remote'):
            raise ApiError('database_mode must be local or remote')
        out['database_mode'] = src['database_mode']
    if src.get('tunnel') not in (None, ''):
        out['tunnel'] = _tunnel(src['tunnel'])
    if src.get('new_tunnel') is not None:
        wanted = src['new_tunnel']
        if not isinstance(wanted, dict):
            raise ApiError('new_tunnel must give the name of the new tunnel and its Cloudflare account')
        _reject_unknown(wanted, {'name', 'account'}, 'new tunnel')
        if 'tunnel' in out:
            raise ApiError('Choose a tunnel or a new one, not both')
        out['new_tunnel'] = {'name': _tunnel(wanted.get('name'), 'new tunnel name'), 'account': _account(wanted.get('account'))}
    if src.get('entrypoint') not in (None, ''):
        out['entrypoint'] = _entrypoint(src['entrypoint'])
    out.update(_build_fields(src))
    return out


def _build_fields(src):
    """build_command and the like. An empty one is passed on as "none": left out, ATS looks for one in the code."""
    out = {}
    for key in BUILD_KEYS & set(src):
        value = src[key]
        if value in (None, ''):
            out[key] = None
        elif key == 'app_server':
            if value not in ('wsgi', 'asgi'):
                raise ApiError('app_server must be wsgi or asgi')
            out[key] = value
        else:
            if not isinstance(value, str) or len(value) > (200 if key == 'static_dir' else 500) or re.search(r'[\x00-\x1f\x7f]', value):
                raise ApiError(f'{key} must be one line of text')
            out[key] = value.strip()
    return out


def _entrypoint(value):
    if not isinstance(value, str) or not ENTRYPOINT_RE.fullmatch(value.strip()):
        raise ApiError('The app entry point must look like app:app (the Python file, a colon, and the app object in it)')
    return value.strip()


def _tunnel(value, field='tunnel'):
    if not isinstance(value, str) or not TUNNEL_RE.fullmatch(value):
        raise ApiError(f'{field} must be the ID or name of one of the server\'s tunnels')
    return value


def _validate_patch(src):
    if 'runtime' in src:
        raise ApiError('runtime cannot be changed here; redeploy the service instead', 'unsupported')
    _reject_unknown(src, PATCH_KEYS, 'configuration')
    out = {}
    if 'domain' in src:
        out['domain'] = _host(src['domain'])
    if 'repo_url' in src:
        out['repo_url'] = _repo(src['repo_url'])
    if 'branch' in src:
        out['branch'] = _branch(src['branch'])
    _resource_fields(src, out, ('port', 'workers', 'max_memory_mb', 'cpu_quota', 'container_port'))
    if 'tunnel' in src:
        out['tunnel'] = _tunnel(src['tunnel'])
    if 'entrypoint' in src:
        out['entrypoint'] = _entrypoint(src['entrypoint'] or 'app:app')
    if 'env' in src:
        out['env'] = _env(src['env'])
    if 'auto_update' in src:
        out['auto_update'] = _bool(src['auto_update'], 'auto_update')
    if not out:
        raise ApiError('nothing to change')
    return out


def _validate_settings(src):
    ro = sorted(set(src) & SETTINGS_READONLY)
    if ro:
        raise ApiError('read-only setting: ' + ', '.join(ro))
    _reject_unknown(src, SETTINGS_KEYS, 'setting')
    out = {}
    if 'storage_root' in src:
        out['storage_root'] = _abs_path(src['storage_root'], 'storage_root')
    if 'domains' in src:
        d = src['domains']
        if not isinstance(d, list) or len(d) > 50:
            raise ApiError('domains must be a list of at most 50 hostnames')
        hosts = [_host(x, 'domains entry') for x in d]
        if len(set(hosts)) != len(hosts):
            raise ApiError('domains contains duplicates')
        out['domains'] = hosts
    if 'main_domain' in src:
        out['main_domain'] = None if src['main_domain'] in (None, '') else _host(src['main_domain'], 'main_domain')
        if out['main_domain'] and 'domains' in out and out['main_domain'] not in out['domains']:
            raise ApiError('main_domain must be one of the saved domains')
    if 'defaults' in src:
        d = src['defaults']
        if not isinstance(d, dict):
            raise ApiError('defaults must be an object')
        _reject_unknown(d, DEFAULTS_KEYS, 'defaults')
        dd = {}
        if 'runtime' in d:
            dd['runtime'] = _runtime(d['runtime'], 'defaults.runtime')
        if 'branch' in d:
            dd['branch'] = _branch(d['branch'])
        _resource_fields(d, dd, ('workers', 'max_memory_mb', 'cpu_quota', 'container_port'))
        out['defaults'] = dd
    if 'cloudflare_config' in src:
        out['cloudflare_config'] = _abs_path(src['cloudflare_config'], 'cloudflare_config')
    if 'cloudflared_service' in src:
        v = src['cloudflared_service']
        if not isinstance(v, str) or not UNIT_RE.fullmatch(v):
            raise ApiError('cloudflared_service must be a systemd unit name')
        out['cloudflared_service'] = v
    if not out:
        raise ApiError('nothing to change')
    return out


# ── bridge to the ats CLI ──────────────────────────────────────────────────
def _tail(text, n=800):
    text = _redact((text or '').strip())
    return text[-n:]


def _parse_events(text):
    """NDJSON -> list of dict events. Non-JSON lines are ignored (ats must not print them)."""
    events = []
    for line in (text or '').splitlines():
        line = line.strip()
        if not line.startswith('{'):
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if isinstance(ev, dict):
            events.append(ev)
    return events


def _final_result(events):
    for ev in reversed(events):
        if ev.get('t') == 'result':
            return ev
    return None


def _bridge_error(error, code='failed', **extra):
    raw, _ = ats_command()
    return ApiError(error, code, bridge=True, command=raw, **extra)


def _signed(args, argv):
    """The arguments with who asked, for ATS's log. An ATS from before it kept one would refuse the extra field."""
    script = next((a for a in argv if a.endswith('.py')), None)
    if not script or not os.path.isfile(os.path.join(os.path.dirname(script), 'ats_oplog.py')):
        return args
    import access
    return dict(args, _actor=access.actor())


def _ready_answer(argv, op, payload, timeout):
    """What the ATS that is ready says (warm.py), for a question of a page. None: start ATS as always."""
    if not has_request_context() or request.method != 'GET':
        return None
    try:
        said = warm.ask('ats', argv, {'op': op, 'input': payload}, timeout)
    except TimeoutError:
        raise subprocess.TimeoutExpired(argv, timeout) from None
    if said:
        try:
            said = json.loads(said)
            if _final_result(_parse_events(said['out'])):
                return subprocess.CompletedProcess(argv, said['code'], said['out'], '')
        except (ValueError, KeyError, TypeError):
            pass
    warm.ready('ats', argv)
    return None


def get_ready():
    """Someone opens the page: what it asks for next comes from ATS, so that is loaded meanwhile."""
    import cluster_support
    argv = ats_command()[1]
    if argv and not cluster_support.CONTROL:                    # a Monitor for several servers has no ATS beside it
        warm.ready('ats', argv)


def ats_call(op, args=None, timeout=SYNC_TIMEOUT):
    """Run one ats op synchronously. Returns `data` or raises ApiError."""
    raw, argv = ats_command()
    if not argv:
        raise _bridge_error('ATS_CLI is empty or malformed', 'unreachable')
    payload = json.dumps(_signed(args or {}, argv))
    try:
        r = _ready_answer(argv, op, payload, timeout) or subprocess.run(argv + ['--api', op], input=payload, capture_output=True, text=True,
                                                                        timeout=timeout)
    except subprocess.TimeoutExpired:
        raise _bridge_error(f'ats {op} timed out after {timeout}s')
    except (FileNotFoundError, PermissionError, OSError) as e:
        raise _bridge_error(f'ats CLI could not be started: {e.strerror or e}', 'unreachable')
    res = _final_result(_parse_events(r.stdout))
    if res is None:
        detail = _tail(r.stderr) or _tail(r.stdout)
        raise _bridge_error('ats CLI returned no result' + (f' (exit {r.returncode})' if r.returncode else ''),
                            detail=detail)
    if res.get('ok') and r.returncode:
        raise _bridge_error('ats CLI exited unsuccessfully after reporting success', detail=_tail(r.stderr) or f'exit {r.returncode}')
    if res.get('ok'):
        data = res.get('data')
        return data if data is not None else {}
    code = res.get('code') if res.get('code') in HTTP_STATUS else 'failed'
    raise ApiError(_redact(str(res.get('error') or 'operation failed')), code)


# What an operation without a job of its own is about, so that it takes turns with the jobs for the same thing.
TESTS = 'system:restore-tests'          # test restores and fetches touch nothing live, so nobody's deploy waits for one
LOCKS = (('cloudflare.', 'system:cloudflare'), ('tunnels.', 'system:cloudflare'), ('databases.', 'system:databases'), ('settings.', 'system:settings'))
# Answers that hold a secret nobody can see again: given to whoever waits for them, never kept.
SHOWN_ONCE = {'databases.create', 'databases.secret', 'balance.credentials'}


def _sync(op, args=None, timeout=SYNC_TIMEOUT):
    if request.method == 'GET' or not getattr(g, 'job', None):
        return _ok(ats_call(op, args, timeout))
    args = args or {}
    name = next((str(args[k]) for k in ('name', 'service', 'domain', 'id', 'filename') if isinstance(args.get(k), (str, int))), 'server')
    lock = next((lock for start, lock in LOCKS if op.startswith(start)), name if op.startswith(('services.', 'operations.', 'webhook.', 'background.', 'preview.')) else 'system:' + op.split('.')[0])
    return _ok(run_job(op, name, args, lock))


def run_job(op, name, args, lock, argv=None):
    """Do something short as a job and wait for it: its data, an ApiError, or StillRunning when it takes longer than a request may."""
    jid = start_job(op, name, args, lock=lock, argv=argv, again=True)
    end, pause = time.monotonic() + JOB_ANSWER, 0.02
    while time.monotonic() < end:
        meta, result = _settle(_read_meta(jid))
        if meta['status'] != 'running':
            if result['ok']:
                return result['data']
            raise ApiError(result['error'], result['code'])
        time.sleep(pause)
        pause = min(pause * 1.4, 0.4)
    raise StillRunning(jid, op, name)


# ── detached jobs ──────────────────────────────────────────────────────────
_procs = {}  # job id -> Popen, only to reap children started by this worker


def jobs_dir():
    base = os.environ.get('ATS_MONITOR_JOBS_DIR') or os.path.join(tempfile.gettempdir(), 'ats-monitor-jobs')
    for candidate in ([base] if os.environ.get('ATS_MONITOR_JOBS_DIR') else [base, f'{base}-{os.geteuid()}']):
        os.makedirs(candidate, mode=0o700, exist_ok=True)
        st = os.stat(candidate)
        if st.st_uid == os.geteuid():
            os.chmod(candidate, 0o700)
            return candidate
    raise ApiError('jobs directory is not owned by the monitor user', 'failed')


@contextmanager
def _jobs_lock():
    with job_run.locked(jobs_dir()):
        yield


def _job_path(job_id, *parts):
    return os.path.join(jobs_dir(), job_id, *parts)


def _write_json(path, obj):
    tmp = f'{path}.{os.getpid()}.tmp'
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(obj, f)
    os.replace(tmp, path)


def _origin_server():
    from cluster_support import configured_node
    node = configured_node()
    return node['id'] if node else None


def _read_meta(job_id):
    try:
        with open(_job_path(job_id, 'meta.json')) as f:
            m = json.load(f)
        if not isinstance(m, dict) or (m.get('server_id') and m['server_id'] != _origin_server()):
            return None
        return m
    except (OSError, ValueError):
        return None


_proc_state = job_run.alive


def _start_ticks(pid):
    try:
        with open(f'/proc/{int(pid)}/stat') as f:
            return int(f.read().rsplit(')', 1)[-1].split()[19])
    except (OSError, ValueError, IndexError):
        return None


def _reap_children():
    for jid, p in list(_procs.items()):
        if p.poll() is not None:
            _procs.pop(jid, None)


def _read_log(job_id):
    """Bound displayed output while retaining a terminal result after large logs."""
    path = _job_path(job_id, 'log.ndjson')
    try:
        with open(path, 'rb') as f:
            size = os.fstat(f.fileno()).st_size
            data = f.read(MAX_LOG_BYTES)
            tail = b''
            if size > MAX_LOG_BYTES:
                f.seek(size - MAX_LOG_BYTES - 1)
                if f.read(1) != b'\n':
                    f.readline(MAX_LOG_BYTES)
                tail = f.read(MAX_LOG_BYTES)
    except OSError:
        return []
    text = data.decode('utf-8', 'replace')
    if size > MAX_LOG_BYTES:
        text = text.rsplit('\n', 1)[0]
    events = []
    for line in text.splitlines():
        if not line.strip(): continue
        try:
            ev = json.loads(line)
            if not isinstance(ev, dict): raise ValueError('Expected object')
        except ValueError:
            ev = {'t': 'log', 'm': line[:2000], 'lvl': 'warn'}
        if ev.get('t') == 'log': ev['m'] = _redact(str(ev.get('m', ''))[:8000])
        events.append(ev)
    if tail:
        result = None
        for line in tail.decode('utf-8', 'replace').splitlines():
            try: ev = json.loads(line)
            except ValueError: continue
            if isinstance(ev, dict) and ev.get('t') == 'result': result = ev
        if result is not None: events.append(result)
    return events


def _refresh(meta):
    return _settle(meta)[0]


def _ended(jid):
    """When a job ended: its last line was written then. It is settled when somebody looks, which can be hours later."""
    try:
        return datetime.fromtimestamp(os.path.getmtime(_job_path(jid, 'log.ndjson')), timezone.utc).isoformat(timespec='seconds')
    except OSError:
        return _now()


def _settle(meta):
    """(the job, its result): a running job is settled from its files. Idempotent and safe across workers. Only the one who
    settles it gets what is shown once."""
    if meta.get('status') != 'running':
        return meta, meta.get('result')
    jid = meta['id']
    _reap_children()
    alive = _proc_state(meta.get('pid'), meta.get('ticks'))
    res = _final_result(_read_log(jid))  # read after the liveness check: no lost-result race
    if res is None and alive:
        return meta, None
    if res is None:
        res = _interrupted(jid)
    full = kept = _clean_result(res)
    ended = _ended(jid)
    if meta.get('op') in SHOWN_ONCE and full['ok']:
        kept = {'ok': True, 'data': {'shown_once': True}}
        _forget_result(jid)
    meta = dict(meta, status='done' if res.get('ok') else 'failed', finished=ended, result=kept)
    _write_json(_job_path(jid, 'meta.json'), meta)
    return meta, full


def _interrupted(jid):
    """The result of a job whose process ended without one: the machine went off, or something killed it."""
    err = _tail(_read_text(_job_path(jid, 'stderr.log')))
    if not os.path.exists(_job_path(jid, 'began')):
        text = 'Interrupted before it started: the server went off, or its process was ended. Nothing was changed.'
    else:
        steps = _steps(_read_log(jid), False)
        done = [x['id'] for x in steps if x['state'] == 'done']
        during = [x['id'] for x in steps if x['state'] == 'start']
        text = 'ats process ended without a result: the server went off, or it was killed.' + \
               (f" Finished: {', '.join(done)}." if done else '') + (f" Not finished: {', '.join(during)}." if during else '') + \
               (f' {err}' if err else '')
    return {'t': 'result', 'ok': False, 'code': 'interrupted', 'error': text}


def _forget_result(jid):
    path = _job_path(jid, 'log.ndjson')
    lines = [line for line in _read_text(path, MAX_LOG_BYTES).splitlines() if '"t": "result"' not in line]
    lines.append(json.dumps({'t': 'result', 'ok': True, 'data': {'shown_once': True}}))
    tmp = f'{path}.{os.getpid()}.tmp'
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as f:
        f.write('\n'.join(lines) + '\n')
    os.replace(tmp, path)


def _clean_result(res):
    out = {'ok': bool(res.get('ok'))}
    if res.get('ok'):
        out['data'] = res.get('data') if res.get('data') is not None else {}
    else:
        out['code'] = res.get('code') if res.get('code') in HTTP_STATUS else 'failed'
        out['error'] = _redact(str(res.get('error') or 'operation failed'))
    return out


def _read_text(path, limit=8000):
    try:
        with open(path, 'rb') as f:
            return f.read(limit).decode('utf-8', 'replace')
    except OSError:
        return ''


def _steps(events, failed):
    order, state = [], {}
    for ev in events:
        if ev.get('t') == 'step' and isinstance(ev.get('id'), str):
            if ev['id'] not in state:
                order.append(ev['id'])
            state[ev['id']] = ev.get('state') if ev.get('state') in ('start', 'done', 'fail') else 'start'
    out = []
    for sid in order:
        st = state[sid]
        if failed and st == 'start':
            st = 'fail'
        out.append({'id': sid, 'state': st})
    return out


def _reap_old_jobs():
    root = jobs_dir()
    cutoff = time.time() - JOB_TTL
    for entry in os.listdir(root):
        if not JOB_ID_RE.fullmatch(entry):
            continue
        d = os.path.join(root, entry)
        try:
            if os.path.getmtime(os.path.join(d, 'meta.json')) < cutoff and \
               os.path.getmtime(d) < cutoff:
                meta = _read_meta(entry)
                if meta and meta.get('status') == 'running' and _proc_state(meta.get('pid'), meta.get('ticks')):
                    continue
                for f in os.listdir(d):
                    os.unlink(os.path.join(d, f))
                os.rmdir(d)
        except OSError:
            continue


SAFE_PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
_scope_tool = None          # None: not probed yet; '' : not available; else the systemd-run path


def _scope_prefix(jid):
    """Run a job in its own systemd scope, outside the Monitor's own unit. A job that restarts or updates the Monitor itself
    (from its own Manage tab) used to live in monitor.service's control group, so systemd killed it with the Monitor: its
    health check, rollback and result never ran. ATS runs package installs the same way. Without systemd, or without the
    right to create a scope (a non-root Monitor), the job starts directly as before; ATS_JOB_SCOPE=0 turns it off."""
    global _scope_tool
    if _scope_tool is None:
        _scope_tool = ''
        tool = shutil.which('systemd-run', path=SAFE_PATH)
        if tool and os.path.isdir('/run/systemd/system') and os.environ.get('ATS_JOB_SCOPE', '1') != '0':
            try:
                probe = subprocess.run([tool, '--scope', '--quiet', '--collect', '--', 'true'], capture_output=True,
                                       stdin=subprocess.DEVNULL, timeout=15)
                _scope_tool = tool if probe.returncode == 0 else ''
            except (OSError, subprocess.SubprocessError):
                _scope_tool = ''
    if not _scope_tool:
        return []
    return [_scope_tool, '--scope', '--quiet', '--collect', f'--unit=ats-job-{jid}', '--description=ATS Monitor job', '--']


def _asked():
    """The id the Monitor gave the job of this request (remote_host.py), once: a request starts one job."""
    if not has_request_context() or not getattr(g, 'job', None):
        return None
    jid, g.job = g.job, None
    return jid


def start_job(op, name, args, lock=None, *, argv=None, again=False):
    """Start `<ATS_CLI> --api op`, or the program `argv`, detached; returns the job id. `lock` is what the job is about: `name` for
    a service; system jobs pass their own ("system:docker"), so they never collide with a service of that name.

    A job with an id of the Monitor's waits for its turn while others with the same lock run; only the same operation again is
    refused with 409, unless `again` (two changes of a setting are two changes). Without such an id, 409 if one runs at all."""
    lock = lock or name
    asked = _asked()
    raw, ats = ats_command()
    if not argv and not ats:
        raise _bridge_error('ATS_CLI is empty or malformed', 'unreachable')
    _reap_old_jobs()
    _reap_children()
    with _jobs_lock():
        if asked and os.path.isdir(_job_path(asked)):
            return asked                                        # the same request twice at the same moment
        for entry in os.listdir(jobs_dir()):
            if not JOB_ID_RE.fullmatch(entry):
                continue
            m = _read_meta(entry)
            if m and m.get('lock', m.get('name')) == lock and m.get('status') == 'running' and (not asked or m.get('op') == op and m.get('name') == name and not again):
                m = _refresh(m)
                if m.get('status') == 'running':
                    raise ApiError(f'a job is already running for {name} ({m.get("op")})', 'busy', job_id=entry)
        jid = asked or uuid.uuid4().hex[:16]
        d = _job_path(jid)
        os.makedirs(d, mode=0o700)
        args_path = os.path.join(d, 'args.json')
        fd = os.open(args_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as f:
            json.dump({} if argv else _signed(args, ats), f)
        meta = {'server_id': _origin_server(), 'id': jid, 'op': op, 'name': name, 'lock': lock, 'status': 'running', 'started': _now(),
                'order': time.time_ns(), 'turns': bool(asked), 'finished': None, 'pid': None, 'ticks': None, 'result': None}
        try:
            with open(args_path, 'rb') as stdin, \
                 open(os.path.join(d, 'log.ndjson'), 'ab') as out, \
                 open(os.path.join(d, 'stderr.log'), 'ab') as err:
                # systemd-run --scope registers the scope and then becomes job_run.py, which becomes the ATS command: one PID.
                program = (argv or ats)[0]
                if not (os.access(program, os.X_OK) if '/' in program else shutil.which(program)):
                    raise FileNotFoundError(2, 'No such file or directory')       # said here and at once, not by the job
                runner = [sys.executable, os.path.abspath(job_run.__file__), d, 'command' if argv else 'ats', '--']
                proc = subprocess.Popen(_scope_prefix(jid) + runner + (argv or ats + ['--api', op]), stdin=stdin, stdout=out, stderr=err,
                                        close_fds=True, start_new_session=True)
        except OSError as e:
            _write_json(os.path.join(d, 'meta.json'), dict(meta, status='failed', finished=_now(), result={
                'ok': False, 'code': 'unreachable', 'error': f'ats CLI could not be started: {e.strerror or e}'}))
            raise _bridge_error(f'ats CLI could not be started: {e.strerror or e}', 'unreachable')
        finally:
            try:
                os.unlink(args_path)  # the child holds its own fd; do not leave env/secrets on disk
            except OSError:
                pass
        _procs[jid] = proc
        meta['pid'] = proc.pid
        meta['ticks'] = _start_ticks(proc.pid)
        _write_json(os.path.join(d, 'meta.json'), meta)
    return jid


def _state(meta):
    """'queued' is only said to a Monitor that gives its jobs an id: an older one would take it for an end."""
    return 'queued' if meta.get('status') == 'running' and meta.get('turns') and not os.path.exists(_job_path(meta['id'], 'began')) else meta['status']


def _job_response(meta, since):
    meta, result = _settle(meta)
    events = _read_log(meta['id'])
    window = events[since:since + MAX_POLL_LINES]
    failed = meta.get('status') == 'failed'
    return {'server_id':meta.get('server_id'), 'id': meta['id'], 'op': meta['op'], 'name': meta['name'], 'status': _state(meta),
            'started': meta['started'], 'finished': meta.get('finished'),
            'lines': window, 'next': since + len(window), 'steps': _steps(events, failed),
            'result': result}


def _job_accepted(jid, op, name):
    return _ok({'job_id': jid, 'op': op, 'name': name}, 202)


@bp.app_errorhandler(StillRunning)
def _still_running(e):
    jid, op, name = e.job
    return _ok({'job_id': jid, 'op': op, 'name': name, 'pending': True}, 202)


# ── settings, dependencies, helpers ────────────────────────────────────────
@bp.route('/settings', methods=['GET'])
def settings_get():
    return _sync('settings.get')


@bp.route('/settings', methods=['PUT'])
def settings_put():
    return _sync('settings.set', _validate_settings(_body()))


@bp.route('/dependencies')
def dependencies():
    deps = ats_call('system.dependencies')
    # What docker.info says is part of the same answer. Asking for both started every program twice.
    docker, access = (deps.get(key) if isinstance(deps.get(key), dict) else {} for key in ('docker', 'docker_access'))
    docker = {'available': docker.get('ok'), 'version': docker.get('version'), 'access': access.get('ok'), 'hint': access.get('hint')} if docker else None
    return _ok({'dependencies': deps, 'docker': docker})


@bp.route('/dependencies/install', methods=['POST'])
def dependency_install():
    src = _body()
    _reject_unknown(src, {'name'}, 'install')
    name = src.get('name')
    if name not in INSTALLABLE:
        raise ApiError('only ' + ', '.join(INSTALLABLE) + ' can be installed from here')
    return _job_accepted(start_job('system.install', name, {'name': name}, lock='system:' + name), 'system.install', name)


@bp.route('/docker/space')
def docker_space():
    """What Docker takes on this server, and what ATS can clear of what its own builds left."""
    return _sync('docker.space.get', timeout=100)


@bp.route('/docker/space', methods=['PUT'])
def docker_space_set():
    src = _body()
    _reject_unknown(src, {'on', 'days'}, 'Docker space')
    if not src:
        raise ApiError('give on, days or both')
    args = {}
    if 'on' in src:
        args['on'] = _bool(src['on'], 'on')
    if 'days' in src:
        args['days'] = _int(src['days'], 'days', 1, 90)
    return _sync('docker.tidy.set', args, timeout=100)


@bp.route('/docker/space/clear', methods=['POST'])
def docker_space_clear():
    _reject_unknown(_body(), set(), 'Docker space')
    return _job_accepted(start_job('docker.tidy', 'docker', {}, lock='system:docker-space'), 'docker.tidy', 'docker')


@bp.route('/linux/updates')
def linux_updates():
    """The Linux updates that wait on this server, and which of them are security updates."""
    return _sync('linux.updates.get', timeout=100)


@bp.route('/linux/updates/<what>', methods=['POST'])
def linux_updates_do(what):
    src = _body()
    if what not in ('check', 'install', 'restart'):
        raise ApiError('not found', 'notfound')
    _reject_unknown(src, {'what'} if what == 'install' else set(), 'Linux updates')
    args = {}
    if what == 'install':
        args['what'] = src.get('what', 'security')
        if args['what'] not in ('security', 'all'):
            raise ApiError('what must be security or all')
    op = 'linux.updates.' + what
    return _job_accepted(start_job(op, 'Linux updates', args, lock='system:linux'), op, 'Linux updates')


@bp.route('/soon')
def soon():
    """The "Back soon" page that visitors get while a site on this server is down."""
    return _sync('soon.get')


@bp.route('/soon', methods=['PUT'])
def soon_set():
    src = _body()
    _reject_unknown(src, {'on'}, 'Back soon page')
    return _sync('soon.set', {'on': _bool(src.get('on'), 'on')}, timeout=60)


@bp.route('/domains/check')
def domains_check():
    return _sync('domains.check', {'domain': _host(request.args.get('domain', ''))})


@bp.route('/ports/suggest')
def ports_suggest():
    return _sync('ports.suggest')


# ── services ───────────────────────────────────────────────────────────────
@bp.route('/services', methods=['GET'])
def services_list():
    return _sync('services.list')


def _github(src):
    """A repository picked from GitHub arrives as `github_repo`: swap in the real clone URL (with the connected token for a private
    repository). Done here for this Monitor's own server; for a Global it was already done before the request was forwarded."""
    if isinstance(src, dict) and 'github_repo' in src:
        import github_api
        try:
            return github_api.apply_to_body(src)
        except github_api.GithubError as error:
            raise ApiError(str(error), {'not_connected': 'conflict', 'busy': 'busy'}.get(error.code, error.code if error.code in HTTP_STATUS else 'failed'))
    return src


@bp.route('/services', methods=['POST'])
def services_deploy():
    args = _validate_deploy(_github(_body()))
    return _job_accepted(start_job('services.deploy', args['name'], args), 'services.deploy', args['name'])


@bp.route('/repo/inspect', methods=['POST'])
def repo_inspect():
    """Look at a repository before deploying it (runtime, ports, database). The server clones it shallowly and reads it; nothing runs."""
    src = _github(_body())
    _reject_unknown(src, {'repo_url', 'branch', 'name'}, 'inspection')
    if not src.get('repo_url'):
        raise ApiError('repo_url is required')
    args = {'repo_url': _repo(src['repo_url'])}
    if src.get('branch') not in (None, ''):
        args['branch'] = _branch(src['branch'])
    if src.get('name') not in (None, ''):
        args['name'] = _name(src['name'])
    return _sync('repo.inspect', args, timeout=200)


@bp.route('/services/<name>', methods=['GET'])
def service_get(name):
    return _sync('services.get', {'name': _name(name)})


@bp.route('/services/<name>', methods=['PATCH'])
def service_patch(name):
    patch = _validate_patch(_body())
    return _sync('services.config.set', dict(patch, name=_name(name)))


@bp.route('/services/<name>', methods=['DELETE'])
def service_delete(name):
    name = _name(name)
    src = _body()
    _reject_unknown(src, {'confirm', 'delete_files', 'delete_backups', 'backup_first'}, 'delete')
    if src.get('confirm') != name:
        raise ApiError('type the service name to confirm deletion')
    args = {'name': name, 'confirm': name, 'delete_files': True, 'delete_backups': False, 'backup_first': False}
    for k in ('delete_files', 'delete_backups', 'backup_first'):
        if k in src:
            args[k] = _bool(src[k], k)
    # Always a job: the steps are streamed to the UI and a slow Cloudflare restart cannot hit a request timeout.
    return _job_accepted(start_job('services.delete', name, args), 'services.delete', name)


@bp.route('/services/<name>/redeploy', methods=['POST'])
def service_redeploy(name):
    name = _name(name)
    src = _github(_body())
    _reject_unknown(src, {'repo_url', 'branch'}, 'redeploy')
    if not src.get('repo_url'):
        raise ApiError('repo_url is required')
    args = {'name': name, 'repo_url': _repo(src['repo_url'])}
    if src.get('branch') not in (None, ''):
        args['branch'] = _branch(src['branch'])
    return _job_accepted(start_job('services.redeploy', name, args), 'services.redeploy', name)


@bp.route('/services/<name>/build', methods=['POST'])
def service_build(name):
    """Change how a service is built and started, and do it. ATS builds beside the running version, which stays when that fails."""
    name = _name(name)
    src = _body()
    _reject_unknown(src, BUILD_KEYS | {'container_port'}, 'build')
    args = dict(_build_fields(src), name=name)
    if 'container_port' in src:                             # Compose only; none: the Compose file says it
        args['container_port'] = None if src['container_port'] in (None, '') else _int(src['container_port'], 'container_port')
    return _job_accepted(start_job('services.build', name, args), 'services.build', name)


@bp.route('/services/<name>/action', methods=['POST'])
def service_action(name):
    name = _name(name)
    src = _body()
    _reject_unknown(src, {'action'}, 'action')
    action = src.get('action')
    if action not in ACTIONS:
        raise ApiError('action must be one of: ' + ', '.join(ACTIONS))
    args = {'name': name, 'action': action}
    if action in JOB_ACTIONS:
        return _job_accepted(start_job('services.action', name, args), 'services.action', name)
    return _sync('services.action', args)


def _log_source(source):
    if source not in LOG_SOURCES and not (isinstance(source, str) and source.startswith('job:') and JOB_NAME_RE.fullmatch(source[4:])):
        raise ApiError('source must be one of: ' + ', '.join(LOG_SOURCES) + ', or job: and the name of a job')
    return source


# ── the app store (ATS docs/app-store.md) ───────────────────────────────────
# For administrators: an app runs a program from somebody else and may be given a folder of the server to read.
@bp.route('/store/apps')
def store_apps():
    return _sync('store.list')


@bp.route('/store/apps', methods=['POST'])
def store_install():
    src = _body()
    _reject_unknown(src, {'app', 'name', 'domain', 'folders', 'private'}, 'app')
    if not isinstance(src.get('app'), str) or not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,40}', src['app']):
        raise ApiError('app must be the name of an app in the store')
    args = {'app': src['app'], 'name': _name(src.get('name')), 'domain': _host(src.get('domain'))}
    if src.get('folders'):
        args['folders'] = _folders(src['folders'])
    if src.get('private'):
        args['private'] = {'people': _people((src['private'] if isinstance(src['private'], dict) else {}).get('people'))}
    return _job_accepted(start_job('store.install', args['name'], args), 'store.install', args['name'])


@bp.route('/store/installed/<name>/update', methods=['POST'])
def store_update(name):
    name = _name(name)
    return _job_accepted(start_job('store.update', name, {'name': name}), 'store.update', name)


@bp.route('/store/installed/<name>/folders', methods=['PUT'])
def store_folders(name):
    src = _body()
    _reject_unknown(src, {'folders'}, 'app')
    return _sync('store.folders', {'name': _name(name), 'folders': _folders(src.get('folders'))}, timeout=150)


def _folders(value):
    if not isinstance(value, dict) or len(value) > 5 or not all(re.fullmatch(r'[A-Z_]{1,30}', str(k)) and isinstance(v, str) and len(v) <= 300 for k, v in value.items()):
        raise ApiError('folders must give a folder of the server for each one the app asks for')
    return value


def _people(people):
    if not isinstance(people, list) or len(people) > 50 or not all(isinstance(p, dict) and set(p) <= {'name', 'password'} and all(isinstance(v, str) and len(v) <= 200 for v in p.values()) for p in people):
        raise ApiError('people must be a list of names and passwords')
    return people


# ── private sites (ATS docs/private-sites.md) ────────────────────────────────
@bp.route('/services/<name>/private')
def private_get(name):
    """Who may open the site. Names only: no password, and nothing it could be found from."""
    return _sync('private.get', {'name': _name(name)})


@bp.route('/services/<name>/private', methods=['PUT'])
def private_set(name):
    name, src = _name(name), _body()
    _reject_unknown(src, {'on', 'people', 'open'}, 'sign-in')
    args = {'name': name, 'on': _bool(src.get('on'), 'on')}
    if 'people' in src:
        args['people'] = _people(src['people'])
    if 'open' in src:
        if not isinstance(src['open'], list) or len(src['open']) > 20 or not all(isinstance(x, str) and len(x) <= 200 for x in src['open']):
            raise ApiError('open must be a list of up to 20 addresses')
        args['open'] = src['open']
    return _job_accepted(start_job('private.set', name, args), 'private.set', name)


# ── test copies (ATS docs/test-copies.md) ───────────────────────────────────
# A copy is always reached through its service, so who may manage the service may manage its copies, and nobody else. ATS checks that they
# belong together.
PREVIEW_KEYS = {'branch', 'pull', 'data', 'days', 'env', 'without'}


@bp.route('/services/<name>/tests')
def previews_list(name):
    return _sync('preview.list', {'name': _name(name)})


@bp.route('/services/<name>/tests-plan')
def previews_plan(name):
    """What a test copy would be like: branches, variables, size. Changes nothing."""
    return _sync('preview.plan', {'name': _name(name)})


@bp.route('/services/<name>/tests', methods=['POST'])
def preview_new(name):
    name, src = _name(name), _body()
    _reject_unknown(src, PREVIEW_KEYS, 'test copy')
    args = {'name': name}
    if (src.get('branch') in (None, '')) == (src.get('pull') in (None, '')):
        raise ApiError('Give a branch or the number of a pull request')
    if src.get('pull') not in (None, ''):
        args['pull'] = _int(src['pull'], 'pull', 1, 9999999)
    else:
        args['branch'] = _branch(src['branch'])
    if 'data' in src:
        if src['data'] not in ('copy', 'empty'):
            raise ApiError('data must be copy or empty')
        args['data'] = src['data']
    if 'days' in src:
        args['days'] = _int(src['days'], 'days', 1, 30)
    if src.get('env'):
        args['env'] = _env(src['env'])
    if 'without' in src:
        if not isinstance(src['without'], list) or len(src['without']) > 200 or not all(isinstance(x, str) and ENV_KEY_RE.fullmatch(x) for x in src['without']):
            raise ApiError('without must list names of variables')
        args['without'] = src['without']
    return _job_accepted(start_job('preview.create', name, args), 'preview.create', name)


@bp.route('/services/<name>/tests/<copy>', methods=['PATCH'])
def preview_extend(name, copy):
    src = _body()
    _reject_unknown(src, {'days'}, 'test copy')
    return _sync('preview.extend', {'name': _name(name), 'copy': _name(copy), 'days': _int(src.get('days'), 'days', 1, 30)})


@bp.route('/services/<name>/tests/<copy>', methods=['DELETE'])
def preview_delete(name, copy):
    name = _name(name)
    return _job_accepted(start_job('preview.delete', name, {'name': name, 'copy': _name(copy)}), 'preview.delete', name)


@bp.route('/services/<name>/tests/<copy>/update', methods=['POST'])
def preview_update(name, copy):
    name = _name(name)
    return _job_accepted(start_job('preview.update', name, {'name': name, 'copy': _name(copy)}), 'preview.update', name)


@bp.route('/services/<name>/tests/<copy>/logs')
def preview_logs(name, copy):
    source = _log_source(request.args.get('source', 'stderr'))
    return _sync('preview.logs', {'name': _name(name), 'copy': _name(copy), 'source': source, 'lines': _int(request.args.get('lines', '200'), 'lines', 1, 2000)})


# ── workers and scheduled tasks (ATS docs/background.md) ────────────────────
JOB_KEYS = {'kind', 'command', 'enabled', 'schedule', 'timezone', 'timeout_minutes', 'catch_up'}
BACKGROUND_ACTIONS = ('start', 'stop', 'restart', 'run', 'cancel', 'pause', 'resume')


def _job_name(value):
    if not isinstance(value, str) or not JOB_NAME_RE.fullmatch(value):
        raise ApiError('Name the job with small letters, digits and dashes, up to 31')
    return value


def _line(src, key, most):
    if not isinstance(src[key], str) or len(src[key]) > most or re.search(r'[\x00-\x1f\x7f]', src[key]):
        raise ApiError(f'{key} must be one line of text')
    return src[key].strip()


def _job_fields(src):
    out = {}
    if 'kind' in src:
        if src['kind'] not in ('worker', 'task'):
            raise ApiError('kind must be worker or task')
        out['kind'] = src['kind']
    for key, most in (('command', 500), ('schedule', 100), ('timezone', 64)):
        if key in src:
            out[key] = _line(src, key, most)
    if 'timeout_minutes' in src:
        out['timeout_minutes'] = _int(src['timeout_minutes'], 'timeout_minutes', 1, 1440)
    for key in ('enabled', 'catch_up'):
        if key in src:
            if not isinstance(src[key], bool):
                raise ApiError(f'{key} must be true or false')
            out[key] = src[key]
    return out


@bp.route('/services/<name>/background', methods=['GET'])
def background_list(name):
    return _sync('background.list', {'name': _name(name)})


@bp.route('/services/<name>/background', methods=['POST'])
def background_new(name):
    name, src = _name(name), _body()
    _reject_unknown(src, JOB_KEYS | {'job'}, 'job')
    return _sync('background.save', dict(_job_fields(src), name=name, job=_job_name(src.get('job')), new=True))


@bp.route('/services/<name>/background/<job>', methods=['PATCH'])
def background_edit(name, job):
    name, src = _name(name), _body()
    _reject_unknown(src, JOB_KEYS, 'job')
    return _sync('background.save', dict(_job_fields(src), name=name, job=_job_name(job)))


@bp.route('/services/<name>/background/<job>', methods=['DELETE'])
def background_delete(name, job):
    return _sync('background.delete', {'name': _name(name), 'job': _job_name(job)})


@bp.route('/services/<name>/background/<job>/action', methods=['POST'])
def background_action(name, job):
    src = _body()
    _reject_unknown(src, {'action'}, 'action')
    if src.get('action') not in BACKGROUND_ACTIONS:
        raise ApiError('action must be one of: ' + ', '.join(BACKGROUND_ACTIONS))
    return _sync('background.action', {'name': _name(name), 'job': _job_name(job), 'action': src['action']})


@bp.route('/services/<name>/background-times')
def background_preview(name):
    """The next times of a schedule, for the form."""
    given = {'schedule': request.args.get('schedule', ''), 'timezone': request.args.get('timezone', 'UTC')}
    return _sync('background.preview', dict(name=_name(name), schedule=_line(given, 'schedule', 100), timezone=_line(given, 'timezone', 64)))


@bp.route('/services/<name>/logs', methods=['GET'])
def service_logs(name):
    name = _name(name)
    source = _log_source(request.args.get('source', 'stdout'))
    args = {'name': name, 'source': source, 'lines': _int(request.args.get('lines', '300'), 'lines', 1, 5000)}
    grep = request.args.get('grep', '')
    if len(grep) > 200 or '\x00' in grep:
        raise ApiError('grep filter is too long')
    if grep:
        args['grep'] = grep
    return _sync('services.logs', args)


@bp.route('/services/<name>/logs/clear', methods=['POST'])
def service_logs_clear(name):
    name = _name(name)
    source = _log_source(_body().get('source'))
    if source == 'journal':
        raise ApiError('The journal cannot be cleared')
    return _sync('services.logs.clear', {'name': name, 'source': source})


@bp.route('/services/<name>/status')
def service_status(name):
    return _sync('services.status_text', {'name': _name(name)})


@bp.route('/services/<name>/resources')
def service_resources(name):
    return _sync('services.resources', {'name': _name(name)})


# ── backups ────────────────────────────────────────────────────────────────
@bp.route('/backups', methods=['GET'])
def backups_list():
    n = request.args.get('name')
    return _sync('backups.list', {'name': _name(n)} if n else {})


@bp.route('/backups', methods=['POST'])
def backups_create():
    src = _body()
    _reject_unknown(src, {'name', 'gdrive'}, 'backup')
    name = _name(src.get('name'))
    args = {'name': name, 'gdrive': _bool(src.get('gdrive', False), 'gdrive')}
    return _job_accepted(start_job('backups.create', name, args), 'backups.create', name)


@bp.route('/backups/part', methods=['GET'])
def backups_part():
    """One 2 MiB part of a local backup (base64), for the Monitor to copy it off this server (backups through the Monitor)."""
    name = request.args.get('filename', '')
    if not FILENAME_RE.fullmatch(name):
        raise ApiError('invalid backup filename')
    return _sync('backups.read', {'filename': name, 'index': _int(request.args.get('index', '0'), 'index', 0, 20000)}, timeout=120)


@bp.route('/backups/restore', methods=['POST'])
def backups_restore():
    src = _body()
    _reject_unknown(src, {'name', 'filename', 'source'}, 'restore')
    name = _name(src.get('name'))
    if not isinstance(src.get('filename'), str) or not FILENAME_RE.fullmatch(src['filename']):
        raise ApiError('filename is not valid')
    if src.get('source') not in BACKUP_SOURCES:
        raise ApiError('source must be local or gdrive')
    args = {'name': name, 'filename': src['filename'], 'source': src['source']}
    return _job_accepted(start_job('backups.restore', name, args), 'backups.restore', name)


@bp.route('/backups/tests', methods=['GET'])
def backups_tests():
    """What was backed up here, and when a test restore last showed that it comes back."""
    n = request.args.get('name')
    return _sync('backups.tests.list', {'name': _name(n)} if n else {})


@bp.route('/backups/tests', methods=['PUT'])
def backups_tests_set():
    src = _body()
    _reject_unknown(src, {'every'}, 'test restores')
    if src.get('every') not in ('day', 'week', 'off'):
        raise ApiError('every must be day, week or off')
    return _sync('backups.tests.set', {'every': src['every']})


@bp.route('/backups/key', methods=['POST'])
def backups_key():
    """This server's own backup key, or one more key for it to open older copies with. Asked directly, never as a job: a job is a file."""
    src = _body()
    _reject_unknown(src, {'key'}, 'backup key')
    if 'key' not in src:
        return _sync('backups.key')
    if not isinstance(src['key'], str) or not re.fullmatch('[0-9a-f]{64}', src['key']):
        raise ApiError('key is not valid')
    return _sync('backups.key.add', {'key': src['key']})


def _ticket(value):
    if not isinstance(value, str) or not re.fullmatch('[0-9a-f]{32}', value):
        raise ApiError('ticket is not valid')
    return value


@bp.route('/backups/fetch', methods=['POST'])
def backups_fetch():
    """Take a backup the Monitor is giving back (backup_vault.py) into this service's list."""
    src = _body()
    _reject_unknown(src, {'name', 'ticket'}, 'fetch')
    name = _name(src.get('name'))
    return _job_accepted(start_job('backups.fetch', name, {'name': name, 'ticket': _ticket(src.get('ticket'))}, lock=TESTS), 'backups.fetch', name)


@bp.route('/backups', methods=['DELETE'])
def backups_delete():
    src = _body()
    _reject_unknown(src, {'id', 'filename', 'source'}, 'backup delete')
    if 'id' in src:
        bid = src['id']
        if isinstance(bid, bool) or not (isinstance(bid, int) or (isinstance(bid, str) and BACKUP_ID_RE.fullmatch(bid))):
            raise ApiError('id is not valid')
        return _sync('backups.delete', {'id': bid})
    if not isinstance(src.get('filename'), str) or not FILENAME_RE.fullmatch(src['filename']):
        raise ApiError('filename is not valid')
    if src.get('source') not in BACKUP_SOURCES:
        raise ApiError('source must be local or gdrive')
    return _sync('backups.delete', {'filename': src['filename'], 'source': src['source']})


# ── webhook ────────────────────────────────────────────────────────────────
@bp.route('/services/<name>/webhook', methods=['GET'])
def webhook_get(name):
    return _sync('webhook.get', {'name': _name(name)})


@bp.route('/services/<name>/webhook', methods=['POST'])
def webhook_set(name):
    name = _name(name)
    src = _body()
    _reject_unknown(src, {'auto_update', 'rotate_secret'}, 'webhook')
    args = {'name': name}
    for k in ('auto_update', 'rotate_secret'):
        if k in src:
            args[k] = _bool(src[k], k)
    if len(args) == 1:
        raise ApiError('nothing to change')
    return _sync('webhook.set', args)


@bp.route('/pushes/heads', methods=['GET'])
def push_heads():
    """The newest commit on the branch each named service follows, and whether this server has it (the Monitor looks for missed pushes)."""
    names = [_name(n) for n in request.args.get('names', '').split(',') if n]
    if not 1 <= len(names) <= 10:
        raise ApiError('name 1 to 10 services')
    return _sync('push.heads', {'names': names}, timeout=60)


@bp.route('/services/<name>/webhook/test', methods=['POST'])
def webhook_test(name):
    name = _name(name)
    return _job_accepted(start_job('webhook.test', name, {'name': name}), 'webhook.test', name)


# ── cloudflare ─────────────────────────────────────────────────────────────
def _tunnel_query():
    """The tunnel a Cloudflare request is about (?tunnel=), or {} for the server's default tunnel."""
    value = request.args.get('tunnel')
    return {'tunnel': _tunnel(value)} if value else {}


def _tunnel_body(src, args):
    if src.get('tunnel') not in (None, ''):
        args['tunnel'] = _tunnel(src['tunnel'])
    return args


@bp.route('/cloudflare', methods=['GET'])
def cloudflare_status():
    return _sync('cloudflare.status', _tunnel_query())


@bp.route('/cloudflare/config', methods=['GET'])
def cloudflare_config_get():
    return _sync('cloudflare.config.get', _tunnel_query())


@bp.route('/cloudflare/config', methods=['PUT'])
def cloudflare_config_set():
    src = _body()
    _reject_unknown(src, {'content', 'base_sha256', 'restart', 'tunnel'}, 'Cloudflare config')
    content, base = src.get('content'), src.get('base_sha256')
    if not isinstance(content, str) or '\x00' in content:
        raise ApiError('content must be text')
    if len(content.encode()) > MAX_BODY - 4096:
        raise ApiError('the Cloudflare config is too large to save from here')
    if not isinstance(base, str) or not re.fullmatch('[0-9a-f]{64}', base):
        raise ApiError('base_sha256 is required: reload the file and try again')
    args = _tunnel_body(src, {'content': content, 'base_sha256': base, 'restart': _bool(src['restart'], 'restart') if 'restart' in src else True})
    return _job_accepted(start_job('cloudflare.config.set', 'cloudflare', args, lock='system:cloudflare'), 'cloudflare.config.set', 'cloudflare')


@bp.route('/cloudflare/backups', methods=['GET'])
def cloudflare_backups():
    return _sync('cloudflare.config.backups', _tunnel_query())


@bp.route('/cloudflare/restore', methods=['POST'])
def cloudflare_restore():
    src = _body()
    _reject_unknown(src, {'name', 'base_sha256', 'restart', 'tunnel'}, 'Cloudflare restore')
    name, base = src.get('name'), src.get('base_sha256')
    if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9._-]{1,120}\.bak-\d{8}-\d{6}', name):
        raise ApiError('choose one of the listed backups')
    if not isinstance(base, str) or not re.fullmatch('[0-9a-f]{64}', base):
        raise ApiError('base_sha256 is required: reload the file and try again')
    args = _tunnel_body(src, {'name': name, 'base_sha256': base, 'restart': _bool(src['restart'], 'restart') if 'restart' in src else True})
    return _job_accepted(start_job('cloudflare.config.restore', 'cloudflare', args, lock='system:cloudflare'), 'cloudflare.config.restore', 'cloudflare')


@bp.route('/cloudflare/sync', methods=['POST'])
def cloudflare_sync():
    src = _body()
    _reject_unknown(src, {'remove_orphans', 'tunnel'}, 'sync')
    args = {'remove_orphans': _bool(src['remove_orphans'], 'remove_orphans')} if 'remove_orphans' in src else {}
    return _sync('cloudflare.sync', _tunnel_body(src, args), timeout=200)


# ── Cloudflare DNS records (the API token lives on the ATS server, never here and never in a response) ──
CF_TOKEN_RE = re.compile(r'[A-Za-z0-9_-]{20,128}')


@bp.route('/cloudflare/dns', methods=['GET'])
def cloudflare_dns_get():
    return _sync('cloudflare.dns.get')


@bp.route('/cloudflare/dns', methods=['PUT'])
def cloudflare_dns_set():
    src = _body()
    _reject_unknown(src, {'token'}, 'Cloudflare DNS')
    token = src.get('token')
    if not isinstance(token, str) or not CF_TOKEN_RE.fullmatch(token.strip()):
        raise ApiError('That does not look like a Cloudflare API token (20-128 letters, digits, - or _)')
    return _sync('cloudflare.dns.set', {'token': token.strip()}, timeout=60)


@bp.route('/cloudflare/dns', methods=['DELETE'])
def cloudflare_dns_clear():
    return _sync('cloudflare.dns.clear')


@bp.route('/cloudflare/dns/check', methods=['POST'])
def cloudflare_dns_check():
    _reject_unknown(_body(), set(), 'DNS check')
    return _sync('cloudflare.dns.check', timeout=120)


@bp.route('/cloudflare/restart', methods=['POST'])
def cloudflare_restart():
    src = _body()
    _reject_unknown(src, {'tunnel'}, 'restart')
    return _sync('cloudflare.restart', _tunnel_body(src, {}), timeout=200)


# ── Cloudflare accounts and tunnels (ats_tunnels.py on the server; tokens stay there and are never returned) ──
TUNNEL_ACTIONS = ('start', 'stop', 'restart')
LABEL_RE = re.compile(r'^[^\x00-\x1f\x7f]{1,60}$')


def _cf_token(value):
    if not isinstance(value, str) or not CF_TOKEN_RE.fullmatch(value.strip()):
        raise ApiError('That does not look like a Cloudflare API token (20-128 letters, digits, - or _)')
    return value.strip()


def _account(value, field='account'):
    if not isinstance(value, str) or not ACCOUNT_RE.fullmatch(value):
        raise ApiError(f'{field} must be one of the Cloudflare accounts added on this server')
    return value


def _account_fields(src, out):
    if src.get('account_id') not in (None, ''):
        if not isinstance(src['account_id'], str) or not CF_ACCOUNT_RE.fullmatch(src['account_id']):
            raise ApiError('account_id must be a Cloudflare account ID (32 hex characters)')
        out['account_id'] = src['account_id']
    if src.get('label') not in (None, ''):
        if not isinstance(src['label'], str) or not LABEL_RE.fullmatch(src['label'].strip()):
            raise ApiError('label must be 1 to 60 printable characters')
        out['label'] = src['label'].strip()
    return out


@bp.route('/tunnels', methods=['GET'])
def tunnels_list():
    return _sync('tunnels.list', {'status': request.args.get('status') in ('1', 'true')}, timeout=90)


@bp.route('/tunnels/<ident>', methods=['GET'])
def tunnels_get(ident):
    return _sync('tunnels.get', {'id': _tunnel(ident, 'id')}, timeout=60)


@bp.route('/tunnels', methods=['POST'])
def tunnels_create():
    src = _body()
    _reject_unknown(src, {'name', 'account', 'default'}, 'tunnel')
    args = {'name': _tunnel(src.get('name'), 'name'), 'account': _account(src.get('account'))}
    if 'default' in src:
        args['default'] = _bool(src['default'], 'default')
    return _job_accepted(start_job('tunnels.create', args['name'], args, lock='system:cloudflare'), 'tunnels.create', args['name'])


@bp.route('/tunnels/setup', methods=['POST'])
def tunnels_setup():
    """First run: add the account and create the server's first tunnel in one go."""
    src = _body()
    _reject_unknown(src, {'token', 'account_id', 'label', 'name', 'account'}, 'tunnel setup')
    args = {'name': _tunnel(src.get('name') or 'ats', 'name')}
    if src.get('account'):
        args['account'] = _account(src['account'])
    else:
        args['token'] = _cf_token(src.get('token'))
        _account_fields(src, args)
    return _job_accepted(start_job('tunnels.setup', args['name'], args, lock='system:cloudflare'), 'tunnels.setup', args['name'])


@bp.route('/tunnels/adopt', methods=['POST'])
def tunnels_adopt():
    src = _body()
    _reject_unknown(src, {'config', 'service', 'name', 'account', 'default'}, 'tunnel')
    args = {'config': _abs_path(src.get('config'), 'config')}
    service = src.get('service')
    if not isinstance(service, str) or not UNIT_RE.fullmatch(service):
        raise ApiError('service must be a systemd unit name')
    args['service'] = service
    if src.get('name') not in (None, ''):
        args['name'] = _tunnel(src['name'], 'name')
    if src.get('account') not in (None, ''):
        args['account'] = _account(src['account'])
    if 'default' in src:
        args['default'] = _bool(src['default'], 'default')
    return _sync('tunnels.adopt', args)


@bp.route('/tunnels/<ident>', methods=['PATCH'])
def tunnels_rename(ident):
    src = _body()
    _reject_unknown(src, {'name'}, 'tunnel')
    return _sync('tunnels.rename', {'id': _tunnel(ident, 'id'), 'name': _tunnel(src.get('name'), 'name')})


@bp.route('/tunnels/<ident>/account', methods=['POST'])
def tunnels_account(ident):
    src = _body()
    _reject_unknown(src, {'account'}, 'tunnel account')
    if 'account' not in src:
        raise ApiError('account is required (null takes it off)')
    account = None if src['account'] is None else _account(src['account'])
    return _sync('tunnels.account', {'id': _tunnel(ident, 'id'), 'account': account}, timeout=60)


@bp.route('/tunnels/<ident>/default', methods=['POST'])
def tunnels_default(ident):
    return _sync('tunnels.default', {'id': _tunnel(ident, 'id')})


def _server_link_yes(src, args):
    """`confirm_server_link: true` is the clear yes to stop, restart or delete the tunnel that carries the server's link."""
    if 'confirm_server_link' in src:
        args['confirm_server_link'] = _bool(src['confirm_server_link'], 'confirm_server_link')
    return args


@bp.route('/tunnels/<ident>/action', methods=['POST'])
def tunnels_action(ident):
    """A job, so that it finishes on the server even when restarting the tunnel cuts this very connection."""
    src = _body()
    _reject_unknown(src, {'action', 'confirm_server_link'}, 'tunnel action')
    if src.get('action') not in TUNNEL_ACTIONS:
        raise ApiError('action must be start, stop or restart')
    args = _server_link_yes(src, {'id': _tunnel(ident, 'id'), 'action': src['action']})
    return _job_accepted(start_job('tunnels.action', args['id'], args, lock='system:cloudflare'), 'tunnels.action', args['id'])


@bp.route('/tunnels/<ident>/impact', methods=['GET'])
def tunnels_impact(ident):
    return _sync('tunnels.impact', {'id': _tunnel(ident, 'id')})


@bp.route('/tunnels/<ident>/server', methods=['POST'])
def tunnels_server(ident):
    """Make this the server tunnel: the server address (and, on the Monitor's own server, the Monitor) move onto it."""
    src = _body()
    _reject_unknown(src, set(), 'server tunnel')
    args = {'id': _tunnel(ident, 'id')}
    return _job_accepted(start_job('tunnels.server', args['id'], args, lock='system:cloudflare'), 'tunnels.server', args['id'])


@bp.route('/tunnels/<ident>/move', methods=['POST'])
def tunnels_move(ident):
    """Move routes to another tunnel: the new one is working before the old one lets go. The result says how to move them back."""
    src = _body()
    _reject_unknown(src, {'to', 'hostnames'}, 'route move')
    hosts = src.get('hostnames')
    if not isinstance(hosts, list) or not hosts or len(hosts) > 200:
        raise ApiError('hostnames must list the routes to move')
    args = {'from': _tunnel(ident, 'id'), 'to': _tunnel(src.get('to'), 'to'), 'hostnames': [_host(h) for h in hosts]}
    return _job_accepted(start_job('tunnels.routes.move', args['from'], args, lock='system:cloudflare'), 'tunnels.routes.move', args['from'])


@bp.route('/tunnels/<ident>', methods=['DELETE'])
def tunnels_delete(ident):
    src = _body()
    _reject_unknown(src, {'confirm', 'confirm_server_link'}, 'tunnel delete')
    args = _server_link_yes(src, {'id': _tunnel(ident, 'id'), 'confirm': _tunnel(src.get('confirm'), 'confirm')})
    return _job_accepted(start_job('tunnels.delete', args['id'], args, lock='system:cloudflare'), 'tunnels.delete', args['id'])


@bp.route('/cloudflare/accounts', methods=['GET'])
def cloudflare_accounts():
    return _sync('cloudflare.accounts.list')


@bp.route('/cloudflare/accounts/check', methods=['POST'])
def cloudflare_accounts_check():
    src = _body()
    _reject_unknown(src, {'token', 'account_id'}, 'token check')
    return _sync('cloudflare.accounts.check', _account_fields({'account_id': src.get('account_id')}, {'token': _cf_token(src.get('token'))}), timeout=60)


@bp.route('/cloudflare/accounts', methods=['POST'])
def cloudflare_accounts_add():
    src = _body()
    _reject_unknown(src, {'token', 'account_id', 'label'}, 'Cloudflare account')
    return _sync('cloudflare.accounts.add', _account_fields(src, {'token': _cf_token(src.get('token'))}), timeout=90)


@bp.route('/cloudflare/accounts/<ident>', methods=['PATCH'])
def cloudflare_accounts_update(ident):
    src = _body()
    _reject_unknown(src, {'token', 'label'}, 'Cloudflare account')
    args = _account_fields({'label': src.get('label')}, {'id': _account(ident, 'id')})
    if src.get('token') not in (None, ''):
        args['token'] = _cf_token(src['token'])
    if len(args) == 1:
        raise ApiError('nothing to change')
    return _sync('cloudflare.accounts.update', args, timeout=90)


@bp.route('/cloudflare/accounts/<ident>/refresh', methods=['POST'])
def cloudflare_accounts_refresh(ident):
    return _sync('cloudflare.accounts.refresh', {'id': _account(ident, 'id')}, timeout=90)


@bp.route('/cloudflare/accounts/<ident>', methods=['DELETE'])
def cloudflare_accounts_remove(ident):
    return _sync('cloudflare.accounts.remove', {'id': _account(ident, 'id'), 'force': request.args.get('force') in ('1', 'true')})


# ── jobs ───────────────────────────────────────────────────────────────────
@bp.route('/jobs/<job_id>')
def job_get(job_id):
    if not JOB_ID_RE.fullmatch(job_id):
        raise ApiError('invalid job id')
    since = _int(request.args.get('since', '0'), 'since', 0, 10 ** 9)
    meta = _read_meta(job_id)
    if not meta:
        raise ApiError('job not found', 'notfound')
    return _ok(_job_response(meta, since))


@bp.route('/jobs/<job_id>', methods=['DELETE'])
def job_cancel(job_id):
    """Take back a job that waits for its turn. One that has begun is finished: stopping it halfway would leave things halfway."""
    if not JOB_ID_RE.fullmatch(job_id):
        raise ApiError('invalid job id')
    with _jobs_lock():
        meta = _read_meta(job_id)
        if not meta:
            raise ApiError('job not found', 'notfound')
        if _state(_refresh(meta)) != 'queued':
            raise ApiError('It has already started, so it cannot be cancelled any more', 'conflict')
        open(_job_path(job_id, 'cancel'), 'w').close()
    return _ok({'cancelled': True})


@bp.route('/jobs/<job_id>/confirm', methods=['POST'])
def job_confirm(job_id):
    """The yes for a job that waited in the Monitor. The Monitor answers this itself (outbox.py); a server has no such jobs."""
    raise ApiError('job not found', 'notfound')


@bp.route('/ats/update', methods=['POST'])
def ats_update():
    """Update the ATS of this server. It waits for the jobs before it, and later ones wait for it; then ATS restarts."""
    src = _body()
    _reject_unknown(src, {'targets', 'back'}, 'update')
    targets = src.get('targets', 'both')
    if targets not in ('ats', 'companion', 'both'):
        raise ApiError('targets must be ats, companion or both')
    args = {'targets': targets}
    if 'back' in src:                                        # put the version before this one back
        if src['back'] is not True:
            raise ApiError('back must be true')
        args['back'] = True
    return _ok(run_job('ats.update.server', 'ATS', args, job_run.EVERYTHING))


@bp.route('/jobs')
def jobs_list():
    _reap_old_jobs()
    rows = []
    for entry in os.listdir(jobs_dir()):
        if JOB_ID_RE.fullmatch(entry):
            m = _read_meta(entry)
            if m:
                m = _refresh(m)
                rows.append(dict({k: m.get(k) for k in ('id', 'server_id', 'op', 'name', 'started', 'finished')}, status=_state(m)))
    rows.sort(key=lambda r: r.get('started') or '', reverse=True)
    return _ok({'jobs': rows[:JOB_LIST_LIMIT]})


@bp.route('/operations')
def operations_overview():
    return _sync('operations.get')


@bp.route('/services/<name>/operations', methods=['GET', 'PUT'])
def service_operations(name):
    name = _name(name)
    if request.method == 'GET':
        return _sync('operations.get', {'name': name})
    src = _body()
    _reject_unknown(src, {'health_enabled', 'health_path', 'expected_status', 'timeout_seconds',
                          'failure_threshold', 'backup_enabled', 'interval_hours', 'retain_count', 'nightly'}, 'operations')
    for key in ('health_enabled', 'backup_enabled', 'nightly'):
        if key in src: _bool(src[key], key)
    for key, lo, hi in (('expected_status', 100, 599), ('timeout_seconds', 1, 10),
                        ('failure_threshold', 1, 20), ('interval_hours', 1, 720), ('retain_count', 1, 100)):
        if key in src: src[key] = _int(src[key], key, lo, hi)
    if 'health_path' in src and (not isinstance(src['health_path'], str) or len(src['health_path']) > 512):
        raise ApiError('Invalid health path')
    return _sync('operations.set', dict(src, name=name))


@bp.route('/services/<name>/rollback', methods=['POST'])
def service_rollback(name):
    name = _name(name)
    src = _body()
    _reject_unknown(src, {'deployment_id', 'confirm'}, 'rollback')
    if src.get('confirm') != name: raise ApiError('type the service name to confirm rollback')
    args = {'name': name, 'confirm': name, 'deployment_id': _int(src.get('deployment_id'), 'deployment_id', 1, 2147483647)}
    return _job_accepted(start_job('deployments.rollback', name, args), 'deployments.rollback', name)


@bp.route('/alerts/<int:ident>/ack', methods=['POST'])
def acknowledge_alert(ident):
    _reject_unknown(_body(), set(), 'acknowledgement')
    return _sync('alerts.ack', {'id': _int(ident, 'id', 1, 2147483647)})


@bp.route('/backups/verify', methods=['POST'])
def verify_backup():
    src = _body()
    _reject_unknown(src, {'name', 'id'}, 'verification')
    name = _name(src.get('name'))
    args = {'name': name, 'id': _int(src.get('id'), 'id', 1, 2147483647)}
    return _job_accepted(start_job('backups.verify', name, args, lock=TESTS), 'backups.verify', name)
