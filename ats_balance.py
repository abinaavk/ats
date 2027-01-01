"""Load balancing: one site running on several ATS servers, behind one shared Cloudflare tunnel.

How it works
    Cloudflare lets the same tunnel run on several servers at once and sends each visitor to the nearest running one. It only
    notices when a server's tunnel connection drops, not when the app behind it fails. So every balanced site gets a tunnel of
    its own, and the ATS on each server checks its own copy of the site every few seconds:

        copy healthy     its connector runs, so Cloudflare sends it visitors
        copy failing     its connector is stopped, so Cloudflare sends everyone to the other servers
        healthy again    its connector starts again

    This works while the Monitor is down, costs nothing, and never touches the other sites on a server. It is a takeover, not an
    even split: Cloudflare chooses the nearest copy, not the least busy one.

Who does what
    owner    the server the site already ran on. Its ATS creates the tunnel with its Cloudflare account and keeps the DNS record.
    member   a server with a copy. It holds the tunnel's credentials and nothing else: it cannot change DNS or the account.

    The Monitor (Settings > Load balancing) drives the operations below on each server. `balance.credentials` returns the
    tunnel's secret; it exists only for the Monitor's signed channel and is refused for browsers there. Removing a copy changes
    the secret (`balance.rekey`), so a removed server's old file no longer opens the tunnel.

What was decided (open, paused, in or out) lives in ATS_HOME/balance.json (0600); the counters of every check live in memory-backed
/run/ats, so a server on an SD card is not written to every few seconds. The tunnels themselves are in the ordinary registry (ats_tunnels.py), marked
`shared`, so routes, restarts and DNS use the same code as every other tunnel.
"""
import asyncio
import base64
import contextlib
import fcntl
import hashlib
import json
import os
import re
import secrets
import time
import zlib

import yaml

import ats_dns
import ats_tunnels

OPS = {'balance.check', 'balance.start', 'balance.credentials', 'balance.join', 'balance.open', 'balance.pause', 'balance.resume',
       'balance.status', 'balance.sync', 'balance.rekey', 'balance.leave', 'balance.stop'}
INTERVAL = 5                  # seconds between checks of each copy
HARD, SOFT, GOOD = 2, 4, 2    # checks in a row: the app is not running / it answers with errors or not in time / it is healthy again
FLAP_WINDOW = 1800            # a copy that keeps failing has to stay healthy longer before it returns
PEERS_FRESH = 150             # seconds the Monitor's word about the other copies counts
BUSY = 900                    # seconds an update may keep a copy out before the checks decide again
SECRET_RE = re.compile(r'[A-Za-z0-9+/]{43}=|[A-Za-z0-9+/=]{44,200}')
KEPT = ('tunnel', 'role', 'open', 'paused', 'held', 'reason', 'left', 'since')
PASSING = {'hard': 0, 'soft': 0, 'good': 0, 'busy': 0, 'peers': None, 'checked': 0, 'tried': 0, 'seen': '', 'healthy': None}
COMMIT_RE = re.compile(r'[0-9a-f]{40,64}')
WHY = {'new': 'It has not been opened to visitors yet', 'paused': 'Taken out by hand', 'down': 'The site is not running here',
       'slow': 'The site answers with errors or too slowly here', 'updating': 'It is being updated', 'checking': 'Waiting for it to stay healthy',
       'missing': 'The site is no longer deployed here'}


# ── state ─────────────────────────────────────────────────────────────────
def _path(a):
    return os.path.join(a.ATS_HOME, 'balance.json')


def _passing(a):
    folder = os.environ.get('ATS_RUN_DIR') or '/run/ats'
    try:
        os.makedirs(folder, mode=0o700, exist_ok=True)
        return os.path.join(folder, 'balance.json')
    except OSError:
        return _path(a) + '.checks'


def _load(path):
    try:
        with open(path) as stream:
            value = json.load(stream)
        return {k: v for k, v in value.items() if isinstance(v, dict)} if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def read(a):
    kept, passing = _load(_path(a)), _load(_passing(a))
    merged = {}
    for name, rec in kept.items():
        last = passing.get(name) or {}
        merged[name] = {**PASSING, **(last if last.get('tunnel') == rec.get('tunnel') else {}), **rec}
    return merged


@contextlib.contextmanager
def edit(a):
    """The state, saved when the block ends. One writer at a time: the daemon and the operations are separate processes."""
    with open(_path(a) + '.lock', 'a') as lock:
        os.chmod(lock.name, 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = read(a)
        before = json.dumps({n: {k: r.get(k) for k in KEPT} for n, r in state.items()}, sort_keys=True)
        yield state
        kept = {n: {k: r.get(k) for k in KEPT} for n, r in state.items()}
        if json.dumps(kept, sort_keys=True) != before:
            ats_tunnels._atomic(_path(a), json.dumps(kept, indent=1), 0o600)
        path = _passing(a)
        fd = os.open(path + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w') as stream:
            json.dump({n: dict({k: r.get(k) for k in PASSING}, tunnel=r.get('tunnel')) for n, r in state.items()}, stream)
        os.replace(path + '.new', path)


def fresh(tunnel, role, opened):
    return dict(PASSING, tunnel=tunnel, role=role, open=opened, paused=False, held=not opened, reason='' if opened else 'new', left=[], since=time.time())


def shared(a, cfg=None):
    """{service name: tunnel entry} of the balanced sites on this server."""
    return {t['balanced']: t for t in ats_tunnels.tunnels(a, cfg) if t.get('shared') and t.get('balanced')}


def held(a, tunnel_id):
    """True while a shared tunnel must stay stopped here: whoever edits its config must not start it by restarting it."""
    return any(r.get('tunnel') == tunnel_id and r.get('held') for r in read(a).values() if isinstance(r, dict))


def peers_ok(rec, now=None):
    peers = rec.get('peers') or {}
    return bool(peers.get('healthy')) and (now or time.time()) - (peers.get('at') or 0) < PEERS_FRESH


# ── deciding ──────────────────────────────────────────────────────────────
def decide(rec, outcome, now):
    """The next state of one copy after a check. `outcome` is 'ok', 'hard' (the app is not running), 'soft' (it answers with an
    error or not in time) or 'missing' (no such service any more). Pure: nothing is started or stopped here.

    A copy that is slow leaves only while another copy is known to be healthy, and returns as soon as none is: under a load that
    slows them all, a slow site is better than no site."""
    rec = dict(rec)
    rec['hard'] = rec.get('hard', 0) + 1 if outcome == 'hard' else 0
    rec['soft'] = rec.get('soft', 0) + 1 if outcome in ('soft', 'hard') else 0
    rec['good'] = rec.get('good', 0) + 1 if outcome == 'ok' else 0
    rec['left'] = [t for t in rec.get('left') or [] if now - t < FLAP_WINDOW][-6:]

    def out(reason, count=False):
        if not rec['held']:
            rec['since'] = now
            if count:
                rec['left'] = rec['left'] + [now]
        rec['held'], rec['reason'] = True, reason

    def back():
        rec.update(held=False, reason='', since=now)

    others = peers_ok(rec, now)
    if outcome == 'missing':
        out('missing')
    elif not rec.get('open'):
        out('new')
    elif rec.get('paused'):
        out('paused')
    elif (rec.get('busy') or 0) > now:
        pass                                               # an update is running: it decides
    elif not rec['held']:
        if rec['hard'] >= HARD:
            out('down', True)
        elif rec['soft'] >= SOFT and others:
            out('slow', True)
    else:
        needed = GOOD * 2 ** max(0, min(len(rec['left']), 5) - 1)
        if rec['good'] >= needed or (rec['reason'] == 'slow' and not others and outcome == 'soft'):
            back()
        elif outcome == 'hard' and rec['hard'] >= HARD:
            rec['reason'] = 'down'
        elif rec['reason'] in ('new', 'paused', 'updating', 'missing') or (outcome == 'ok' and rec['reason'] == 'down'):
            rec['reason'] = 'checking'
    return rec


def probe(a, s, timeout=4.0):
    """(outcome, what was seen) of this server's own copy."""
    if not a.check_systemd_active(s['name']):
        return 'hard', 'the service is not running'
    path, expected = a._health_target(s['name'])
    ok, seen = a.check_http_health(s['port'], path, expected, timeout)
    if ok:
        return 'ok', seen
    return ('hard' if 'ConnectionRefused' in seen else 'soft'), seen


def _row(a, name):
    found = a.db.query('SELECT * FROM services WHERE name=?', (name,), fetch_one=True)
    return dict(found) if found else None


def _connector(a, unit, run, wait=False):
    """Start or stop a connector. Only a running one is enabled, so a server that reboots does not bring back a held copy."""
    later = [] if wait else ['--no-block']
    if run:
        a.run_root(['systemctl', 'enable', unit])
        a.run_root(['systemctl', 'start', unit] + later)
    else:
        a.run_root(['systemctl', 'disable', unit])
        a.run_root(['systemctl', 'stop', unit] + later)


@contextlib.contextmanager
def _switching(a, t, patience):
    """One at a time starts or stops this connector. Yields False when another one still does after `patience` seconds."""
    few = zlib.crc32(t['id'].encode()) % 16                    # a few files for all tunnels, so that a tunnel which is deleted leaves none behind
    with open(os.path.join(os.path.dirname(_passing(a)), f'balance.switch{few}.lock'), 'a') as lock:
        end = time.monotonic() + patience
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= end:
                    yield False
                    return
                time.sleep(0.05)
        yield True


def apply(a, t, rec, wait=False):
    """Make the connector match the state. Returns whether anything was done.

    `rec` is what the caller decided, and may be old by now: the daemon's check and an operation (a pause, a move that ends) run in
    different processes. So what the state says at this moment counts, or a check from before could switch off what was just opened."""
    with _switching(a, t, 60 if wait else 3) as mine:
        if not mine:
            return False                                       # the next check looks again
        rec = next((r for r in read(a).values() if r.get('tunnel') == t['id']), rec)
        running = bool(a.check_systemd_active(t['service']))
        if running == (not rec['held']):
            return False
        _connector(a, t['service'], not rec['held'], wait)
        return True


def tick(a, only=None):
    """Check every balanced copy on this server once and move it in or out. Returns [(service, 'in'|'out', reason)]."""
    moved = []
    for name, t in shared(a).items():
        if only and name != only:
            continue
        s = _row(a, name)
        outcome, seen = probe(a, s) if s and s.get('tunnel') == t['id'] else ('missing', 'no such service')
        now = time.time()
        with edit(a) as state:
            old = state.get(name)
            if not isinstance(old, dict) or old.get('tunnel') != t['id']:
                old = fresh(t['id'], t.get('role'), t.get('role') == 'owner')     # the state file was lost: the owner stays open
            rec = decide(old, outcome, now)
            rec.update(checked=now, seen=seen, healthy=outcome == 'ok')
            try_now = now - (old.get('tried') or 0) >= 60 or rec['held'] != old['held']
            if try_now:
                rec['tried'] = now
            state[name] = rec
        if try_now:
            try:
                if not apply(a, t, rec):
                    with edit(a) as state:
                        if name in state:
                            state[name]['tried'] = 0
            except Exception as error:
                a.logger.error('Load balancing: %s could not be %s: %s', t['service'], 'stopped' if rec['held'] else 'started', str(error)[:300])
        if rec['held'] != old['held']:
            direction = 'out' if rec['held'] else 'in'
            moved.append((name, direction, rec['reason']))
            a.logger.warning('Load balancing: %s went %s of rotation on this server%s', name, 'out' if rec['held'] else 'back into',
                             ' (%s)' % WHY.get(rec['reason'], '') if rec['reason'] else '')
            a.audit_log('BALANCE_' + direction.upper(), name, {'reason': rec['reason'], 'seen': seen[:120]})
    return moved


async def worker(a):
    """In the ATS daemon of every server."""
    while True:
        try:
            await asyncio.to_thread(tick, a)
        except Exception:
            a.logger.exception('Load balancing check failed')
        await asyncio.sleep(INTERVAL)


@contextlib.contextmanager
def turn(a, name):
    """Around a planned restart (update, redeploy, rollback, restart): the copy leaves first when another one is known to be
    healthy, so visitors do not see the restart, and returns as soon as it answers again. Without a healthy other copy, or for a
    site that is not balanced, this does nothing."""
    try:
        t = shared(a).get(name)
        rec = read(a).get(name) if t else None
        left = bool(rec and not rec['held'] and peers_ok(rec))
        if left:
            with edit(a) as state:
                state[name].update(held=True, reason='updating', busy=time.time() + BUSY, since=time.time())
            getattr(a, 'api_log', lambda *x: None)('▸ The other servers take the visitors while this copy restarts...', 'info')
            apply(a, t, dict(rec, held=True), wait=True)
    except Exception as error:                       # balancing must never be the reason an update fails
        a.logger.error('Load balancing: %s could not step out before its restart: %s', name, str(error)[:300])
        left = bool(read(a).get(name, {}).get('reason') == 'updating')
    try:
        yield
    finally:
        if left:
            try:
                with edit(a) as state:
                    if name in state:
                        state[name].update(busy=0, good=GOOD - 1, hard=0, soft=0, left=[])
                tick(a, name)
            except Exception as error:
                a.logger.error('Load balancing: %s will return with the next check: %s', name, str(error)[:300])


# ── can this site run in two places? ──────────────────────────────────────
SKIP_PARTS = {'tests', 'test', 'e2e', 'docs', 'doc', 'tools', 'scripts', 'android', 'ios', 'static', 'public', 'examples', 'example', 'designs'}
CODE = ('.py', '.js', '.mjs', '.cjs', '.ts')
NOT_THE_APP = re.compile(r'(^|/)(test_|conftest|setup\.py|[\w.-]*\.(config|test|spec)\.\w+$)')
SQLITE = re.compile(r'\bsqlite3\.connect\(|sqlite:///|better-sqlite3|\bnode:sqlite\b|\bDatabaseSync\(')
FILES = re.compile(r'\brequest\.files\b|\bwriteFile(?:Sync)?\(|\bcreateWriteStream\(|\bmulter\(|\bATS_DATABASE_DIR\b')
LIVE = re.compile(r'\bSocketIO\(|\bflask_sock\b|\bWebSocketServer\(|\bsocket\.io\b|\bnew Server\(\s*server|text/event-stream')
RANDOM_KEY = re.compile(r'(?:secret_key|SECRET_KEY)["\'\]]*\s*[=:]\s*(?:os\.urandom|secrets\.token)|(?:get|getenv)\(\s*["\'][A-Z_]*SECRET[A-Z_]*["\']\s*,\s*(?:os\.urandom|secrets\.token)')
JOBS = re.compile(r'\bBackgroundScheduler\(|\bapscheduler\b|\bnode-cron\b|threading\.Thread\([^)\n]*target\s*=\s*\w*(?:loop|worker|monitor|poll|schedul|maintain)\w*', re.I)
TEXTS = {
    'sqlite': ('data', 'It keeps its database in a file on this server'),
    'files': ('data', 'It saves files on this server'),
    'folder': ('data', 'Its database folder on this server holds files'),
    'live': ('care', 'It keeps live connections in memory: people on different copies do not see each other'),
    'key': ('care', 'It makes a new sign-in key each time it starts, so sign-ins do not carry over between copies'),
    'jobs': ('care', 'It runs jobs in the background: every copy would run them'),
    'unread': ('care', 'ATS only reads Python and JavaScript code, so it cannot tell whether this site keeps data on the server'),
}


def _database_size(folder, limit=20000):
    count = size = 0
    for directory, dirs, files in os.walk(folder):
        for name in files:
            path = os.path.join(directory, name)
            if os.path.islink(path):
                continue
            with contextlib.suppress(OSError):
                size += os.path.getsize(path)
                count += 1
        if count > limit:
            break
    return count, size


def scan(root, database=None, env=None):
    """Read the code (nothing is run) and the database folder for what makes two copies differ.
    {'verdict': 'ready'|'care'|'data', 'reasons': [{'kind', 'level', 'text', 'source'}]}"""
    import ats_inspect
    found, readable = {}, False
    for rel, text in ats_inspect._files(root):
        parts = rel.split(os.sep)
        if not rel.endswith(CODE) or SKIP_PARTS & set(parts[:-1]) or NOT_THE_APP.search(rel):
            continue
        readable = True
        for kind, pattern in (('sqlite', SQLITE), ('files', FILES), ('live', LIVE), ('key', RANDOM_KEY), ('jobs', JOBS)):
            match = pattern.search(text)
            if match and kind not in found:
                found[kind] = '%s:%d' % (rel, ats_inspect._line(text, match.start()))
    # An app that can use another database and is told to (DATABASE_URL and the like) does not use its own file.
    elsewhere = [k for k, v in (env or {}).items() if (m := ats_inspect.DB_URL.match(str(v))) and m.group(1).lower() != 'sqlite'
                 and ats_inspect._host_of(m.group(2)) not in ats_inspect.LOCAL_HOSTS]
    if not readable:
        found['unread'] = ''
    if elsewhere:
        found.pop('sqlite', None)
    if database and os.path.isdir(database):
        count, size = _database_size(database)
        if count:
            found['folder'] = '%d file%s, %s' % (count, '' if count == 1 else 's', '%.1f MB' % (size / 1048576) if size >= 104858 else '%d KB' % max(1, size // 1024))
    reasons = [{'kind': k, 'level': TEXTS[k][0], 'text': TEXTS[k][1], 'source': found[k]} for k in TEXTS if k in found]
    levels = {r['level'] for r in reasons}
    return {'verdict': 'data' if 'data' in levels else 'care' if 'care' in levels else 'ready', 'reasons': reasons}


def _account_for(a, cfg, domain, prefer=None):
    """The Cloudflare account added here whose token sees `domain`'s zone, or None."""
    listed = sorted(ats_tunnels.accounts(cfg), key=lambda x: x['id'] != prefer)
    for account in listed:
        try:
            if ats_dns.Client(account['token'], None, zone_filter=account['account_id']).zone_for(domain):
                return account
        except ats_dns.DnsError:
            continue
    return None


# ── operations ────────────────────────────────────────────────────────────
def _error(a, message, code='conflict'):
    return a.ServiceOpError(message, code)


def _name(a, args):
    return a.validate_service_name(args.get('name', ''))


def _entry(a, name, role=None):
    t = shared(a).get(name)
    if t is None or (role and t.get('role') != role):
        raise _error(a, '%s is not load balanced on this server' % name, 'notfound')
    return t


def check(a, args, moving=False):
    """What stands in the way of balancing a site: on the server it runs on, or (role member) on a server that would get a copy."""
    import ats_manage_runtime as runtime
    name, problems = _name(a, args), []
    cfg = a._ats_load_config_file()
    if not ats_tunnels.cloudflared_binary():
        problems.append('cloudflared is not installed on this server. Install it in Settings > This server > Tunnels.')
    s = _row(a, name)
    if args.get('role') == 'member':
        domain = a._check_domain_format(args.get('domain', ''))
        mine = shared(a).get(name)
        if s and not (mine and s.get('tunnel') == mine['id']):
            problems.append('This server already has a service named %s.' % name)
        for t, _ in ats_tunnels.routed_by(a, domain, exclude=mine['id'] if mine else None):
            problems.append('%s is already served by the tunnel %s on this server.' % (domain, t['name']))
        return {'name': name, 'problems': problems}
    if not s:
        raise _error(a, 'Service not found', 'notfound')
    mine = shared(a).get(name)
    if mine and mine.get('role') == 'member':
        problems.append('This server only has a copy of %s. Choose the server it was first deployed on.' % name)
    if not mine:
        current = next((t for t in ats_tunnels.tunnels(a, cfg) if t['id'] == (s.get('tunnel') or ats_tunnels.default_id(a, cfg))), None)
        if current is None:
            problems.append('This server has no Cloudflare tunnel yet.')
        elif _account_for(a, cfg, s['domain'], (current or {}).get('account')) is None:
            problems.append('No Cloudflare account added on this server can manage %s. Add the one that holds the domain in Settings > This server > Tunnels, '
                            'with a token that has Cloudflare Tunnel > Edit, Zone > Read and DNS > Edit.' % s['domain'])
    import ats_previews
    if ats_previews.find(a, name):
        problems.append('%s is a test copy, which stays on this server by itself until it is deleted.' % name)
    import ats_gate
    if ats_gate.known(s) and not moving:
        problems.append('%s asks visitors to sign in. That works on one server only: turn its sign-in off first.' % name)
    if s['runtime'] == 'compose' and not moving:
        problems.append("%s is a Docker Compose app with its own volumes. Every copy would have different data, so it cannot be load balanced." % name)
    directory, database = runtime.paths(a, s)
    import ats_api
    env = ats_api.read_env(a, s)
    result = scan(directory, database, env) if os.path.isdir(directory) else {'verdict': 'care', 'reasons': []}
    return dict(result, name=name, domain=s['domain'], problems=problems, balanced=bool(mine))


def _mark(a, tunnel_id, name, role):
    """Write `shared` into the registry entry (or take it off with role None)."""
    import ats_manage_runtime as runtime
    with runtime.global_lock(a):
        cfg = a._ats_load_config_file()
        listed_accounts, listed = ats_tunnels.materialized(a, cfg)
        t = next(x for x in listed if x['id'] == tunnel_id)
        if role:
            t.update(shared=True, role=role, balanced=name)
        else:
            for key in ('shared', 'role', 'balanced'):
                t.pop(key, None)
        ats_tunnels._save(a, cfg, listed_accounts, listed)
        return t


def start(a, args, moving=False):
    """Give a site a tunnel of its own on the server it runs on. The site stays up: its DNS record moves only once the new
    tunnel is connected, and everything is put back if a step fails."""
    import ats_manage_runtime as runtime
    name = _name(a, args)
    s = runtime.row(a, name)
    mine = shared(a).get(name)
    if mine:
        if mine.get('role') != 'owner':
            raise _error(a, 'This server only has a copy of %s' % name)
        return dict(_public(a, name, mine), created=False)
    problems = check(a, {'name': name}, moving)['problems']
    if problems:
        raise _error(a, ' '.join(problems))
    outcome, seen = probe(a, s)
    if outcome != 'ok':
        raise _error(a, '%s is not healthy on this server (%s). Fix it first.' % (name, seen))
    cfg = a._ats_load_config_file()
    previous = s.get('tunnel') or ats_tunnels.default_id(a, cfg)
    account = _account_for(a, cfg, s['domain'], next((t.get('account') for t in ats_tunnels.tunnels(a, cfg) if t['id'] == previous), None))
    made = ats_tunnels.run(a, 'tunnels.create', {'name': 'lb-%s-%s' % (name[:50], secrets.token_hex(3)), 'account': account['id']})
    moved = False
    try:
        # An ordinary tunnel until the site is on it, so the health checks do not look at it half way.
        result = runtime.configure(a, {'name': name, 'tunnel': made['id']}, balancing=True)
        moved = True
        notes = result.get('warnings') or []
        if any('DNS record' in note for note in notes):
            raise _error(a, 'The site was not moved to its shared tunnel: ' + ' '.join(notes)[:600], 'failed')
        with edit(a) as state:
            state[name] = fresh(made['id'], 'owner', True)
        _mark(a, made['id'], name, 'owner')
    except BaseException:
        runtime.log(a, 'Undoing load balancing for %s...' % name, 'warn')
        if name in shared(a):
            with contextlib.suppress(Exception):
                _mark(a, made['id'], name, None)
        if moved:
            with contextlib.suppress(Exception):
                runtime.configure(a, {'name': name, 'tunnel': previous}, balancing=True)
        with contextlib.suppress(Exception):
            ats_tunnels.run(a, 'tunnels.delete', {'id': made['id'], 'confirm': made['name']})
        with edit(a) as state:
            state.pop(name, None)
        raise
    left = next((t for t in ats_tunnels.tunnels(a, a._ats_load_config_file()) if t['id'] == previous), None)
    if left and left.get('created_by_ats') and left['name'].startswith('lb-') and not any(r.get('hostname') for r in ats_tunnels.routes_of(left['config'])):
        # Its tunnel from an earlier time, with nothing on it any more: with each move one more would stay behind, running for nothing.
        try:
            ats_tunnels.run(a, 'tunnels.delete', {'id': left['id'], 'confirm': left['name']})
        except Exception as error:
            runtime.log(a, 'The earlier tunnel of %s (%s) is still there: %s' % (name, left['name'], str(error)[:200]), 'warn')
    a.audit_log('BALANCE_STARTED', name, {'tunnel': made['id']})
    return dict(_public(a, name, shared(a)[name]), created=True, warnings=notes)


def credentials_path(t):
    return os.path.join(os.path.dirname(t['config']), t['id'] + '.json')


def credentials(a, args):
    """The shared tunnel's secret, for a server that joins. Only the Monitor's signed channel asks for it; it is never logged."""
    name = _name(a, args)
    t = _entry(a, name, 'owner')
    try:
        with open(credentials_path(t)) as stream:
            secret = json.load(stream)
        value = {k: secret[k] for k in ('AccountTag', 'TunnelSecret', 'TunnelID')}
    except (OSError, ValueError, KeyError):
        raise _error(a, 'The credentials file of the shared tunnel cannot be read', 'failed') from None
    a.audit_log('BALANCE_CREDENTIALS_READ', name, {'tunnel': t['id']})
    return {'name': name, 'domain': runtime_row(a, name)['domain'], 'tunnel': t['id'], 'credentials': value}


def runtime_row(a, name):
    import ats_manage_runtime as runtime
    return runtime.row(a, name)


def join(a, args):
    """Put a shared tunnel's files on this server, stopped: nothing is served until the site is deployed here and opened. Run
    again with new credentials, it replaces them."""
    import ats_manage_runtime as runtime
    name = _name(a, args)
    domain = a._check_domain_format(args.get('domain', ''))
    given = args.get('credentials')
    ident = str(args.get('tunnel') or '').lower()
    if not isinstance(given, dict) or set(given) != {'AccountTag', 'TunnelSecret', 'TunnelID'} or not all(isinstance(v, str) for v in given.values()) \
            or not ats_tunnels.UUID_RE.fullmatch(ident) or given['TunnelID'].lower() != ident or not ats_tunnels.ACCOUNT_RE.fullmatch(given['AccountTag']) \
            or not SECRET_RE.fullmatch(given['TunnelSecret']):
        raise ValueError('The shared tunnel\'s credentials are not valid')
    text = json.dumps({k: given[k] for k in ('AccountTag', 'TunnelSecret', 'TunnelID')})
    mine = shared(a).get(name)
    if mine:
        if mine['id'] != ident or mine.get('role') != 'member':
            raise _error(a, '%s is already load balanced on this server through another tunnel' % name)
        ats_tunnels._atomic(credentials_path(mine), text, 0o600)
        if a.check_systemd_active(mine['service']):
            a.restart_cloudflared_resilient(service_name=mine['service'])
        return dict(_public(a, name, mine), joined=False)
    problems = check(a, {'name': name, 'domain': domain, 'role': 'member'})['problems']
    if problems:
        raise _error(a, ' '.join(problems))
    short = ident[:8]
    folder = ats_tunnels.tunnel_dir()
    config, unit = os.path.join(folder, 'ats-%s.yml' % short), 'cloudflared-ats-%s' % short
    unit_path = os.path.join(ats_tunnels.unit_dir(a), unit + '.service')
    entry = {'id': ident, 'name': 'lb-%s-%s' % (name[:50], short), 'account': None, 'config': config, 'service': unit, 'created_by_ats': True,
             'shared': True, 'role': 'member', 'balanced': name}
    made = []
    with runtime.global_lock(a):
        cfg = a._ats_load_config_file()
        listed_accounts, listed = ats_tunnels.materialized(a, cfg)
        if any(t['id'] == ident for t in listed):
            raise _error(a, 'This server already runs that tunnel')
        try:
            for path, body, mode in ((credentials_path(entry), text, 0o600),
                                     (config, yaml.safe_dump({'tunnel': ident, 'credentials-file': credentials_path(entry),
                                                              'ingress': [{'service': 'http_status:404'}]}, sort_keys=False), 0o600),
                                     (unit_path, ats_tunnels.unit_text(entry['name'], ats_tunnels.cloudflared_binary(), config), 0o644)):
                if os.path.lexists(path):
                    raise _error(a, '%s already exists; ATS will not overwrite it' % path)
                ats_tunnels._atomic(path, body, mode)
                made.append(path)
            a.run_root(['systemctl', 'daemon-reload'])
            with edit(a) as state:
                state[name] = fresh(ident, 'member', False)
            ats_tunnels._save(a, cfg, listed_accounts, listed + [entry])
        except BaseException:
            for path in made:
                with contextlib.suppress(OSError):
                    os.unlink(path)
            with edit(a) as state:
                state.pop(name, None)
            raise
    a.audit_log('BALANCE_JOINED', name, {'tunnel': ident})
    return dict(_public(a, name, entry), joined=True)


def open_copy(a, args):
    """Let visitors reach this server's copy, once it is deployed on the shared tunnel and healthy."""
    name = _name(a, args)
    t, s = _entry(a, name), runtime_row(a, name)
    if s.get('tunnel') != t['id']:
        raise _error(a, '%s is not on its shared tunnel here' % name)
    outcome, seen = probe(a, s, 8.0)
    if outcome != 'ok':
        raise _error(a, 'This copy of %s is not healthy (%s), so it was not opened' % (name, seen))
    with edit(a) as state:
        state[name] = dict(state.get(name) or fresh(t['id'], t['role'], True), open=True, paused=False, held=False, reason='', since=time.time(), hard=0, soft=0)
    apply(a, t, {'held': False}, wait=True)
    if not ats_tunnels._wait_active(a, t['service']):
        with edit(a) as state:
            state[name] = fresh(t['id'], t['role'], False)
        apply(a, t, {'held': True})
        raise _error(a, '%s did not connect to Cloudflare. Its log: journalctl -u %s' % (t['service'], t['service']), 'failed')
    a.audit_log('BALANCE_OPENED', name, {'tunnel': t['id']})
    return _public(a, name, t)


def pause(a, args, paused=True):
    name = _name(a, args)
    t = _entry(a, name)
    with edit(a) as state:
        rec = state.setdefault(name, fresh(t['id'], t['role'], True))
        if paused:
            rec.update(paused=True, held=True, reason='paused', since=time.time())
        else:
            rec.update(paused=False, good=GOOD - 1, left=[])
            if rec['reason'] == 'paused':
                rec['reason'] = 'checking'
    if paused:
        apply(a, t, {'held': True}, wait=True)
    else:
        tick(a, name)
    a.audit_log('BALANCE_PAUSED' if paused else 'BALANCE_RESUMED', name)
    return _public(a, name, t)


def own(a, name):
    """This server becomes the main one of a shared tunnel: from now on it can change its DNS record and its secret."""
    t = _entry(a, name)
    if t.get('role') == 'owner':
        return t
    with open(credentials_path(t)) as stream:
        tag = json.load(stream)['AccountTag']
    cfg, s = a._ats_load_config_file(), runtime_row(a, name)
    account = next((x for x in ats_tunnels.accounts(cfg) if x['account_id'] == tag), None)
    if account is None:
        raise _error(a, 'The Cloudflare account that holds the tunnel of %s is not added on this server. Add it in Settings > This server > Tunnels.' % name)
    ats_dns.Client(account['token'], None, zone_filter=account['account_id']).zone_for(s['domain'])
    return _role(a, t['id'], name, 'owner', account['id'])


def hand_over(a, name):
    """The other half of own(): this server only keeps the tunnel's credentials, like any copy."""
    return _role(a, _entry(a, name, 'owner')['id'], name, 'member', None)


def _role(a, tunnel_id, name, role, account):
    import ats_manage_runtime as runtime
    with runtime.global_lock(a):
        cfg = a._ats_load_config_file()
        listed_accounts, listed = ats_tunnels.materialized(a, cfg)
        t = next(x for x in listed if x['id'] == tunnel_id)
        t.update(role=role, account=account)
        ats_tunnels._save(a, cfg, listed_accounts, listed)
    with edit(a) as state:
        if name in state:
            state[name]['role'] = role
    return t


def connections(a, name):
    """How many cloudflared processes, on any server, hold this tunnel open right now, as Cloudflare sees it."""
    t = _entry(a, name)
    with open(credentials_path(t)) as stream:
        tag = json.load(stream)['AccountTag']
    account = next((x for x in ats_tunnels.accounts(a._ats_load_config_file()) if x['account_id'] == tag), None)
    if account is None:
        raise _error(a, 'The Cloudflare account that holds the tunnel of %s is not added on this server' % name)
    listed = ats_tunnels._call(ats_tunnels._api(account['token']), 'GET', '/accounts/%s/cfd_tunnel/%s/connections' % (tag, t['id']))
    return len(listed.get('result') or [])


def env_mark(a, s, tunnel_id):
    """A fingerprint of the service's environment, to see whether two copies have the same one without sending it."""
    import ats_api
    import ats_apps
    env = ats_api.read_env(a, s)
    # How it is built and started counts too; under names no variable can have, and only when set, so older copies agree with newer ones.
    env.update({'(%s)' % k: s[k] for k in ats_apps.CARRIED if s.get(k)})
    return hashlib.sha256((tunnel_id + json.dumps(env, sort_keys=True)).encode()).hexdigest()[:16]


def _public(a, name, t):
    import ats_operations
    s, rec, now = _row(a, name), read(a).get(name) or {}, time.time()
    here = bool(s and s.get('tunnel') == t['id'])
    healthy, seen = rec.get('healthy'), rec.get('seen') or ''
    if here and now - (rec.get('checked') or 0) > 6 * INTERVAL:       # nobody is checking (the daemon is stopped or older): look now
        outcome, seen = probe(a, s)
        healthy = outcome == 'ok'
    connected = bool(a.check_systemd_active(t['service']))
    return {'name': name, 'role': t.get('role'), 'tunnel': t['id'], 'unit': t['service'], 'deployed': here,
            'domain': s['domain'] if here else None, 'port': s['port'] if here else None, 'branch': (s.get('branch') or 'main') if here else None,
            'commit': ats_operations.commit(a, s) if here else None, 'env': env_mark(a, s, t['id']) if here else None,
            'healthy': bool(healthy) if here else False, 'seen': seen[:120], 'connected': connected,
            'in_rotation': connected and not rec.get('held', True), 'open': bool(rec.get('open')), 'paused': bool(rec.get('paused')),
            'reason': WHY.get(rec.get('reason') or '', '') if rec.get('held') else '', 'since': rec.get('since'),
            'watched': now - (rec.get('checked') or 0) < 12 * INTERVAL}


def status(a, args):
    """Every balanced copy on this server. `peers` {service: number of other healthy copies} is the Monitor's word about the rest."""
    peers = args.get('peers')
    listed = shared(a)
    if peers is not None:
        if not isinstance(peers, dict) or len(peers) > 200 or not all(isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 100 for v in peers.values()):
            raise ValueError('peers must say how many other copies are healthy, per service')
        with edit(a) as state:
            for name, healthy in peers.items():
                if name in state and name in listed:
                    state[name]['peers'] = {'healthy': healthy, 'at': time.time()}
    return {'copies': [_public(a, name, t) for name, t in sorted(listed.items())]}


def sync(a, args):
    """Bring this copy to exactly the commit another server runs (newer or older)."""
    import ats_manage_runtime as runtime
    import ats_operations
    name, commit = _name(a, args), args.get('commit')
    if not isinstance(commit, str) or not COMMIT_RE.fullmatch(commit):
        raise ValueError('Invalid commit')
    _entry(a, name)
    s = runtime.row(a, name)
    if ats_operations.commit(a, s) == commit:
        return {'name': name, 'commit': commit, 'updated': False}
    directory, _ = runtime.paths(a, s)
    with a.service_lock(name):
        runtime.step(a, 'clone', lambda: runtime.git_remote(a, ['git', 'fetch', 'origin', s.get('branch') or 'main'], directory, s.get('repo_url')))
    ats_operations.checkout(a, s, commit, 'sync')
    return {'name': name, 'commit': commit, 'updated': True}


def rekey(a, args):
    """A new secret for the shared tunnel, made when a server leaves: the file it kept no longer opens the tunnel. The other
    copies need the new credentials (balance.credentials, then balance.join) before their next reconnect."""
    name = _name(a, args)
    t = _entry(a, name, 'owner')
    cfg = a._ats_load_config_file()
    account = next((x for x in ats_tunnels.accounts(cfg) if x['id'] == t.get('account')), None)
    if account is None:
        raise _error(a, 'The Cloudflare account of the shared tunnel was removed from this server')
    secret = base64.b64encode(secrets.token_bytes(32)).decode()
    path = credentials_path(t)
    waiting = path + '.new'
    ats_tunnels._atomic(waiting, json.dumps({'AccountTag': account['account_id'], 'TunnelSecret': secret, 'TunnelID': t['id']}), 0o600)
    try:
        client = ats_tunnels._api(account['token'])
        base = '/accounts/%s/cfd_tunnel/%s' % (account['account_id'], t['id'])
        ats_tunnels._call(client, 'PATCH', base, body={'tunnel_secret': secret})
    except BaseException:
        os.unlink(waiting)
        raise
    os.replace(waiting, path)
    with contextlib.suppress(ats_dns.DnsError):
        client.call('DELETE', base + '/connections')           # connections opened with the old secret end now, not whenever they drop
    if not held(a, t['id']):
        a.restart_cloudflared_resilient(service_name=t['service'])
    a.audit_log('BALANCE_REKEYED', name, {'tunnel': t['id']})
    return {'name': name, 'tunnel': t['id'], 'rekeyed': True}


def leave(a, args):
    """Remove a copy's tunnel files from this server. The copied service itself is deleted first (services.delete)."""
    import ats_manage_runtime as runtime
    name = _name(a, args)
    t = shared(a).get(name)
    if t is None:
        return {'name': name, 'left': False}
    if t.get('role') != 'member':
        raise _error(a, 'This is the main server of %s; stop load balancing instead' % name)
    s = _row(a, name)
    if s and s.get('tunnel') == t['id']:
        raise _error(a, 'Delete this server\'s copy of %s first' % name)
    with runtime.global_lock(a):
        for command in (['systemctl', 'disable', t['service']], ['systemctl', 'stop', t['service']]):
            with contextlib.suppress(Exception):
                a.run_root(command)
        if a.check_systemd_active(t['service']):
            raise _error(a, '%s is still running after the stop request' % t['service'], 'failed')
        for path in (os.path.join(ats_tunnels.unit_dir(a), t['service'] + '.service'), t['config'], t['config'] + '.bak', credentials_path(t)):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(path)
        with contextlib.suppress(Exception):
            a.run_root(['systemctl', 'daemon-reload'])
        cfg = a._ats_load_config_file()
        listed_accounts, listed = ats_tunnels.materialized(a, cfg)
        ats_tunnels._save(a, cfg, listed_accounts, [x for x in listed if x['id'] != t['id']])
        with edit(a) as state:
            state.pop(name, None)
    a.audit_log('BALANCE_LEFT', name, {'tunnel': t['id']})
    return {'name': name, 'left': True}


def stop(a, args):
    """The site is served by this server alone again. It keeps its tunnel, which becomes an ordinary one."""
    name = _name(a, args)
    t = shared(a).get(name)
    if t is None:
        return {'name': name, 'stopped': False}
    if t.get('role') != 'owner':
        raise _error(a, 'Only the main server of %s can stop load balancing' % name)
    _mark(a, t['id'], name, None)
    with edit(a) as state:
        state.pop(name, None)
    if not a.check_systemd_active(t['service']):
        _connector(a, t['service'], True, wait=True)
    a.audit_log('BALANCE_STOPPED', name, {'tunnel': t['id']})
    return {'name': name, 'stopped': True}


def guard(a, tunnel_id, service, what):
    """Refuse an ordinary change that would break a balanced site."""
    t = next((x for x in shared(a).values() if x['id'] == tunnel_id), None)
    if t and t['balanced'] == service:
        raise a.ServiceOpError('%s is load balanced. %s only after you stop load balancing it (Monitor: Settings > Load balancing).' % (service, what), 'conflict')


def run(a, op, args):
    handlers = {'balance.check': check, 'balance.start': start, 'balance.credentials': credentials, 'balance.join': join, 'balance.open': open_copy,
                'balance.pause': pause, 'balance.resume': lambda a, args: pause(a, args, False), 'balance.status': status, 'balance.sync': sync,
                'balance.rekey': rekey, 'balance.leave': leave, 'balance.stop': stop}
    try:
        return handlers[op](a, args)
    except ats_tunnels.TunnelError as error:
        raise a.ServiceOpError(str(error), error.code) from None
