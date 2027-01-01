"""Moving services to another server: code, settings, data, managed databases, backups and visitors. See docs/moving.md.

The server that receives does the work, as one job (move.take): it asks the server the services are on for what it needs, through the
Monitor both have joined, because a server answers with up to 4 MB but takes only small requests. What it may ask, and for which
services, the Monitor has told the old server first (move.offer). Nothing is asked or answered without an offer.

  1  the new server gets the code at the same commit, the settings and the site's own tunnel. Nothing is started there.
  2  the data is copied while the site goes on running, databases too: a rehearsal that shows it all loads.
  3  the old server stops the services (held) and only what changed since is copied.
  4  they start on the new server and are checked. Visitors still get nowhere: this is the only time the site is away.
  5  the old server lets go (released), the new one opens the tunnel. From here the old copy stays switched off.
  6  the old copy is deleted when the person says so (move.finish). Until then a move back takes the data back with it.

Never two at once, whatever stops half way:
  - the old server holds for a limited time. Nobody said "released" by then: it starts its services again by itself.
  - the new server's copy has a shorter time. It stops by itself before the old one can start.
  - "released" is said by the old server, once, and only while it still holds. After that it never starts them again by itself, and
    the new server keeps asking until it knows the answer.

The state is ATS_HOME/moves.json. The daemon looks at it every few seconds (tick), so a power cut on either side ends in one of the
two servers serving, not in both and not in none.
"""
import asyncio
import base64
import contextlib
import fcntl
import hashlib
import json
import os
import re
import shutil
import stat
import threading
import time
import zlib
from concurrent.futures import ThreadPoolExecutor

import ats_apps
import ats_background
import ats_balance
import ats_databases
import ats_datamap
import ats_gate
import ats_manage_runtime as runtime
import ats_tunnels

OPS = {'move.check', 'move.room.check', 'move.offer', 'move.ask', 'move.read', 'move.work', 'move.take', 'move.cancel', 'move.finish', 'move.settle', 'move.status', 'move.force'}
ID_RE = re.compile(r'[0-9a-f]{16}')
SERVER_RE = re.compile(r'[0-9a-f]{32}')
ACTS = ('release', 'resume', 'done')      # questions that change something here
WORK = ('tunnel', 'dump', 'hold', 'retire', 'engine')
HOLD = 30 * 60                    # seconds: how long the old server waits before it starts its services again; asked for again while data is copied
SPARE = 120                       # seconds the new server's copy stops before that
PART = 2500 * 1024                # bytes of files in one answer: base64 and the Monitor's wrapping must stay under 4 MB
BLOCK = 1024 * 1024
BIG = 8 * BLOCK                   # files from this size are compared block by block when the new server has an older copy
STRETCH = 256 * BLOCK            # bytes of a file one answer may be about when it is compared
PAGE = 8000                       # files in one page of a listing
ASIDE = ('.ats.env', '.ats.docker.env', '.ats.database.json')
AWAKE = threading.local()


class MoveError(Exception):
    def __init__(self, message, code='conflict'):
        super().__init__(message)
        self.code = code


class Unreachable(MoveError):
    """No answer from the other server: nothing is wrong with the move, so it can go on by itself later."""


# ── state ─────────────────────────────────────────────────────────────────
def _path(a):
    return os.path.join(a.ATS_HOME, 'moves.json')


def read(a):
    try:
        with open(_path(a)) as stream:
            value = json.load(stream)
        return {k: v for k, v in value.items() if isinstance(v, dict)} if isinstance(value, dict) else {}
    except FileNotFoundError:
        return {}


@contextlib.contextmanager
def edit(a):
    with open(_path(a) + '.lock', 'a') as lock:
        os.chmod(lock.name, 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = read(a)
        before = json.dumps(state, sort_keys=True)
        yield state
        if json.dumps(state, sort_keys=True) != before:
            ats_tunnels._atomic(_path(a), json.dumps(state, indent=1), 0o600)


def _set(a, ident, **values):
    with edit(a) as state:
        if ident not in state:
            raise MoveError('This move is not known on this server any more', 'notfound')
        state[ident].update(values, at=time.time())
        return dict(state[ident])


def _get(a, ident, side=None):
    rec = read(a).get(ident) if isinstance(ident, str) and ID_RE.fullmatch(ident) else None
    if rec is None and side == 'from':                                         # a live copy that is kept up to date (ats_copies.py)
        import ats_copies
        rec = ats_copies.source(a, ident)
    if rec is None or (side and rec['side'] != side):
        raise MoveError('This move is not known on this server', 'notfound')
    return rec


# ── a service that must not run here ────────────────────────────────────────
OFF = {'from': ('holding', 'held', 'released'), 'to': ('taking', 'trial', 'releasing', 'failed', 'cancelling')}


def asleep(a, name, kind='names'):
    """The move, or the live copy, that keeps a service (or, with kind 'databases', a database) switched off on this server, or None."""
    import ats_copies
    for rec in read(a).values():
        if name in rec.get(kind, ()) and rec['state'] in OFF[rec['side']]:
            return rec
    return ats_copies.asleep(a, name, kind)


def why(rec, name):
    import ats_copies
    peer = rec['peer']['name']
    if rec.get('role'):
        return ats_copies.why(rec, name)
    if rec.get('copy'):
        return f'{name} and its live copy on {peer} are changing places right now. Try again when that has ended.'
    if rec['side'] == 'to':
        return f'{name} is still being moved here from {peer}. Finish or cancel the move in the Monitor first (Settings > Move a site).'
    if rec['state'] == 'released':
        return (f'{name} was moved to {peer}. This copy is switched off and its data is old. Work on it there, or move it back in the Monitor '
                '(Settings > Move a site).')
    return f'{name} is being moved to {peer} right now. Try again when that has ended.'


@contextlib.contextmanager
def awake(*names):
    """What the move itself does with these services is allowed."""
    before = getattr(AWAKE, 'names', frozenset())
    AWAKE.names = before | set(names)
    try:
        yield
    finally:
        AWAKE.names = before


READS = {'background.list', 'services.get', 'services.list', 'services.logs', 'services.logs.clear', 'services.resources', 'services.status_text', 'operations.get', 'backups.list', 'backups.read',
         'backups.verify', 'backups.tests.list', 'balance.status', 'databases.list', 'databases.backups', 'databases.backup.read', 'databases.backup.test', 'databases.where', 'repo.inspect', 'webhook.get', 'log.read',
         'preview.list', 'preview.plan', 'preview.logs', 'preview.update', 'preview.extend', 'preview.delete'}      # the test copies here are switched on, whatever became of their site


def guard(a, op, args):
    """Refuse an ordinary operation on something that is switched off here because of a move."""
    import ats_copies
    if op in READS or op.startswith(('move.', 'copy.')) or not isinstance(args, dict):
        return
    ats_copies.guard(a, op, args)
    if op == 'services.action' and args.get('action') == 'stop':
        return
    checks = [('databases', args.get('name')), ('names', args.get('service'))] if op.startswith('databases.') else [('names', args.get('name'))]
    for kind, name in checks:
        rec = asleep(a, name, kind) if isinstance(name, str) else None
        if rec:
            raise a.ServiceOpError(why(rec, name), 'conflict' if rec['state'] == 'released' or rec.get('role') else 'busy')


def may_start(a, name):
    """Called before anything starts a service's unit."""
    if name not in getattr(AWAKE, 'names', ()):
        rec = asleep(a, name)
        if rec:
            raise a.ServiceOpError(why(rec, name), 'conflict')
    import ats_copies
    ats_copies.may_start(a, name)


# ── what a service is made of ────────────────────────────────────────────
WITH_IT = ', and will be deleted with the old site here'           # what becomes of test copies after a move
SETTINGS = ('runtime', 'branch', 'workers', 'max_memory_mb', 'cpu_quota', 'container_port', 'entrypoint', 'database_mode') + ats_apps.CARRIED


def _databases(a, name):
    """The managed databases a service is linked to, each with the services here that use it."""
    out = {}
    for link in ats_databases.links_of(a, name):
        d = ats_databases.find(a, link['database_id'])
        out[d['id']] = (d, sorted({s['service'] for s in ats_databases.secrets_of(a, d) if s['service']}))
    return list(out.values())


def together(a, name):
    """The services that have to move together, because they share a database: [names]."""
    found, todo = set(), [name]
    while todo:
        current = todo.pop()
        if current not in found:
            found.add(current)
            todo += [x for _, users in _databases(a, current) for x in users]
    return sorted(found)


def _tree_size(root):
    total = 0
    for folder, folders, names in os.walk(root):
        for leaf in names:
            with contextlib.suppress(OSError):
                info = os.lstat(os.path.join(folder, leaf))
                total += info.st_size if stat.S_ISREG(info.st_mode) else 0
    return total


def _app_paths(a, directory):
    """What an app keeps in its own code folder and git does not have, like carry_over() for a redeploy, plus files changed by hand:
    the new server gets the site as it is, not as the repository says."""
    if not os.path.isdir(os.path.join(directory, '.git')):
        return []
    listed = runtime.user(a, ['git', 'ls-files', '-z', '--others', '--directory'], directory, timeout=60).split('\0')
    listed += runtime.user(a, ['git', 'ls-files', '-z', '--modified'], directory, timeout=60).split('\0')
    out, made = [], ats_apps.made_before(directory)                              # a build is made again on the other server
    for path in listed:
        path = os.path.normpath(path) if path else ''
        if path and not (runtime.REBUILT & set(path.split(os.sep))) and not ats_apps.is_built(path, made) and os.path.lexists(os.path.join(directory, path)):
            out.append(path)
    return sorted(set(out))


def _entries(root, start=''):
    """[path, kind, size, mtime, ctime, mode] for everything under root/start; for a link the 3rd is where it points."""
    first = os.path.join(root, start) if start else root
    stack = [first]
    while stack:
        path = stack.pop()
        try:
            info = os.lstat(path)
        except OSError:
            continue
        relative = os.path.relpath(path, root)
        if stat.S_ISLNK(info.st_mode):
            yield [relative, 'l', os.readlink(path), 0, 0, 0]
        elif stat.S_ISDIR(info.st_mode):
            if relative != '.':
                yield [relative, 'd', 0, 0, 0, info.st_mode & 0o777]
            with contextlib.suppress(OSError):
                stack += [os.path.join(path, x) for x in os.listdir(path) if x not in ('venv', 'node_modules', '.git', '__pycache__') or not start]
        elif stat.S_ISREG(info.st_mode):
            yield [relative, 'f', info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_mode & 0o777]


def _root(a, area, name):
    directory, database = runtime.paths(a, runtime.row(a, name))
    return {'data': database, 'app': directory}[area]


def files(a, area, name):
    root = _root(a, area, name)
    if area == 'data':
        found = _entries(root) if os.path.isdir(root) and not os.path.islink(root) else ()
    else:
        found = (e for start in _app_paths(a, root) for e in _entries(root, start))
    return sorted({e[0]: e for e in found if os.path.basename(e[0]) not in ASIDE}.values())


def check(a, args, alone=False):
    """What moving a service means, on the server it is on. Changes nothing. `alone`: it is about a live copy whose other half is gone."""
    import ats_copies
    name = a.validate_service_name(args.get('name', ''))
    s, names, problems, notes, databases, size = runtime.row(a, name), together(a, name), [], [], {}, 0
    for x in names:
        row = runtime.row(a, x)
        rec = asleep(a, x)
        if rec:
            problems.append(why(rec, x))
        mine, copies = ats_balance.shared(a).get(x), ats_copies.of(a, x)
        if copies and copies.get('peer') and not rec:
            problems.append(f"{x} has a live copy on {copies['peer']['name']}. Change places with it instead, or stop the live copy first.")
        elif mine and not alone and not any(x in r['names'] and r['state'] == 'open' for r in read(a).values()):
            problems.append(f'{x} is load balanced. Stop load balancing first: the site stays up on its main server.')
        if not mine:
            problems += ats_balance.check(a, {'name': x}, moving=True)['problems']
        if not a.check_systemd_active(x):
            problems.append(f'{x} is not running here. Start it first, so that ATS can tell whether it works the same after the move.')
        directory, database = runtime.paths(a, row)
        size += _tree_size(database) + sum(e[2] for e in files(a, 'app', x) if e[1] == 'f')
        value = ats_datamap.records(a).get(x) or {}
        if value.get('kind') == 'server':
            problems.append(f"{x} uses a database on this server that ATS did not make ({value.get('engine') or 'unknown'}). It would not find it on the other server. "
                            'Move that database into one ATS manages first, or let the app reach it from outside.')
        for d, _ in _databases(a, x):
            databases[d['id']] = d
    for d in databases.values():
        with ats_databases.at(a, d):
            size += ats_databases.size_of(a, d) or 0
        for other in json.loads(d['used_by']):
            notes.append(f"{other['service']} on {other['server']} uses the database {d['name']} too. Give it the new address after the move.")
        if d['public']:
            notes.append(f"The database {d['name']} is open to the outside. Its web address changes, because each server has an address of its own; its secrets stay the same.")
    import ats_previews
    tries = [c for x in names for c in ats_previews.copies(a, x)]
    if tries:
        notes.append(f"{'Its test copy stays' if len(tries) == 1 else 'Its test copies stay'} on this server{WITH_IT}.")
    if len(names) > 1:
        notes.append(f"{', '.join(x for x in names if x != name)} moves too, because it uses the same database.")
    return {'name': name, 'names': names, 'domain': s['domain'], 'domains': [runtime.row(a, x)['domain'] for x in names], 'size': size, 'problems': problems, 'notes': notes,
            'databases': sorted(d['name'] for d in databases.values()), 'runtimes': sorted({runtime.row(a, x)['runtime'] for x in names})}


def describe(a, names, copy=False):
    """Everything the new server needs to make the same services, secrets included. Only for the server the offer names."""
    import ats_api
    import ats_copies
    import ats_operations
    services, databases = [], {}
    for name in names:
        s = runtime.row(a, name)
        directory, _ = runtime.paths(a, s)
        try:
            branch = runtime.user(a, ['git', 'symbolic-ref', '-q', '--short', 'HEAD'], directory, timeout=20)
        except a.ServiceOpError:
            branch = ''                                       # on an exact commit, after a rollback
        t = ats_balance.shared(a).get(name)
        services.append({'name': name, 'domain': s['domain'], 'repo_url': s['repo_url'], 'settings': {k: s.get(k) for k in SETTINGS + (('private',) if ats_gate.known(s) else ()) + (('store',) if s.get('store') else ()) if s.get(k) is not None or k not in ats_apps.CARRIED}, 'auto_update': bool(s.get('auto_update', 1)),
                         'env': ats_api.read_env(a, s), 'commit': ats_operations.commit(a, s), 'detached': not branch, 'operations': ats_operations.config(a, name),
                         'tunnel': t['id'] if t else None, 'data': {k: v for k, v in (ats_datamap.records(a).get(name) or {}).items() if k in ('kind', 'engine', 'server', 'database', 'confirmed')}})
        for d, _ in _databases(a, name):
            databases[d['id']] = d
    out = []
    for d in databases.values():
        held = ats_databases.secrets_of(a, d)
        roles = [x for x in ats_databases._roles(d).values()] + [s['role'] for s in held]
        if copy:                                              # PostgreSQL itself copies the rest, and it may be stopped right now
            out.append({'record': d, 'secrets': held})
            continue
        with ats_databases.at(a, d):
            with ats_databases.admin(a) as c:
                verifiers = dict(c.query("SELECT rolname::text, coalesce(rolpassword, '') FROM pg_authid WHERE rolname = ANY($1::text[])", ['{' + ','.join(roles) + '}']).rows)
            with ats_databases.admin(a, d['pg']) as c:
                extensions = [r[0] for r in c.query("SELECT extname::text FROM pg_extension WHERE extname <> 'plpgsql'").rows]
            out.append({'record': d, 'secrets': held, 'verifiers': {k: v for k, v in verifiers.items() if v}, 'extensions': extensions, 'size': ats_databases.size_of(a, d)})
    engine = dict(ats_databases._main(a), **next((e for e in (ats_copies.engine_of(a, x) for x in databases) if e), {}))
    import ats_compose
    import ats_still
    images = {'images': {x: ats_compose.exact(a, runtime.row(a, x)) for x in names if ats_still.is_compose(a, x)}} if copy else {}
    return {**images, 'services': services, 'jobs': {x: ats_background.carried(a, x) for x in names}, 'databases': out, 'engine': {'version': engine.get('version'), 'port': engine.get('port'), 'host': engine.get('host')}}


# ── the server the services are on ──────────────────────────────────────────
def _peer(value):
    if not isinstance(value, dict) or not SERVER_RE.fullmatch(str(value.get('id', ''))) or not isinstance(value.get('name'), str) or not 1 <= len(value['name']) <= 64:
        raise ValueError('Name the other server')
    return {'id': value['id'], 'name': value['name']}


def _args(a, args):
    ident, names = args.get('id'), args.get('names')
    if not isinstance(ident, str) or not ID_RE.fullmatch(ident):
        raise ValueError('Invalid move')
    if not isinstance(names, list) or not 1 <= len(names) <= 20 or len(set(names)) != len(names):
        raise ValueError('Choose the services to move')
    return ident, sorted(a.validate_service_name(x) for x in names)


def offer(a, args):
    """The Monitor says that another server may ask this one for these services. Nothing changes yet."""
    ident, names = _args(a, args)
    peer, known = _peer(args.get('to')), read(a).get(ident)
    if known:
        if known['side'] != 'from' or known['names'] != names or known['peer']['id'] != peer['id']:
            raise MoveError('That move is about something else')
        return _public(known)
    found = check(a, {'name': names[0]})
    if found['names'] != names:
        raise MoveError('These services have to move together: ' + ', '.join(found['names']))
    if found['problems']:
        raise MoveError(' '.join(found['problems']))
    if any(set(names) & set(r['names']) and r['state'] not in ('open', 'deleted') for r in read(a).values()):
        raise MoveError('One of these services is already being moved')
    with edit(a) as state:
        state[ident] = {'id': ident, 'side': 'from', 'names': names, 'peer': peer, 'state': 'offered', 'work': {}, 'at': time.time(),
                        'databases': sorted({d['name'] for x in names for d, _ in _databases(a, x)}), 'made_tunnel': []}
    a.audit_log('MOVE_OFFERED', names[0], {'to': peer['name'], 'services': len(names)})
    return _public(read(a)[ident])


def _inside(root, relative):
    """A path inside root, never through a link."""
    if not isinstance(relative, str) or not relative or relative.startswith('/') or '\0' in relative or '..' in relative.split('/'):
        raise ValueError('Invalid path')
    path = os.path.join(root, relative)
    if os.path.realpath(os.path.dirname(path)) != os.path.join(os.path.realpath(root), os.path.dirname(relative)).rstrip('/'):
        raise ValueError('Invalid path')
    return path


def _source(a, rec, area, name, path):
    """The file one part is read from."""
    if area in ('data', 'app'):
        if name not in rec['names'] or os.path.basename(path or '') in ASIDE or (area == 'app' and runtime.REBUILT & set(str(path).split('/'))):
            raise ValueError('Not part of this move')
        return _inside(_root(a, area, name), path)
    if area == 'still' and rec.get('copy') and name in rec['names']:
        import ats_still
        return _inside(ats_still.source(a, rec, name), path)
    if area == 'dump':
        done = (rec.get('dumps') or {}).get(name)
        if not done:
            raise MoveError('That database has not been written out yet')
        return done['path']
    if area == 'lite':                                        # a snapshot of a SQLite file (ats_copies.snapshot)
        if not re.fullmatch(r'[0-9a-f]{24}', str(path)):
            raise ValueError('Not part of this move')
        return os.path.join(a.ATS_HOME, 'moves', rec['id'] + '.lite', path)
    if area == 'backup':
        found = next((b for b in _backups(a, rec) if b['name'] == name and b['filename'] == path), None)
        if not found:
            raise ValueError('Not part of this move')
        return found['path']
    raise ValueError('Unknown area')


def _backups(a, rec):
    """The backups on this server that go along: of each service and of each database."""
    out = []
    for name in rec['names']:
        for b in a.db.query("SELECT * FROM backups WHERE service_name=? AND location='local' ORDER BY id DESC LIMIT 7", (name,), fetch_all=True) or []:
            path = b['local_path'] or os.path.join(a.BACKUP_DIR, b['filename'])
            if os.path.isfile(path) and not os.path.islink(path):
                out.append({'kind': 'service', 'name': name, 'filename': b['filename'], 'path': path, 'size': os.path.getsize(path), 'sha256': b['checksum'], 'timestamp': b['timestamp']})
    for database in rec['databases']:
        d = ats_databases.find(a, database)
        for b in ats_databases._rows(a, "SELECT * FROM managed_backups WHERE database_id=? AND location='local' AND reason NOT IN ('before move', 'moving') ORDER BY created DESC LIMIT 7", (d['id'],)):
            if os.path.isfile(b['path']) and not os.path.islink(b['path']):
                out.append({'kind': 'database', 'name': d['name'], **{k: b[k] for k in ('filename', 'path', 'size', 'sha256', 'reason', 'created')}})
    return out


def _read_parts(a, rec, args):
    """Several pieces of files in one answer: [[area, name, path, offset, length]] -> [data or None when the file is gone]."""
    wanted, out, total = args.get('parts'), [], 0
    if not isinstance(wanted, list) or not 1 <= len(wanted) <= 2000:
        raise ValueError('parts must be a list')
    for area, name, path, offset, length in wanted:
        if not all(isinstance(x, int) and not isinstance(x, bool) and x >= 0 for x in (offset, length)):
            raise ValueError('Invalid part')
        total += length
        if total > PART:
            raise ValueError('Too much for one answer')
        try:
            with os.fdopen(os.open(_source(a, rec, area, name, path), os.O_RDONLY | os.O_NOFOLLOW), 'rb') as stream:
                stream.seek(offset)
                data = stream.read(length)
        except FileNotFoundError:
            out.append(None)
            continue
        packed = zlib.compress(data, 1)
        out.append(['z', base64.b64encode(packed).decode()] if len(packed) < len(data) * 0.9 else ['', base64.b64encode(data).decode()])
    return {'parts': out}


def _read(path, offset=0, length=None):
    """The blocks of a file, or of one stretch of it."""
    with open(path, 'rb') as stream:
        stream.seek(offset)
        left = float('inf') if length is None else length
        while left > 0:
            block = stream.read(int(min(BLOCK, left)))
            if not block:
                return
            left -= len(block)
            yield block


def _digest(path, offset=0, length=None):
    digest = hashlib.sha256()
    for block in _read(path, offset, length):
        digest.update(block)
    return digest.hexdigest()


def _blocks(path, offset=0, length=None):
    return [hashlib.blake2b(block, digest_size=16).hexdigest() for block in _read(path, offset, length)]


def _stretches(size):
    """A large file is asked about in stretches, so that no answer takes longer than a request may."""
    return [(offset, STRETCH) for offset in range(0, max(size, 1), STRETCH)]


def ask(a, args):
    """One question of the new server, passed on by the Monitor, which checked that it comes from there."""
    rec = _get(a, args.get('id'), 'from')
    if args.get('from') != rec['peer']['id']:
        raise MoveError('That server has no part in this move', 'notfound')
    if rec['state'] == 'deleted':
        raise MoveError('The old copy was deleted')
    what = args.get('what')
    import ats_still
    if what == 'set' and rec.get('copy'):
        import ats_copies
        mine = ats_copies.read(a)[rec['copy']]
        return {'databases': mine['databases'], 'password': mine['password']}
    if what == 'snapshot' and rec.get('copy'):
        import ats_copies
        return ats_copies.snapshot(a, rec, args)
    if what == 'state':
        return dict(_public(rec), final=rec.get('final'), work=_work(a, rec), dumps={k: {x: v[x] for x in ('size', 'sha256')} for k, v in (rec.get('dumps') or {}).items()})
    if what == 'describe':
        for name in rec['names']:
            missing = (ats_apps.features(runtime.row(a, name)) | ats_background.features(a, name) | ({'still'} if rec.get('copy') and ats_still.is_compose(a, name) else set())) - set(args.get('features') or ())
            if missing:                                                       # it would come up there without its build, or not at all
                raise MoveError(f"{name} {' and '.join(sorted(ats_apps.FEATURES[x] for x in missing))}. The ATS on the other server is too old for that. Update it there first.", 'conflict')
        return describe(a, rec['names'], copy=bool(rec.get('copy')))
    if what == 'owners':
        if args.get('name') not in rec['names'] or not isinstance(args.get('after', ''), str):
            raise ValueError('Not part of this move')
        import ats_compose
        if args.get('area') == 'still' and rec.get('copy'):
            return ats_still.owners(a, rec, args['name'], args.get('after', ''))
        return ats_compose.owners(a, args['name'], args.get('after', ''))
    if what == 'credentials':
        if args.get('name') not in rec['names']:
            raise ValueError('Not part of this move')
        return ats_balance.credentials(a, {'name': args['name']})
    if what == 'files':
        if args.get('name') not in rec['names'] or args.get('area') not in ('data', 'app') + (('still',) if rec.get('copy') else ()):
            raise ValueError('Not part of this move')
        after = args.get('after') or ''
        if args['area'] == 'still':
            listed = [e for e in ats_still.files(a, rec, args['name']) if e[0] > after]
            return {'files': listed[:PAGE], 'more': len(listed) > PAGE}
        if not after:
            os.sync()                                                         # a file changed through memory gets a new time only after its pages were written out
        listed = files(a, args['area'], args['name'])
        if args.get('live'):
            import ats_copies
            listed = ats_copies.lite(listed, _root(a, args['area'], args['name']))
        listed = [e for e in listed if e[0] > after]
        return {'files': listed[:PAGE], 'more': len(listed) > PAGE}
    if what == 'parts':
        return _read_parts(a, rec, args)
    if what in ('blocks', 'digest'):
        path, offset = _source(a, rec, args.get('area'), args.get('name'), args.get('path')), args.get('offset')
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError('Invalid part')
        return {'value': (_blocks if what == 'blocks' else _digest)(path, offset, STRETCH)}
    if what == 'backups':
        return {'backups': [{k: v for k, v in b.items() if k != 'path'} for b in _backups(a, rec)]}
    if what == 'release':
        return release(a, rec['id'])
    if what == 'resume':
        return _public(resume(a, rec['id'], 'The other server gave the move up'))
    if what == 'done':
        for name in rec['names']:
            t = ats_balance.shared(a).get(name)
            if t and t.get('role') == 'owner':
                ats_balance.hand_over(a, name)
        if rec.get('copy') and rec['state'] == 'released':                     # the two changed places, and both know it
            with edit(a) as state:
                state.pop(rec['id'], None)
        return _public(rec)
    raise ValueError('Unknown question')


def _me():
    """This process, in a way that a later one with the same number cannot be taken for it."""
    with open(f'/proc/{os.getpid()}/stat') as stream:
        return {'pid': os.getpid(), 'started': stream.read().rsplit(')', 1)[1].split()[19]}


def _running(rec):
    return _alive(rec.get('pid'), rec.get('started'))


def look(a, args):
    """ask() for the questions that change nothing: there are hundreds in a move, and the log keeps only what acts."""
    if args.get('what') in ACTS:
        raise ValueError('Unknown question')
    return ask(a, args)


def _alive(pid, started):
    try:
        with open(f'/proc/{int(pid)}/stat') as stream:
            return stream.read().rsplit(')', 1)[1].split()[19] == started
    except (OSError, ValueError, IndexError, TypeError):
        return False


def _work(a, rec):
    """What this server was asked to prepare. Work whose process is gone did not finish."""
    out = {}
    for key, w in rec.get('work', {}).items():
        if w['state'] == 'running' and not _running(w):
            w = dict(w, state='failed', error='It was interrupted')
        out[key] = {k: w.get(k) for k in ('state', 'error', 'turn')}
    return out


def work(a, args):
    """The slow things the new server asks for: a job here, whose outcome it reads with ask(state)."""
    rec, do, turn = _get(a, args.get('id'), 'from'), args.get('do'), args.get('turn')
    if args.get('from') != rec['peer']['id'] or do not in WORK or not isinstance(turn, int) or isinstance(turn, bool):
        raise ValueError('Unknown work')
    if (rec['work'].get(do) or {}).get('turn') == turn and _work(a, rec)[do]['state'] in ('running', 'done'):
        return _public(rec)                                                    # asked twice: the answer was lost on the way

    def note(state, error=None):
        with edit(a) as everything:
            everything[rec['id']]['work'][do] = dict(_me(), state=state, error=error, turn=turn)
    note('running')
    try:
        {'tunnel': _own_tunnels, 'dump': _dumps, 'hold': _hold, 'retire': _retire, 'engine': _own_engine}[do](a, rec, args)
    except BaseException as error:
        note('failed', str(error)[:900] or type(error).__name__)
        raise
    note('done')
    return _public(_get(a, rec['id']))


def _own_tunnels(a, rec, args):
    """Every site gets a tunnel of its own, which two servers can run: then a move changes no DNS record."""
    for name in rec['names']:
        if name not in ats_balance.shared(a):
            runtime.log(a, f'Giving {name} a tunnel of its own')
            ats_balance.start(a, {'name': name}, moving=True)          # only one of the two serves at a time
            with edit(a) as state:
                state[rec['id']]['made_tunnel'].append(name)


def _own_engine(a, rec, args):
    import ats_copies
    if not rec.get('copy'):
        raise ValueError('Unknown work')
    ats_copies.own_engine(a, rec, args)


def _dumps(a, rec, args):
    """Write each database out. While the move holds, nobody can write to them any more, so this is the last word."""
    made = {}
    for database in rec['databases']:
        d = ats_databases.find(a, database)
        with ats_databases._lock(a), ats_databases.at(a, d):
            row = runtime.step(a, 'backup', lambda: ats_databases.dump(a, d, 'moving'))
            made[database] = {'path': row['path'], 'size': row['size'], 'sha256': row['sha256']}
            ats_databases._retain(a, d, 'moving', 'local', 1)
    _set(a, rec['id'], dumps=made)


def _close_databases(a, rec, closed):
    """While a move holds or after it, nothing signs in to these databases on this server: not an app, not the web address."""
    if rec.get('copy'):
        import ats_copies
        return ats_copies.close(a, rec, closed)
    q = ats_databases.pg.name
    for database in rec['databases']:
        d = ats_databases.find(a, database)
        roles = {ats_databases._roles(d)['rw'], ats_databases._roles(d)['ro']} | {s['role'] for s in ats_databases.secrets_of(a, d)}
        with ats_databases.at(a, d), ats_databases.admin(a) as c:
            for role in sorted(roles):
                c.run(f"ALTER ROLE {q(role)} {'NOLOGIN' if closed else 'LOGIN'}")
                if closed:
                    ats_databases._end_sessions(c, 'usename', role)
    if rec['databases']:
        ats_databases.write_state(a)


def _hold(a, rec, args):
    """Stop the services and keep them stopped for a while. Asked for again, it only gives more time."""
    seconds = args.get('seconds', HOLD)
    if isinstance(seconds, bool) or not isinstance(seconds, int) or not 5 <= seconds <= 3 * 3600:
        raise ValueError('seconds must be between 5 and 10800')
    with edit(a) as state:
        mine = state[rec['id']]
        if mine['state'] not in ('offered', 'holding', 'held'):
            raise MoveError('This server has already let go of these services')
        again = mine['state'] == 'held'
        mine.update(state=mine['state'] if again else 'holding', until=time.time() + seconds)
    if again:
        return
    try:
        with awake(*rec['names']):
            for name in rec['names']:
                ats_balance.pause(a, {'name': name})                          # no visitors first, so nobody meets a site that is going down
                a.run_root(['systemctl', 'disable', name])                    # a restart of this machine must not bring it back beside the new one
                with a.service_lock(name):
                    a._systemctl('stop', name)
                if a.check_systemd_active(name):
                    raise MoveError(f'{name} did not stop')
        _close_databases(a, rec, True)
        with edit(a) as state:
            if state[rec['id']]['state'] != 'holding':
                raise MoveError('The time ran out while the services were being stopped')
            state[rec['id']]['state'] = 'held'
    except BaseException:
        resume(a, rec['id'], 'Stopping the services failed')
        raise
    a.audit_log('MOVE_HELD', rec['names'][0], {'to': rec['peer']['name'], 'seconds': seconds})


def _retire(a, rec, args):
    """The person said this server was gone and the other one took over without its word. It is back: its copy is old now."""
    if rec['state'] in ('released', 'deleted'):
        return
    _set(a, rec['id'], state='released', until=None, released=time.time())
    with awake(*rec['names']):
        for name in rec['names']:
            with contextlib.suppress(Exception):
                ats_balance.pause(a, {'name': name})
            a.run_root(['systemctl', 'disable', name])
            with a.service_lock(name):
                a._systemctl('stop', name)
    _close_databases(a, rec, True)
    a.audit_log('MOVE_RETIRED', rec['names'][0], {'to': rec['peer']['name']})


def release(a, ident):
    """The point of no return, decided here and nowhere else: from now on these services belong to the other server."""
    with edit(a) as state:
        rec = state[ident]
        if rec['state'] == 'released':
            return _public(rec)
        if rec['state'] != 'held' or time.time() >= rec['until']:
            raise MoveError('This server did not wait any longer and runs the services itself')
        rec.update(state='released', released=time.time(), until=None, at=time.time())
        for other, old in list(state.items()):                                 # an earlier move that brought them here is history now
            if other != ident and set(old['names']) & set(rec['names']) and old['state'] in ('open', 'released'):
                del state[other]
    if rec.get('copy'):
        import ats_copies
        ats_copies.left(a, rec)
    a.audit_log('MOVE_RELEASED', rec['names'][0], {'to': rec['peer']['name']})
    return _public(rec)


def resume(a, ident, reason=''):
    """Take the services up again here: the move did not happen. Never after they were released."""
    with edit(a) as state:
        rec = state[ident]
        if rec['state'] in ('offered', 'released', 'deleted'):
            return dict(rec)
        rec.update(state='resuming', until=None, at=time.time())
    failed = []
    with awake(*rec['names']):
        try:
            _close_databases(a, rec, False)
        except Exception as error:
            failed.append(f'its database: {error}')
        for name in rec['names']:
            try:
                a.run_root(['systemctl', 'enable', name])
                with a.service_lock(name):
                    a._systemctl_and_verify('start', name)
                ats_balance.pause(a, {'name': name}, False)
            except Exception as error:
                failed.append(f'{name}: {error}')
    import ats_operations
    ats_operations.init(a)
    message = 'After a move that did not happen, this could not be started again: ' + a.redact_repo_url('; '.join(failed))[:400]
    ats_operations.alert(a, 'move:' + ident, rec['names'][0], 'service', message, bool(failed))
    rec = _set(a, ident, state='resuming' if failed else 'offered', tried=time.time())
    a.audit_log('MOVE_RESUMED', rec['names'][0], {'reason': reason, 'failed': len(failed)})
    return rec


# ── the server that gets them ───────────────────────────────────────────────
def room(a, args):
    """What stands in the way on the server the services would go to. `about` is what check() said on the other one."""
    about, problems = args.get('about'), []
    if not isinstance(about, dict) or not isinstance(about.get('names'), list) or not isinstance(about.get('domains'), list):
        raise ValueError('Say what would be moved')
    names, domains = [a.validate_service_name(x) for x in about['names'][:20]], [a._check_domain_format(x) for x in about['domains'][:20]]
    if not ats_tunnels.cloudflared_binary():
        problems.append('cloudflared is not installed on this server. Install it in Settings > This server > Tunnels.')
    cfg = a._ats_load_config_file()
    for name, domain in zip(names, domains):
        old = asleep(a, name)
        if a.db.query('SELECT 1 FROM services WHERE name=?', (name,), fetch_one=True) and not (old and old['side'] == 'from' and old['state'] == 'released'):
            problems.append(f'This server already has a service named {name}.')
        mine = ats_balance.shared(a).get(name)
        for t, _ in ats_tunnels.routed_by(a, domain, exclude=mine['id'] if mine else None):
            problems.append(f"{domain} is already served by the tunnel {t['name']} on this server.")
        if ats_balance._account_for(a, cfg, domain) is None:
            problems.append(f'No Cloudflare account added on this server can manage {domain}, so nobody could change its address after the move. Add the account here first '
                            '(Settings > This server > Tunnels).')
    if {'docker', 'compose'} & set(about.get('runtimes') or []) and not shutil.which('docker'):
        problems.append('Docker is not installed on this server.')
    elif 'compose' in (about.get('runtimes') or []) and not runtime.installed_program('docker-compose'):
        problems.append('Docker Compose is not installed on this server. Install it in Settings > This server.')
    if about.get('databases'):
        if not ats_databases.engine(a).get('port'):
            problems.append('Databases are not set up on this server. Open Databases in the Monitor and press Set up databases.')
        else:
            for name in about['databases'][:50]:
                rec = asleep(a, name, 'databases')
                if ats_databases._rows(a, 'SELECT 1 FROM managed_databases WHERE name=?', (name,)) and not (rec and rec['state'] == 'released'):
                    problems.append(f'This server already has a database named {name}. Rename one of them first.')
    import ats_api
    storage = ats_api.settings(a)['storage_root']
    free, size = a._free_bytes(storage), about.get('size')
    if isinstance(size, int) and free is not None and size * 2 + 512 * 1024 ** 2 > free:
        problems.append(f'This server has {free // 1024 ** 2} MB free. The move needs about {(size * 2) // 1024 ** 2 + 512} MB.')
    return {'problems': problems}


def _relay(a):
    """How this server asks the other one: through the Monitor."""
    import ats_agent
    import ats_cluster
    store = ats_cluster.Store()

    def send(ident, what, args, timeout):
        try:
            return ats_agent.move_request(store, ident, what, args, timeout)
        except ats_agent.Refused as error:
            raise MoveError(str(error), error.code) from None
    return send


def _way(a, ident):
    rec = read(a).get(ident) or {}
    if rec.get('copy'):                                                        # the two servers of a live copy have a line of their own
        import ats_copies
        return ats_copies.Line(rec['peer']['id'])
    return _relay(a)


class Asker:
    """Questions to the other server that survive a lost connection. A refusal is an answer and is not repeated."""
    def __init__(self, a, ident, send=None, patience=1800):
        self.a, self.ident, self.send, self.patience, self.quiet = a, ident, send or _way(a, ident), patience, True

    def __call__(self, what, patience=None, timeout=150, **args):
        import ats_agent
        end, wait = time.monotonic() + (self.patience if patience is None else patience), 2
        while True:
            try:
                return self.send(self.ident, what, args, timeout)
            except (ats_agent.AgentError, OSError) as error:
                if time.monotonic() + wait >= end:
                    raise Unreachable(f'The other server could not be reached: {error}', 'failed') from None
                if self.quiet:
                    self.quiet = False
                    runtime.log(self.a, f'The connection is down ({str(error)[:160]}). Trying again until it is back...', 'warn')
                time.sleep(wait)
                wait = min(wait * 2, 20)

    def _begin(self, do, turn, args):
        for attempt in range(60):
            try:
                return self('work', do=do, turn=turn, **args)
            except MoveError as error:
                if error.code != 'busy' or attempt == 59:                      # the job before this one is just ending there
                    raise
                time.sleep(1)

    def work(self, do, patience=6 * 3600, **args):
        """Have the other server do something slow, and wait for it."""
        turn = int(time.time() * 1000)
        self._begin(do, turn, args)
        end, seen = time.monotonic() + patience, time.monotonic()
        while time.monotonic() < end:
            state = (self('state')['work'].get(do)) or {}
            if state.get('turn') == turn:
                if state['state'] == 'done':
                    return
                if state['state'] == 'failed':
                    raise MoveError(f"On the other server: {state.get('error') or 'it failed'}", 'failed')
                seen = time.monotonic()
            elif time.monotonic() - seen > 120:                                # the job never began there
                self._begin(do, turn, args)
                seen = time.monotonic()
            time.sleep(.5)
        raise MoveError('The other server took too long', 'failed')


def _known_path(a, ident, name, area):
    folder = os.path.join(a.ATS_HOME, 'moves')
    os.makedirs(folder, mode=0o700, exist_ok=True)
    return os.path.join(folder, f'{ident}.{name}.{area}.json')


def copy_files(a, ask, ident, name, area, last, say=None, live=False, root=None, remember=None):
    """Make this server's folder the same as the other one's. What was already copied and has not changed since is left alone, so
    the last round is short. `live`: again and again while the site runs there, so its SQLite files come as snapshots.
    `root`, `remember`: into this folder instead of the service's own, with this note of what it holds (ats_still.py).
    Returns the bytes that crossed."""
    beside, root = root is not None, root or _root(a, area, name)
    if os.path.islink(root):
        raise MoveError(f'{root} is a link')
    os.makedirs(root, exist_ok=True)
    remember = remember or _known_path(a, ident, name, area)
    try:
        with open(remember) as stream:
            known = json.load(stream)
    except (OSError, ValueError):
        known = {}
    listed, after = [], ''
    while True:
        page = ask('files', area=area, name=name, after=after, **({'live': True} if live else {}))
        listed += page['files']
        if not page['more']:
            break
        after = page['files'][-1][0]
    owner = {'user': a.SERVICE_USER, 'group': a.SERVICE_GROUP}
    here = {e[0]: e for e in listed}
    # First what must go: a file where a folder comes now, and what the other server does not have (any more).
    present = [e[0] for e in _entries(root)] if area in ('data', 'still') else [p for p in known if p not in here]
    for path in sorted(present, reverse=True):
        target = os.path.join(root, path)
        entry = here.get(path)
        kind = 'l' if os.path.islink(target) else 'd' if os.path.isdir(target) else 'f' if os.path.lexists(target) else None
        if kind and (entry is None or {'s': 'f'}.get(entry[1], entry[1]) != kind):
            if kind == 'd':
                with contextlib.suppress(OSError):
                    os.rmdir(target)
            else:
                os.unlink(target)
        if entry is None:
            known.pop(path, None)
    todo, lites, crossed, total = [], [], 0, 0
    for path, kind, size, changed, _, mode in listed:
        target = _inside(root, path) if kind != 'd' else os.path.join(root, path)
        if kind == 'd':
            os.makedirs(target, exist_ok=True)
            shutil.chown(target, **owner)
            os.chmod(target, mode | 0o700)
        elif kind == 'l':
            if not os.path.islink(target) or os.readlink(target) != size:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(target)
                os.symlink(size, target)
            known[path] = ['l']
        elif kind == 'x':
            continue
        elif kind == 's':
            if known.get(path) != here[path][1:5] or not os.path.isfile(target):
                lites.append(here[path])
        elif (live or beside) and path not in known and _same(target, size, changed):       # this server had it already, before the two changed places
            known[path] = here[path][2:5]
        elif known.get(path) != here[path][2:5] or not os.path.isfile(target) or os.path.getsize(target) != size:
            known.pop(path, None)
            todo.append(here[path])
            total += size
    if todo and say:
        say(f"{name}: {len(todo)} file{'s' if len(todo) != 1 else ''} to copy, {total / 1024 ** 2:.1f} MB")
    ats_tunnels._atomic(remember, json.dumps(known), 0o600)

    def pieces():
        for entry in todo:
            path, _, size = entry[:3]
            target = os.path.join(root, path)
            if os.path.islink(target) or os.path.isdir(target):
                raise MoveError(f'{target} is in the way')
            old = _blocks(target) if size >= BIG and os.path.isfile(target) else []
            new = [x for offset, _ in _stretches(size) for x in ask('blocks', area=area, name=name, path=path, offset=offset)['value']] if old else []
            with os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600), 'wb') as stream:
                stream.truncate(size)
            if size == 0:
                yield entry, 0, 0
            step = BLOCK
            for offset in range(0, size, step):
                index = offset // BLOCK
                if index < len(new) and index < len(old) and new[index] == old[index]:
                    continue
                yield entry, offset, min(step, size - offset)

    def batches():
        batch, weight = [], 0
        for piece in pieces():
            if batch and (weight + piece[2] > PART or len(batch) >= 1000):
                yield batch
                batch, weight = [], 0
            batch.append(piece)
            weight += piece[2]
        if batch:
            yield batch

    def fetch(batch):
        return batch, ask('parts', parts=[[area, name, e[0], offset, length] for e, offset, length in batch])['parts']

    gone, shown = set(), time.monotonic()
    with ThreadPoolExecutor(3) as pool:
        waiting, source = [], batches()
        while True:
            while len(waiting) < 4:
                batch = next(source, None)
                if batch is None:
                    break
                waiting.append(pool.submit(fetch, batch))
            if not waiting:
                break
            batch, answers = waiting.pop(0).result()
            for (entry, offset, length), answer in zip(batch, answers):
                data = None if answer is None else base64.b64decode(answer[1])
                if data is not None and answer[0] == 'z':
                    data = zlib.decompress(data)
                if data is None or len(data) != length:
                    if last:
                        raise MoveError(f'{entry[0]} changed on the other server although the service is stopped there. Something else writes to it', 'failed')
                    gone.add(entry[0])                                          # it changed while the site runs: the last round takes it
                    continue
                with open(os.path.join(root, entry[0]), 'r+b') as stream:
                    stream.seek(offset)
                    stream.write(data)
                crossed += length
            if say and time.monotonic() - shown > 10:
                shown = time.monotonic()
                say(f'{name}: {crossed / 1024 ** 2:.0f} of about {total / 1024 ** 2:.0f} MB')
    for entry in todo:
        path, _, size, changed, _, mode = entry
        target = os.path.join(root, path)
        if path in gone:
            continue
        with open(target, 'rb') as stream:
            if last:
                os.fsync(stream.fileno())
            magic = stream.read(16) == ats_datamap.MAGIC
        shutil.chown(target, **owner)
        os.chmod(target, mode | 0o600)
        os.utime(target, ns=(changed, changed))
        if last and magic and any(ask('digest', area=area, name=name, path=path, offset=offset)['value'] != _digest(target, offset, length) for offset, length in _stretches(size)):
            raise MoveError(f'The copy of the database file {path} is not the same as the original', 'failed')
        known[path] = entry[2:5]
    for entry in lites:
        crossed += _take_lite(a, ask, name, area, root, entry, owner)
        known[entry[0]] = entry[1:5]
    ats_tunnels._atomic(remember, json.dumps(known), 0o600)
    return crossed


def _same(path, size, changed):
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(info.st_mode) and info.st_size == size and info.st_mtime_ns == changed


def _take_lite(a, ask, name, area, root, entry, owner):
    """A snapshot of one SQLite file, put in place of the older one in a single step. Of a large one only the changed blocks cross."""
    target = os.path.join(root, entry[0])
    made = ask('snapshot', area=area, name=name, path=entry[0])
    waiting, crossed = target + '.ats-new', 0
    old = _blocks(target) if made['size'] >= BIG and os.path.isfile(target) else []
    new = [x for offset, _ in _stretches(made['size']) for x in ask('blocks', area='lite', name=name, path=made['key'], offset=offset)['value']] if old else []
    try:
        with os.fdopen(os.open(waiting, os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600), 'r+b') as stream:
            stream.truncate(made['size'])
            wanted = []
            for index in range(-(-made['size'] // BLOCK)):
                if index < len(old) and old[index] == new[index]:
                    with open(target, 'rb') as before:
                        before.seek(index * BLOCK)
                        stream.seek(index * BLOCK)
                        stream.write(before.read(BLOCK))
                else:
                    wanted.append((index * BLOCK, min(BLOCK, made['size'] - index * BLOCK)))
            for at in range(0, len(wanted), 2):
                batch = wanted[at:at + 2]
                for (offset, length), answer in zip(batch, ask('parts', parts=[['lite', name, made['key'], offset, length] for offset, length in batch])['parts']):
                    data = base64.b64decode(answer[1]) if answer else b''
                    stream.seek(offset)
                    stream.write(zlib.decompress(data) if answer and answer[0] == 'z' else data)
                    crossed += length
            stream.flush()
            os.fsync(stream.fileno())
        if _digest(waiting) != made['sha256']:
            raise MoveError(f'The copy of the database file {entry[0]} did not arrive whole', 'failed')
        shutil.chown(waiting, **owner)
        os.chmod(waiting, entry[5] | 0o600)
        for beside in ('-wal', '-shm', '-journal'):                            # they belong to the older one
            with contextlib.suppress(FileNotFoundError):
                os.unlink(target + beside)
        os.replace(waiting, target)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(waiting)
    return crossed


def _here_url(value, about, port, host):
    """An address of a managed database in a service's settings, as it is on this server."""
    old = about['engine']
    if old.get('port'):
        value = re.sub(rf"(@(?:127\.0\.0\.1|localhost)):{int(old['port'])}/", rf"\g<1>:{port}/", value)
    if old.get('host') and host:
        value = value.replace(f"https://{old['host']}/", f'https://{host}/')
    return value


def _env_here(a, service, about):
    e = ats_databases.engine(a)
    linked = {name for d in about['databases'] for s in d['secrets'] if s['service'] == service['name'] for name in ats_databases._env_names(s)}
    return {k: _here_url(v, about, e.get('port'), e.get('host')) if k in linked else v for k, v in service['env'].items()}


def _places(a, name):
    import ats_api
    root = ats_api.settings(a)['storage_root']
    return [*runtime.paths(a, {'name': name, 'storage_path': root}), a._unit_path(name), os.path.join(getattr(a, 'LOGROTATE_DIR', '/etc/logrotate.d'), 'ats-' + name)]


def _fetch(a, directory, s, service):
    """The other server's commit into the clone here. Its service may follow another branch, or another repository, than when this copy was made."""
    url = service['repo_url']
    if url != s.get('repo_url'):
        runtime.user(a, ['git', 'remote', 'set-url', 'origin', url], directory)
    problem = None
    for branch in dict.fromkeys((service['settings'].get('branch') or 'main', s.get('branch') or 'main')):          # a new branch counts from the next update on
        try:
            runtime.git_remote(a, ['git', 'fetch', 'origin', branch], directory, url)
            return runtime.user(a, ['git', 'cat-file', '-e', service['commit'] + '^{commit}'], directory)
        except a.ServiceOpError as error:
            problem = problem or error
    raise problem


def _take_service(a, ask, rec, about, service, note=None):
    """The code, the settings and the unit on this server, stopped."""
    import ats_operations
    name, note = service['name'], note or _set
    env = _env_here(a, service, about)
    given = ask('credentials', name=name)
    mine = ats_balance.shared(a).get(name)
    if mine and mine.get('role') == 'owner':
        ats_balance.hand_over(a, name)                                        # moved back before the last move had settled
    ats_balance.join(a, {k: given[k] for k in ('name', 'domain', 'tunnel', 'credentials')})
    here = a.db.query('SELECT * FROM services WHERE name=?', (name,), fetch_one=True)
    if not here:
        if rec.get('staging') == name:                                         # an attempt that was cut off half way through this
            for path in _places(a, name):
                if os.path.isdir(path) and not os.path.islink(path):
                    shutil.rmtree(path)
                elif os.path.lexists(path):
                    os.unlink(path)
        elif any(os.path.lexists(path) for path in _places(a, name)):
            raise MoveError(f'There are files of an earlier {name} on this server: ' + ', '.join(p for p in _places(a, name) if os.path.lexists(p)))
        note(a, rec['id'], staging=name)
        wanted = {k: v for k, v in service['settings'].items() if v is not None}
        wanted.update(name=name, domain=service['domain'], repo_url=service['repo_url'], env=env, auto_update=service['auto_update'], tunnel=given['tunnel'])
        runtime.deploy(a, wanted, staged=service)
        note(a, rec['id'], staging=None)
    else:
        s = dict(here)
        directory, _ = runtime.paths(a, s)
        fresh = dict(s, **{k: service['settings'].get(k) for k in ats_apps.CARRIED})
        moved_on = ats_operations.commit(a, s) != service['commit']
        if moved_on:
            runtime.step(a, 'clone', lambda: _fetch(a, directory, s, service))
            runtime.step(a, 'checkout', lambda: runtime.at_commit(a, directory, service))
        if moved_on or any(fresh[k] != s.get(k) for k in ats_apps.CARRIED):
            runtime.step(a, 'build' if s['runtime'] in ats_apps.CONTAINERS else 'deps', lambda: runtime.dependencies(a, fresh))
            ats_apps.adopt(a, s, fresh)
        # An entry point that was taken away over there is taken away here too: only "nothing" says so.
        wanted = {k: v for k, v in service['settings'].items() if (v is not None or k == 'entrypoint') and k not in ('runtime', 'database_mode', 'private', 'store') + ats_apps.CARRIED}
        runtime.sql(a, 'UPDATE services SET private=?, store=? WHERE name=?', (ats_gate.prepared(service['settings'].get('private')), service['settings'].get('store'), name))      # before its route is looked at
        runtime.configure(a, dict(wanted, name=name, domain=service['domain'], repo_url=service['repo_url'], env=env, auto_update=service['auto_update'], tunnel=given['tunnel']), balancing=True)
        runtime.sql(a, 'UPDATE services SET database_mode=? WHERE name=?', (service['settings']['database_mode'], name))
        ats_gate.lead(a, runtime.row(a, name))
    ats_operations.init(a)
    ats_operations.set_config(a, dict(service['operations'], name=name))


def _take_dump(a, ask, database, dump, folder):
    """Fetch one written-out database. Returns its path here."""
    path, offset = os.path.join(folder, database + '.dump'), 0
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'wb') as stream, ThreadPoolExecutor(3) as pool:
        for answer in pool.map(lambda at: ask('parts', parts=[['dump', database, None, at, min(PART, dump['size'] - at)]])['parts'][0], range(0, dump['size'], PART)):
            data = base64.b64decode(answer[1]) if answer else b''
            stream.write(zlib.decompress(data) if answer and answer[0] == 'z' else data)
    if _digest(path) != dump['sha256']:
        raise MoveError(f'The database {database} did not arrive whole', 'failed')
    return path


def _take_databases(a, ask, rec, about, folder):
    """Write them out on the other server, fetch them and load them here, over what an earlier round loaded."""
    if not about['databases']:
        return
    ask.work('dump')
    dumps = ask('state')['dumps']
    for d in about['databases']:
        name = d['record']['name']
        runtime.log(a, f"Copying the database {name} ({dumps[name]['size'] / 1024 ** 2:.1f} MB)")
        path = _take_dump(a, ask, name, dumps[name], folder)
        with ats_databases._lock(a):
            ats_databases.arrive(a, d, path)
        os.unlink(path)
    e = ats_databases.engine(a)
    ats_databases._write_unit(a, ats_databases.POSTGRES, ats_databases._postgres_unit(a, e))


def _still_time(a, ident):
    rec = _get(a, ident, 'to')
    if rec['state'] not in ('taking', 'trial') or (rec.get('until') and time.time() >= rec['until']):
        raise MoveError('The other server would not wait any longer, so nothing was moved', 'failed')


def _stop_here(a, names):
    with awake(*names):
        for name in names:
            if a.db.query('SELECT 1 FROM services WHERE name=?', (name,), fetch_one=True):
                with contextlib.suppress(Exception):
                    a.run_root(['systemctl', 'disable', name])
                a._systemctl('stop', name)


def take(a, args, send=None):
    """Bring the services here. Run again with the same id after a failure, it goes on with what is already here."""
    import ats_copies
    import ats_still
    ident, names = _args(a, args)
    peer, copy = _peer(args.get('from')), args.get('copy')
    hold_for, spare = (ats_copies.HOLD, ats_copies.SPARE) if copy else (HOLD, SPARE)
    with edit(a) as state:
        rec = state.get(ident)
        if rec and (rec['side'] != 'to' or rec['names'] != names or rec['peer']['id'] != peer['id']):
            raise MoveError('That move is about something else')
        if rec and rec['state'] == 'open' and rec['phase'] == 'done' and not rec.get('notes'):
            return _public(rec)
        if rec and (rec['state'] in ('taking', 'trial', 'releasing') or rec['phase'] == 'opening') and _running(rec) and rec['pid'] != os.getpid():
            raise MoveError('This move is already running', 'busy')
        if rec and rec['state'] in ('releasing', 'cancelling', 'open'):
            pass
        elif rec is None:
            problems = [] if copy else room(a, {'about': args.get('about')})['problems']
            if problems:
                raise MoveError(' '.join(problems))
            rec = {'id': ident, 'side': 'to', 'names': names, 'peer': peer, 'databases': [], 'state': 'taking', 'phase': 'start', 'until': None, 'error': None, **({'copy': copy} if copy else {})}
        else:
            rec.update(state='taking', error=None, until=None, again=False)
        state[ident] = dict(rec, at=time.time(), **_me())
    ask = Asker(a, ident, send)
    if rec['state'] == 'cancelling':
        raise MoveError('This move is being cancelled')
    if rec['state'] == 'open':                                                # the site is here; something after it went wrong
        return _finish_opening(a, ident, ask)
    if rec['state'] == 'releasing':
        settled = settle_release(a, ident, ask)
        if settled['state'] == 'open':
            return _finish_opening(a, ident, ask)
        _set(a, ident, state='taking', error=None, until=None)
    held = False
    say = lambda text: runtime.log(a, text)
    try:
        with awake(*names), ats_copies.placed(a, rec):
            _stop_here(a, names)
            runtime.step(a, 'move_tunnel', lambda: ask.work('tunnel'))
            about = ask('describe', features=sorted(ats_apps.FEATURES))
            _set(a, ident, phase='services', databases=sorted(d['record']['name'] for d in about['databases']))
            if not copy:
                _check_databases(a, about)
                for service in about['services']:
                    _take_service(a, ask, rec, about, service)
            _set(a, ident, phase='copy')
            with _scratch(a) as folder:
                def copying():
                    for name in names:
                        whole = copy and ats_still.is_compose(a, name)
                        if whole:
                            ats_still.take(a, ask, copy, name, say)
                        for area in ('app',) if whole else ('data', 'app'):
                            crossed = copy_files(a, ask, copy or ident, name, area, False, say, live=bool(copy))
                        s = runtime.row(a, name)
                        if crossed and s['runtime'] in ats_apps.CONTAINERS:               # files git does not have can be part of the image
                            runtime.dependencies(a, s)
                runtime.step(a, 'move_copy', copying)
                if not copy:
                    runtime.step(a, 'move_databases', lambda: _take_databases(a, ask, rec, about, folder))
                # What takes long is here now. A second round while the site still runs makes the pause shorter.
                copying()

                def hold():
                    nonlocal held
                    held = True
                    more_time(first=True)

                def more_time(first=False):
                    asked = time.time()
                    if first or _get(a, ident)['until'] - asked < hold_for / 2:
                        if first:
                            _set(a, ident, phase='last', until=asked + hold_for - spare)
                        ask.work('hold', patience=600, seconds=hold_for)
                        _set(a, ident, until=asked + hold_for - spare)
                began = time.time()
                runtime.step(a, 'move_hold', hold)
                before, about = about, ask('describe', features=sorted(ats_apps.FEATURES))
                for service, old in zip(about['services'], before['services']):
                    if service != old:                                         # a push or a changed setting since the first look
                        _take_service(a, ask, rec, about, service)
                for name in names:                                             # as they are now that the other server has stopped running them
                    ats_background.take(a, name, (about.get('jobs') or {}).get(name) or [])

                def last():
                    for name in names:
                        whole = copy and ats_still.is_compose(a, name)
                        for area in ('data', 'app'):
                            _still_time(a, ident)
                            more_time()
                            if whole and area == 'data':
                                ats_still.take(a, ask, copy, name, say, last=True)
                            else:
                                copy_files(a, ask, copy or ident, name, area, True, say)
                        if not whole and runtime.row(a, name)['runtime'] == 'compose':
                            import ats_compose
                            ats_compose.own(a, name, ask)                      # each container's files are its own user's again
                    _still_time(a, ident)
                    more_time()
                    if copy:
                        ats_copies.promote(a, rec, ask('state')['final'])
                    else:
                        _take_databases(a, ask, rec, about, folder)
                    _still_time(a, ident)
                runtime.step(a, 'move_last', last)
                _publish_databases(a, about)
            _set(a, ident, state='trial')
            if copy:
                ats_copies.lease_services(a, rec, True)

            def start():
                for name in names:
                    runtime.step(a, 'start', lambda: a._systemctl_and_verify('start', name))
                    if not a.health_check_deployment(name, runtime.row(a, name)['port']):
                        raise MoveError(f'{name} does not work on this server. ' + runtime.startup_evidence(a, runtime.paths(a, runtime.row(a, name))[0]), 'failed')
            runtime.step(a, 'move_check', start)
            _still_time(a, ident)
            _set(a, ident, state='releasing')                                 # written down first: after a power cut here, the answer is looked up
        settled = runtime.step(a, 'move_release', lambda: settle_release(a, ident, ask))
        if settled['state'] != 'open':
            raise MoveError('The other server took the services up again', 'failed')
        _set(a, ident, away=round(time.time() - began, 1))
        return _finish_opening(a, ident, ask)
    except BaseException as error:
        rec = read(a).get(ident) or {}
        if rec.get('state') in ('taking', 'trial'):
            with contextlib.suppress(Exception):
                _stop_here(a, names)
            if copy:
                ats_copies.lease_services(a, rec, False)
            text = a.redact_repo_url(str(error) or type(error).__name__)[:1500]
            _set(a, ident, state='failed', error=text, until=None, again=isinstance(error, Unreachable))
            if held:
                with contextlib.suppress(Exception):
                    ask('resume', patience=120)                               # it would do so by itself; this only saves the wait
            a.audit_log('MOVE_FAILED', names[0], {'from': peer['name'], 'error': text[:300]})
        raise


@contextlib.contextmanager
def _scratch(a):
    import tempfile
    base = os.path.join(a.BACKUP_DIR, 'databases')
    os.makedirs(base, mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.ats-move-', dir=base) as folder:
        yield folder


def _check_databases(a, about):
    if not about['databases']:
        return
    e = ats_databases._ready(a)
    if (about['engine']['version'] or 0) > (e.get('version') or 0):
        raise MoveError(f"The databases are on PostgreSQL {about['engine']['version']} and this server has {e.get('version')}. A database cannot go to an older version.")
    with ats_databases.admin(a) as c:
        available = {r[0] for r in c.query('SELECT name::text FROM pg_available_extensions').rows}
    for d in about['databases']:
        missing = sorted(set(d['extensions']) - available)
        if missing:
            raise MoveError(f"The database {d['record']['name']} uses {', '.join(missing)}, which PostgreSQL on this server does not have. Install it first.")
        web = [s['service'] for s in d['secrets'] if s['service'] and s['web']]
        if web and not e.get('host'):
            raise MoveError(f"{', '.join(web)} runs in Docker and reaches the database {d['record']['name']} over the web. Choose the address for databases on this server first (Databases page).")


def _publish_databases(a, about):
    """Outside access as it was, when this server has an address for databases."""
    for d in about['databases']:
        if d['record']['public'] and not ats_databases.find(a, d['record']['name'])['public']:
            if not ats_databases.engine(a).get('host'):
                runtime.log(a, f"The database {d['record']['name']} was open to the outside. This server has no address for databases yet, so it is closed here.", 'warn')
                continue
            with ats_databases._lock(a):
                ats_databases.set_public(a, {'name': d['record']['name'], 'on': True})


def settle_release(a, ident, ask, once=False):
    """After "releasing" was written down: ask until the other server's answer is known. It decides; this server only follows."""
    rec = _get(a, ident, 'to')
    if rec['state'] == 'open':
        return rec
    names = rec['names']
    while True:
        late = rec.get('until') and time.time() >= rec['until']
        if late:
            _stop_here(a, names)                                              # it may have started its own copy by now
        try:
            answer = ask('release', patience=20, timeout=30)
        except MoveError as error:
            if error.code == 'failed':                                        # no connection: neither yes nor no
                if once:                                                      # the daemon asks again in a few seconds
                    return _get(a, ident, 'to')
                runtime.log(a, 'Waiting for the other server to confirm...', 'warn')
                time.sleep(2)
                continue
            _stop_here(a, names)
            return _set(a, ident, state='failed', until=None, again=True, error='The other server took the services up again before this one was ready. Nothing was moved; try again.')
        if answer.get('state') == 'released':
            return _opened(a, ident, late)


def _opened(a, ident, start):
    """This server has the word of the old one: from here on it is the one."""
    rec = _get(a, ident, 'to')
    names = rec['names']
    if rec.get('copy'):
        import ats_copies
        ats_copies.arrived(a, rec)
        start = False
    with awake(*names):
        for name in names:                                                    # after a power cut nothing runs yet
            if start or not a.check_systemd_active(name):
                a._systemctl_and_verify('start', name)
        with edit(a) as state:
            state[ident].update(state='open', phase='opening', until=None, error=None, opened=time.time(), at=time.time())
            for other, old in list(state.items()):
                if other != ident and set(old['names']) & set(names) and old['state'] in ('released', 'open', 'offered'):
                    del state[other]                                          # the copy that was switched off here is the live one again
    for name in names:
        a.run_root(['systemctl', 'enable', name])
        for attempt in range(5):
            try:
                ats_balance.open_copy(a, {'name': name})
                break
            except a.ServiceOpError as error:
                if attempt == 4:
                    runtime.log(a, f'{name} was not opened to visitors yet: {error}', 'error')
                    with ats_balance.edit(a) as state:                        # the health check opens it as soon as it answers
                        state[name] = ats_balance.fresh(ats_balance.shared(a)[name]['id'], 'member', True)
                else:
                    time.sleep(2)
    a.audit_log('MOVE_OPENED', names[0], {'from': rec['peer']['name']})
    return _get(a, ident)


def _finish_opening(a, ident, ask):
    """Visitors are here. What is left does not touch the site, and none of it undoes the move when it fails."""
    rec, notes = _get(a, ident, 'to'), []

    def own():
        for name in rec['names']:
            ats_balance.own(a, name)
        ask('done', patience=120)
    for text, step in (('The Cloudflare tunnel still belongs to the old server', own), ('The older backups were not copied', lambda: _take_backups(a, ask))):
        try:
            step()
        except Exception as error:
            notes.append(f'{text}: {a.redact_repo_url(str(error))[:300]}')
            runtime.log(a, notes[-1], 'warn')
    for name in rec['names']:
        for area in ('data', 'app'):
            with contextlib.suppress(OSError):
                os.unlink(_known_path(a, rec.get('copy') or ident, name, area))
    runtime.note_data(a, rec['names'][0])
    ats_datamap.sync(a, rec['names'])
    rec = _set(a, ident, notes=notes, phase='done')
    if rec.get('copy'):                                                       # nothing is left to delete or to take back: the old one is the live copy now
        with edit(a) as state:
            state.pop(ident, None)
    return dict(_public(rec), away=rec.get('away'))


def _take_backups(a, ask):
    import ats_operations
    for b in ask('backups')['backups']:
        if b['kind'] == 'service':
            if a.db.query('SELECT 1 FROM backups WHERE filename=?', (b['filename'],), fetch_one=True) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,200}', b['filename']):
                continue
            folder = a.BACKUP_DIR
        else:
            d = ats_databases.find(a, b['name'])
            if ats_databases._rows(a, 'SELECT 1 FROM managed_backups WHERE filename=?', (b['filename'],)) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,200}', b['filename']):
                continue
            folder = ats_databases.backup_folder(a, d)
        os.makedirs(folder, mode=0o700, exist_ok=True)
        path = os.path.join(folder, b['filename'])
        if os.path.lexists(path):
            continue
        try:
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
                for offset in range(0, b['size'], PART):
                    answer = ask('parts', parts=[['backup', b['name'], b['filename'], offset, min(PART, b['size'] - offset)]])['parts'][0]
                    data = base64.b64decode(answer[1]) if answer else b''
                    stream.write(zlib.decompress(data) if answer and answer[0] == 'z' else data)
            if b['sha256'] and _digest(path) != b['sha256']:
                raise MoveError(f"{b['filename']} did not arrive whole")
        except BaseException:
            os.unlink(path)
            raise
        if b['kind'] == 'service':
            runtime.sql(a, 'INSERT INTO backups(service_name,filename,size_bytes,checksum,local_path,timestamp) VALUES (?,?,?,?,?,?)',
                        (b['name'], b['filename'], b['size'], b['sha256'], path, b['timestamp']))
        else:
            with ats_databases.records(a) as c:
                c.execute("INSERT INTO managed_backups(database_id,name,pg,filename,location,path,size,sha256,reason,created) VALUES (?,?,?,?,'local',?,?,?,?,?)",
                          (d['id'], d['name'], d['pg'], b['filename'], path, b['size'], b['sha256'], b['reason'], b['created']))


# ── ending a move ───────────────────────────────────────────────────────────
def _remove_here(a, rec, keep_backup):
    """Delete this server's copy: services, databases, tunnel files. Safe to repeat."""
    here = [ats_databases.find(a, x) for x in rec['databases'] if ats_databases._rows(a, 'SELECT 1 FROM managed_databases WHERE name=?', (x,))]
    with awake(*rec['names']):
        if keep_backup:                                                       # all last backups before the first delete
            for d in here:
                with ats_databases._lock(a), ats_databases.at(a, d):
                    runtime.step(a, 'backup', lambda: ats_databases.dump(a, d, 'before delete'))
        for name in rec['names']:
            if a.db.query('SELECT 1 FROM services WHERE name=?', (name,), fetch_one=True):
                s = runtime.row(a, name)
                runtime.delete(a, {'name': name, 'confirm': name, 'backup_first': keep_backup and ats_datamap.has_own_data(a, s)})
        for d in here:
            with ats_databases._lock(a), ats_databases.at(a, d):
                if d['public']:
                    ats_databases.set_public(a, {'name': d['name'], 'on': False})
                ats_databases._forget(a, d)
        import ats_copies
        ats_copies.forget(a, rec['names'])
        for name in rec['names']:
            t = ats_balance.shared(a).get(name)
            if t and t.get('role') == 'member':
                ats_balance.leave(a, {'name': name})


def finish(a, args):
    """Delete the old copy. Only after it was released, and only with the name typed; a last backup of its data stays on this server."""
    rec = _get(a, args.get('id'), 'from')
    if rec['state'] == 'deleted':
        return _public(rec)
    if rec['state'] != 'released':
        raise MoveError('These services were not moved, so nothing is deleted')
    if args.get('confirm') not in rec['names']:
        raise ValueError('Type the name of the service to confirm')
    owned = [n for n in rec['names'] if (ats_balance.shared(a).get(n) or {}).get('role') == 'owner']
    if owned:
        raise MoveError(f"The tunnel of {', '.join(owned)} still belongs to this server. Press Try again on the move first")
    _remove_here(a, rec, True)
    rec = _set(a, rec['id'], state='deleted')
    a.audit_log('MOVE_OLD_COPY_DELETED', rec['names'][0], {'moved_to': rec['peer']['name']})
    return _public(rec)


def settle(a, args):
    """The old copy is gone: a new secret for the tunnel, so files kept there open nothing, and it becomes an ordinary one."""
    ident = args.get('id')
    if ident not in read(a):
        return {'id': ident, 'state': 'settled'}
    rec = _get(a, ident, 'to')
    if rec['state'] != 'open':
        raise MoveError('This move has not ended yet')
    for name in rec['names']:
        t = ats_balance.shared(a).get(name)
        if t:
            ats_balance.own(a, name)
            ats_balance.rekey(a, {'name': name})
            ats_balance.stop(a, {'name': name})
    with edit(a) as state:
        state.pop(ident, None)
    a.audit_log('MOVE_SETTLED', rec['names'][0], {'from': rec['peer']['name']})
    return {'id': ident, 'state': 'settled'}


def cancel(a, args):
    """Give a move up that has not happened. On the new server its copy goes, on the old one everything is as before."""
    ident = args.get('id')
    if ident not in read(a):
        return {'id': ident, 'state': 'cancelled'}
    rec = _get(a, ident)
    if rec['side'] == 'to':
        if rec['state'] in ('open', 'releasing'):
            raise MoveError('The services are on this server now. Move them back instead of cancelling')
        if rec['state'] in ('taking', 'trial') and _running(rec) and rec['pid'] != os.getpid():
            raise MoveError('The move is still running. Stop it first', 'busy')
        back = any(r['side'] == 'from' and r['state'] == 'released' and set(r['names']) & set(rec['names']) for r in read(a).values())
        _set(a, ident, state='cancelling')
        _stop_here(a, rec['names'])
        if not back:                                                          # a copy that was switched off here before stays as the way back
            _remove_here(a, rec, False)
        for name in rec['names']:
            for area in ('data', 'app'):
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(_known_path(a, ident, name, area))
    else:
        if rec['state'] in ('released', 'deleted'):
            raise MoveError('These services are on the other server now. Move them back instead of cancelling')
        rec = resume(a, ident, 'Cancelled')
        if rec['state'] != 'offered':
            raise MoveError('The services could not be started again here. Look at their logs', 'failed')
        for name in rec['made_tunnel']:
            ats_balance.stop(a, {'name': name})
    with edit(a) as state:
        state.pop(ident, None)
    a.audit_log('MOVE_CANCELLED', rec['names'][0], {'side': rec['side']})
    return {'id': ident, 'state': 'cancelled'}


def force(a, args):
    """The old server broke for good at the very moment it was asked to let go, so nobody can say whether it did. The person says it
    is gone. Everything it had is here: it had stopped before the last copy. Refused while Cloudflare still sees it serving."""
    rec = _get(a, args.get('id'), 'to')
    if rec['state'] == 'open':
        return _public(rec)
    if rec['state'] != 'releasing' or _running(rec):
        raise MoveError('This move is not waiting for the old server')
    if args.get('confirm') not in rec['names']:
        raise ValueError('Type the name of the service to confirm')
    for name in rec['names']:
        if ats_balance.connections(a, name):
            raise MoveError(f"{name} is being served by {rec['peer']['name']} right now, so that server is not gone. Wait until the Monitor reaches it again")
    for name in rec['names']:
        ats_balance.own(a, name)
        ats_balance.rekey(a, {'name': name})                                  # should it come back, its tunnel no longer opens
    _set(a, rec['id'], forced=True, owes='retire')
    a.audit_log('MOVE_FORCED', rec['names'][0], {'from': rec['peer']['name']})
    _opened(a, rec['id'], True)
    return _public(_set(a, rec['id'], phase='done'))


# ── views and the daemon ────────────────────────────────────────────────────
def _public(rec):
    return {k: rec.get(k) for k in ('id', 'side', 'names', 'databases', 'peer', 'state', 'phase', 'until', 'error', 'again', 'notes', 'away', 'at')}


def status(a, args):
    """Every move this server has a part in, with how the services are now."""
    out = []
    for rec in read(a).values():
        if rec.get('copy'):                                                   # the Monitor follows those as live copies
            continue
        view = _public(rec)
        view['services'] = [{'name': n, 'running': bool(a.check_systemd_active(n)), 'here': bool(a.db.query('SELECT 1 FROM services WHERE name=?', (n,), fetch_one=True))} for n in rec['names']]
        if rec['state'] in ('taking', 'trial') and not _running(rec):
            view['stopped'] = True                                            # its job is gone: it can be started again
        out.append(view)
    return {'moves': out}


def tick(a, send=None):
    """What must happen without anybody asking. Runs in the daemon every few seconds."""
    for ident, rec in read(a).items():
        try:
            late = rec.get('until') and time.time() >= rec['until']
            if rec['side'] == 'from':
                if rec['state'] in ('holding', 'held') and late:
                    a.logger.warning('Move %s: the other server never took over, so the services start here again', ident)
                    resume(a, ident, 'The other server never took over')
                elif rec.get('copy') and rec['state'] == 'released':
                    import ats_copies
                    ats_copies.left(a, rec)                                    # cut off between the two halves of letting go
                elif rec.get('copy') and rec['copy'] != ident and rec['state'] == 'offered' and time.time() - rec['at'] > 600:
                    with edit(a) as state:
                        state.pop(ident, None)
                elif rec['state'] == 'resuming' and time.time() - (rec.get('tried') or 0) > 60 and time.time() - rec['at'] > 60:
                    resume(a, ident, 'Trying again')
            elif rec['state'] in ('taking', 'trial') and (late or not _running(rec)):
                a.logger.warning('Move %s did not finish; the copy here is stopped', ident)
                _stop_here(a, rec['names'])
                _set(a, ident, state='failed', until=None, again=True, error='The move was interrupted before this server could take over. The site runs on the other server; try again.')
                if rec.get('until'):
                    with contextlib.suppress(MoveError):
                        Asker(a, ident, send, patience=20)('resume')           # it would do so by itself later; this only saves the wait
                if rec.get('copy'):
                    import ats_copies
                    ats_copies._after_switch(a, rec['copy'], ident)
            elif rec['state'] == 'releasing' and not _running(rec):
                ask = Asker(a, ident, send, patience=20)
                if settle_release(a, ident, ask, once=True)['state'] == 'open':
                    _finish_opening(a, ident, ask)
            elif rec['state'] == 'open' and rec['phase'] == 'opening' and not _running(rec):
                ask = Asker(a, ident, send, patience=20)                       # cut off between taking over and letting visitors in
                _opened(a, ident, False)
                _finish_opening(a, ident, ask)
            elif rec['state'] == 'open' and rec.get('owes') == 'retire' and time.time() - (rec.get('asked') or 0) > 60:
                _set(a, ident, asked=time.time())
                Asker(a, ident, send, patience=1).work('retire', patience=120)
                _set(a, ident, owes=None)
        except Exception as error:
            a.logger.error('Move %s: %s', ident, str(error)[:300])


async def worker(a):
    while True:
        try:
            if os.path.exists(_path(a)):
                await asyncio.to_thread(tick, a)
        except Exception:
            a.logger.exception('Looking after moves failed')
        await asyncio.sleep(5)


def run(a, op, args):
    handlers = {'move.check': check, 'move.room.check': room, 'move.offer': offer, 'move.ask': ask, 'move.read': look, 'move.work': work, 'move.take': take, 'move.cancel': cancel,
                'move.finish': finish, 'move.force': force, 'move.settle': settle, 'move.status': status}
    try:
        return handlers[op](a, args)
    except (MoveError, ats_databases.DatabaseError, ats_tunnels.TunnelError) as error:
        raise a.ServiceOpError(str(error), error.code) from None
    except ats_databases.pg.PgError as error:
        raise a.ServiceOpError('PostgreSQL: ' + str(error)[:300]) from None
    except (ats_databases.pg.PgUnavailable, ats_databases.pg.PgTimeout) as error:
        raise a.ServiceOpError(str(error)[:300]) from None
