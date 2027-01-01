"""Rewind: put a database back to any minute, not only to its last nightly backup. See docs/rewind.md.

PostgreSQL writes every change to its log (WAL) before anything else. Two things are kept here, per instance (the ordinary one, and the
one each set of live copies has for itself):

  a base       the whole instance as it was at one moment (pg_basebackup), made now and then
  the changes  everything written since, received as it happens by a service of its own (ats-rewind, which runs pg_receivewal)

To go back, the newest base from before the chosen moment is unpacked beside the live data, a PostgreSQL of its own replays the changes up
to that moment, and only the one database that is wanted is taken out of it, with the same rights as a backup. Nothing live is stopped for
that, and the other databases of the instance stay as they are. What comes out becomes a new database, or takes the place of the current
one after a backup of it.

What is kept is a chain without holes, called a run. Where the chain broke (the server was the other half of a live copy, the receiver
was away for too long, the disk was nearly full), a new run begins with a new base, and the moments in between cannot be reached.

It never takes more than the space it was given, and it gives way when the disk gets full: the live databases go first.
"""
import contextlib
import datetime
import fcntl
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import time

import ats_databases as databases
import ats_manage_runtime as runtime

pg = databases.pg
DatabaseError = databases.DatabaseError
UNIT, SLOT, ROLE = 'ats-rewind', 'ats_rewind', 'ats_archive'
OPS = {'databases.rewind', 'databases.rewind.set'}
DAYS, GIGABYTES = (1, 30, 7), (1, 1000, 10)          # lowest, highest, what is offered
SEGMENT = 16 * 1024 ** 2
SCRATCH = '.ats-rewind-'
GIB = 1024 ** 3
SLACK = 30                        # seconds the receiver may need to have what was just written
LATE = 900                        # seconds the receiver may be behind before somebody hears of it
WHOLE = re.compile(r'[0-9A-F]{24}')


# ── what is set, and where it is kept ───────────────────────────────────────
def settings(a):
    value = databases._main(a).get('rewind')
    value = value if isinstance(value, dict) else {}
    return {'on': value.get('on') is True, 'days': value.get('days') or DAYS[2], 'gigabytes': value.get('gigabytes') or GIGABYTES[2]}


def _key(e):
    return os.path.basename(e['data'])


def folder(e):
    """Beside the data, on the same disk: owned by PostgreSQL's user, closed to everyone else."""
    return os.path.join(os.path.dirname(e['data']), 'rewind-' + _key(e))


def unit(e):
    return UNIT + (e['unit'].removeprefix(databases.POSTGRES) if e.get('unit') else '')


def _path(a):
    return os.path.join(a.ATS_HOME, 'rewind.json')


def read(a):
    """{instance: {'runs': [...], 'paused': why or None}}. A run: {id, system, timeline, started, until, ended, bases: [{dir, at, wal, size, raw}]}."""
    try:
        with open(_path(a)) as stream:
            value = json.load(stream)
        return value if isinstance(value, dict) else {}
    except (FileNotFoundError, ValueError):
        return {}


def _write(a, e, state):
    """Only whoever holds lock() changes this file."""
    everything = read(a)
    if state is None:
        everything.pop(_key(e), None)
    else:
        everything[_key(e)] = state
    runtime.atomic(_path(a), json.dumps(everything, indent=1))


def _state(a, e):
    return read(a).get(_key(e)) or {'runs': [], 'paused': None}


@contextlib.contextmanager
def lock(a, wait=0):
    """One at a time with the history: what is being read is not tidied away meanwhile."""
    with open(os.path.join(a.ATS_HOME, 'rewind.lock'), 'a') as stream:
        os.chmod(stream.name, 0o600)
        end = time.monotonic() + wait
        while True:
            try:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= end:
                    raise DatabaseError('The rewind history is being worked on right now. Try again in a few minutes', 'busy') from None
                time.sleep(.5)
        yield


def _run_folder(e, run):
    return os.path.join(folder(e), run['id'])


def _size(path):
    total = 0
    for root, _, leaves in os.walk(path):
        for leaf in leaves:
            with contextlib.suppress(OSError):
                total += os.lstat(os.path.join(root, leaf)).st_blocks * 512
    return total


def _make(path):
    os.makedirs(path, mode=0o700, exist_ok=True)
    shutil.chown(path, user=databases.OS_USER, group=databases.OS_USER)


def _open_run(state):
    return state['runs'][-1] if state['runs'] and not state['runs'][-1].get('ended') else None


def _archivist(e, tool, *argv, timeout=12 * 3600):
    """One of PostgreSQL's own programs, as the user that may only read the stream of changes."""
    return databases._as_postgres(['nice', '-n', '10', os.path.join(e['bin'], tool), '-h', e.get('socket') or databases.main_socket_dir(), '-p', str(e['port']), '-U', ROLE, '--no-password', *argv], timeout=timeout)


def _unit_text(a, e, run):
    return f"""[Unit]
Description=Receives every change of the databases, so that they can be rewound
After={e.get('unit') or databases.POSTGRES}.service
RequiresMountsFor={folder(e)}

[Service]
Type=simple
User={databases.OS_USER}
Group={databases.OS_USER}
ExecStart={e['bin']}/pg_receivewal -h {e.get('socket') or databases.main_socket_dir()} -p {e['port']} -U {ROLE} --no-password -d application_name={SLOT} -S {SLOT} --status-interval=1 -D {os.path.join(_run_folder(e, run), 'wal')}
KillSignal=SIGINT
TimeoutStopSec=30
Restart=always
RestartSec=5
Nice=5
MemoryMax=256M
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=full
ProtectKernelTunables=true
ProtectControlGroups=true
UMask=0077

[Install]
WantedBy=multi-user.target
"""


# ── the receiver ───────────────────────────────────────────────────────────
def _facts(c):
    """What tells one chain of changes from another. A server that has just become the primary writes a new timeline at once, but its last
    checkpoint still names the old one, for minutes when there is much to write. So a primary is asked for the one it writes."""
    row = c.query("""SELECT (SELECT system_identifier::text FROM pg_control_system()), CASE WHEN pg_is_in_recovery() THEN (SELECT timeline_id::text FROM pg_control_checkpoint())
        ELSE ('x' || left(pg_walfile_name(pg_current_wal_lsn()), 8))::bit(32)::int::text END, pg_is_in_recovery()::text""").rows[0]
    return {'system': row[0], 'timeline': row[1]}, row[2] == 'true'


def _slot_lost(c):
    rows = c.query('SELECT coalesce(wal_status, $2) FROM pg_replication_slots WHERE slot_name = $1::name', [SLOT, 'lost']).rows
    return not rows or rows[0][0] == 'lost'


def _drop_slot(c):
    """PostgreSQL keeps no changes for a receiver that is not there."""
    for _ in range(20):
        rows = c.query('SELECT coalesce(active_pid, 0)::text FROM pg_replication_slots WHERE slot_name = $1::name', [SLOT]).rows
        if not rows:
            return
        if rows[0][0] != '0':
            c.query('SELECT pg_terminate_backend($1::int)', [rows[0][0]])
            time.sleep(.25)
            continue
        c.query('SELECT pg_drop_replication_slot($1::name)', [SLOT])


def quiet(a, e):
    """Stop the receiver, before its PostgreSQL goes down or changes its role. tick() starts it again when it is wanted."""
    if e and os.path.exists(a._unit_path(unit(e))):
        a.run_root(['systemctl', 'disable', '--now', unit(e)], timeout=60)


def _close(a, e, state, why=None):
    """End the chain that is open. What it holds stays until its time is up."""
    quiet(a, e)
    with contextlib.suppress(DatabaseError, pg.PgError, pg.PgTimeout, pg.PgUnavailable), databases.on(e), databases.admin(a, timeout=10) as c:
        _drop_slot(c)
    run = _open_run(state)
    if run:
        run['ended'] = time.time()
        if not run['bases']:
            state['runs'].remove(run)
            shutil.rmtree(_run_folder(e, run), ignore_errors=True)
        for leaf in _files(e, run):                       # complete or not, nothing is added to it any more
            if leaf.endswith('.partial'):
                _pack(os.path.join(_run_folder(e, run), 'wal', leaf))
    state['paused'] = why
    _write(a, e, state)


def _begin(a, e, state):
    """A new chain: the slot first, so that nothing is missing, then the receiver, then the base it starts with."""
    databases.write_config(e)                                # the line in pg_hba.conf that lets the receiver in
    with databases.on(e), databases.admin(a) as c:
        c.query('SELECT pg_reload_conf()')
        if not c.query('SELECT 1 FROM pg_roles WHERE rolname = $1', [ROLE]).rows:
            c.run(f'CREATE ROLE {ROLE} LOGIN REPLICATION NOSUPERUSER NOCREATEDB NOCREATEROLE')
        _drop_slot(c)
        facts, _ = _facts(c)
        c.query('SELECT pg_create_physical_replication_slot($1::name, true)', [SLOT])
    now = time.time()
    run = dict(facts, id='run-' + time.strftime('%Y%m%d-%H%M%S', time.gmtime(now)), started=now, until=None, ended=None, bases=[])
    while os.path.lexists(_run_folder(e, run)):
        run['id'] += 'x'
    for path in (folder(e), _run_folder(e, run), os.path.join(_run_folder(e, run), 'wal')):
        _make(path)
    state['runs'].append(run)
    state['paused'] = None
    _write(a, e, state)
    _receive(a, e, run)
    end = time.monotonic() + 20
    while True:
        with databases.on(e), databases.admin(a) as c:
            if c.query('SELECT 1 FROM pg_stat_replication WHERE application_name = $1', [SLOT]).rows:
                break
        if time.monotonic() > end:
            raise DatabaseError(f'The receiver for the rewind history did not start. Its log: journalctl -u {unit(e)}', 'failed')
        time.sleep(.5)
    return run


def _receive(a, e, run):
    changed = databases._write_unit(a, unit(e), _unit_text(a, e, run))
    if changed and a.check_systemd_active(unit(e)):
        a.run_root(['systemctl', 'restart', unit(e)], timeout=60)
    elif not a.check_systemd_active(unit(e)):
        a.run_root(['systemctl', 'enable', '--now', unit(e)], timeout=60)


def _files(e, run):
    try:
        return sorted(os.listdir(os.path.join(_run_folder(e, run), 'wal')))
    except OSError:
        return []


def _pack(path):
    """gzip one file of changes. pg_receivewal knows such files and goes on after them."""
    done = subprocess.run(['nice', '-n', '10', 'gzip', '-c', '-4', path], stdout=open(path + '.tmp', 'wb'), stderr=subprocess.PIPE, timeout=600)
    if done.returncode:
        os.unlink(path + '.tmp')
        raise DatabaseError('A file of changes could not be packed: ' + done.stderr.decode(errors='replace')[-200:], 'failed')
    shutil.chown(path + '.tmp', user=databases.OS_USER, group=databases.OS_USER)
    os.chmod(path + '.tmp', 0o600)
    os.replace(path + '.tmp', path + '.gz')
    os.unlink(path)


def _base(a, e, state, run):
    """The whole instance as it is now. It goes on working meanwhile."""
    with databases.on(e), databases.admin(a) as c:
        first = c.query('SELECT pg_walfile_name(pg_current_wal_lsn())').rows[0][0]
        raw = int(c.query('SELECT sum(pg_database_size(oid))::bigint::text FROM pg_database').rows[0][0])
    target = os.path.join(_run_folder(e, run), 'base-' + time.strftime('%Y%m%d-%H%M%S', time.gmtime()))
    shutil.rmtree(target, ignore_errors=True)
    _make(target)
    try:
        # Only the changes are left out: they are in the chain already, which began before this.
        _archivist(e, 'pg_basebackup', '-D', target, '-F', 'tar', '-Z', '4', '-X', 'none', '--checkpoint=fast', '--no-manifest', '-l', 'ats rewind')
        with databases.on(e), databases.admin(a) as c:
            at = float(c.query('SELECT extract(epoch FROM clock_timestamp())::text').rows[0][0])
    except BaseException:
        shutil.rmtree(target, ignore_errors=True)
        raise
    run['bases'].append({'dir': os.path.basename(target), 'at': at, 'wal': first, 'size': _size(target), 'raw': raw})
    run['until'] = max(run['until'] or 0, at)
    _write(a, e, state)


# ── how much is kept ────────────────────────────────────────────────────────
def floor(path):
    """Free space the live databases always keep: below it the history gives way."""
    return min(10 * GIB, max(GIB, shutil.disk_usage(path).total // 20))


def _wal(e, run):
    """[(file, bytes on disk)], oldest first."""
    out = []
    for leaf in _files(e, run):
        with contextlib.suppress(OSError):
            out.append((leaf, os.lstat(os.path.join(_run_folder(e, run), 'wal', leaf)).st_blocks * 512))
    return out


def due(run, changes, days, now, full=False):
    """Whether a new base is wanted: after a third of the days, when there is so much to replay that going back would take long, or when the
    space is nearly used up by changes that an old base needs."""
    if not run['bases']:
        return True
    newest = run['bases'][-1]
    since = sum(size for leaf, size in changes if leaf[8:24] >= newest['wal'][8:24])
    age = now - newest['at']
    return age >= max(1, days / 3) * 86400 or age >= 3600 and since > max(GIB // 4, 2 * newest['size']) or full and since > newest['size']


def old(runs, days, now):
    """[(run, base)] that no moment of the last `days` days needs."""
    out, edge = [], now - days * 86400
    for run in runs:
        for i, base in enumerate(run['bases']):
            nxt = run['bases'][i + 1] if i + 1 < len(run['bases']) else None
            if nxt and nxt['at'] <= edge or not nxt and run.get('ended') and (run['until'] or 0) <= edge:
                out.append((run, base))
    return out


def _forget_base(a, e, state, run, base):
    """Remove a base and the changes that only it needed."""
    run['bases'].remove(base)
    if not run['bases'] and run.get('ended'):
        state['runs'].remove(run)
    _write(a, e, state)                                       # first the record: what it names is there
    shutil.rmtree(os.path.join(_run_folder(e, run), base['dir']), ignore_errors=True)
    if run not in state['runs']:
        shutil.rmtree(_run_folder(e, run), ignore_errors=True)
    elif run['bases']:
        for leaf in _files(e, run):
            if re.match(WHOLE, leaf) and leaf[8:24] < run['bases'][0]['wal'][8:24]:
                with contextlib.suppress(OSError):
                    os.unlink(os.path.join(_run_folder(e, run), 'wal', leaf))


def _tidy(a, e, state, now):
    """Keep to the days and the space. Returns why it cannot go on, or None."""
    conf, place, disk = settings(a), folder(e), os.path.dirname(e['data'])
    limit = conf['gigabytes'] * GIB
    known = {r['id'] for r in state['runs']}
    for leaf in os.listdir(place) if os.path.isdir(place) else ():
        if leaf not in known:                                 # from a step that was cut short
            shutil.rmtree(os.path.join(place, leaf), ignore_errors=True)
    for run in state['runs']:
        for leaf in os.listdir(_run_folder(e, run)) if os.path.isdir(_run_folder(e, run)) else ():
            if leaf != 'wal' and leaf not in {b['dir'] for b in run['bases']}:
                shutil.rmtree(os.path.join(_run_folder(e, run), leaf), ignore_errors=True)
    for run, base in old(state['runs'], conf['days'], now):
        _forget_base(a, e, state, run, base)
    every = lambda: [(r, b) for r in state['runs'] for b in r['bases']]
    while len(every()) > 1 and (_size(place) > limit or a._free_bytes(disk) < floor(disk)):
        _forget_base(a, e, state, *every()[0])
    if a._free_bytes(disk) < floor(disk):
        return f"the disk is nearly full ({_words(a._free_bytes(disk))} free). The databases need that space themselves"
    newest = every()[-1][1] if every() else None
    if newest and newest['size'] * 3 > limit:
        return f"{conf['gigabytes']} GB is too little: one copy of these databases takes {_words(newest['size'])}, and about three times that is needed. Give it more space"
    return None


def _words(n):
    return f'{n / GIB:.1f} GB' if n >= GIB else f'{max(1, round(n / 1024 ** 2))} MB'


# ── every minute ────────────────────────────────────────────────────────────
def engines(a):
    """(instance, whether this server keeps its history now). The second half of a live copy follows; its primary keeps the history.
    None: this server was the primary when it went off, and does not know yet whether it still is. Then nothing is ended and nothing begun."""
    import ats_copies
    main = databases._main(a)
    if main.get('port'):
        yield main, True
    for rec in ats_copies.read(a).values():
        if rec.get('engine'):
            first = rec['role'] == 'primary' and rec['state'] in ('on', 'making')
            yield dict(main, **rec['engine']), (None if first and not ats_copies.allowed(rec) else first and not rec.get('settling'))


def tick(a, wait=0):
    """Once a minute, and after every change of the settings. Returns {instance: why it has no history now}."""
    problems = {}
    with lock(a, wait):
        on = settings(a)['on']
        seen = set()
        for e, mine in engines(a):
            seen.add(_key(e))
            if not on and _key(e) not in read(a):
                continue
            try:
                problem = _look_after(a, e, on, mine)
            except (DatabaseError, pg.PgError, pg.PgTimeout, pg.PgUnavailable, OSError, subprocess.SubprocessError) as error:
                problem = str(error)[:300]
            if problem:
                problems[_key(e)] = problem
        for key in set(read(a)) - seen:                       # its instance was deleted
            _gone(a, key)
    import ats_operations
    ats_operations.init(a)
    text = '; '.join(problems.values())
    ats_operations.alert(a, 'databases:rewind', 'SYSTEM', 'database', 'The rewind history of the databases has stopped growing: ' + text, bool(text))
    return problems


def _gone(a, key):
    everything = read(a)
    everything.pop(key, None)
    runtime.atomic(_path(a), json.dumps(everything, indent=1))


def forget(a, e):
    """An instance that is deleted (a set of copies that ended) takes its history along."""
    with contextlib.suppress(DatabaseError), lock(a, 60):
        quiet(a, e)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(a._unit_path(unit(e)))
        shutil.rmtree(folder(e), ignore_errors=True)
        _gone(a, _key(e))


def _look_after(a, e, on, mine):
    state, now = _state(a, e), time.time()
    if not on:
        _close(a, e, state)
        shutil.rmtree(folder(e), ignore_errors=True)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(a._unit_path(unit(e)))
            a.run_root(['systemctl', 'daemon-reload'])
        _write(a, e, None)
        return None
    if mine is None:
        return None
    if not mine:
        if _open_run(state) or os.path.exists(a._unit_path(unit(e))) and a.check_systemd_active(unit(e)):
            _close(a, e, state)
        with contextlib.suppress(DatabaseError, pg.PgError, pg.PgTimeout, pg.PgUnavailable), databases.on(e), databases.admin(a, timeout=5) as c:
            _drop_slot(c)                                     # it would hold changes back on a server that only follows
        _tidy(a, e, state, now)
        return None
    with databases.on(e), databases.admin(a, timeout=10) as c:
        facts, following = _facts(c)
        lost = _slot_lost(c)
    if following:
        return None
    run = _open_run(state)
    if run and (lost or {k: run.get(k) for k in facts} != facts):
        _close(a, e, state)
        run = None
    problem = _tidy(a, e, state, now)
    if problem:
        if run or not state.get('paused'):
            _close(a, e, state, problem)
        return problem
    if state.get('paused') and a._free_bytes(e['data']) < 1.5 * floor(e['data']):
        return state['paused']                                # not on and off around the same line
    if not run:
        run = _begin(a, e, state)
    _receive(a, e, run)
    for leaf in _files(e, run):
        if WHOLE.fullmatch(leaf):
            _pack(os.path.join(_run_folder(e, run), 'wal', leaf))
    late = _reach(a, e, state, run)
    conf = settings(a)
    if due(run, _wal(e, run), conf['days'], now, _size(folder(e)) > .7 * conf['gigabytes'] * GIB):
        last = run['bases'][-1]['size'] if run['bases'] else 0
        if a._free_bytes(e['data']) - last < floor(e['data']):
            return 'there is no room for a new copy of the databases'
        _base(a, e, state, run)
        _tidy(a, e, state, time.time())
    return late


def _has(c, until, seconds):
    """Wait until the receiver has everything up to a place in the changes."""
    end = time.monotonic() + seconds
    while True:
        if c.query('SELECT 1 FROM pg_stat_replication WHERE application_name = $1 AND write_lsn >= $2::pg_lsn', [SLOT, until]).rows:
            return True
        if time.monotonic() > end:
            return False
        time.sleep(.2)


def _reach(a, e, state, run):
    """Up to which moment everything is here."""
    with databases.on(e), databases.admin(a, timeout=10) as c:
        here, at = c.query('SELECT pg_current_wal_lsn()::text, extract(epoch FROM clock_timestamp())::text').rows[0]
        if _has(c, here, 5):
            run['until'] = float(at)
            _write(a, e, state)
            return None
    behind = time.time() - (run['until'] or run['started'])
    return f'the receiver has been behind for {round(behind / 60)} minutes. Its log: journalctl -u {unit(e)}' if behind > LATE else None


async def worker(a):
    import asyncio
    while True:
        try:
            if settings(a)['on'] or read(a):
                await asyncio.to_thread(tick, a)
        except DatabaseError as error:
            if error.code != 'busy':
                a.logger.error('Rewind history: %s', error)
        except Exception:
            a.logger.exception('Looking after the rewind history failed')
        await asyncio.sleep(60)


# ── going back ──────────────────────────────────────────────────────────────
def windows(a, e):
    """[{'from', 'until'}] that can be reached, oldest first."""
    out = []
    for run in _state(a, e)['runs']:
        if run['bases']:
            live = not run.get('ended')
            out.append({'from': run['bases'][0]['at'], 'until': run['until'] or run['bases'][0]['at'], 'live': live})
    return out


def windows_of(a, d):
    """windows() for one database, which may be younger than the history."""
    import ats_copies
    found = windows(a, dict(databases._main(a), **(ats_copies.engine_of(a, d['id']) or {})))
    return [dict(w, **{'from': max(w['from'], d['created'])}) for w in found if w['live'] or w['until'] > d['created']]


def status(a):
    conf, e = settings(a), databases._main(a)
    state = read(a)
    out = dict(conf, limits={'days': DAYS[:2], 'gigabytes': GIGABYTES[:2]}, used=0, windows=[], problem=None)
    if not e.get('port'):
        return out
    for x, _ in engines(a):
        if os.path.isdir(folder(x)):
            out['used'] += _size(folder(x))
        out['problem'] = out['problem'] or (state.get(_key(x)) or {}).get('paused')
    out.update(windows=windows(a, e), free=a._free_bytes(e['data']))
    return out


def set_settings(a, args):
    """Turn it on (which takes the first copy), change what is kept, or turn it off, which deletes the history."""
    if set(args) - {'on', 'days', 'gigabytes'}:
        raise DatabaseError('Unknown setting')
    databases._ready(a)
    before, new = settings(a), {}
    for key, kind, bounds in (('on', bool, None), ('days', int, DAYS), ('gigabytes', int, GIGABYTES)):
        value = args.get(key, before[key])
        if not isinstance(value, kind) or kind is int and (isinstance(value, bool) or not bounds[0] <= value <= bounds[1]):
            raise DatabaseError(f'{key} must be between {bounds[0]} and {bounds[1]}' if bounds else f'{key} must be true or false')
        new[key] = value
    if new['on'] and not before['on']:
        e = databases._main(a)
        free = a._free_bytes(e['data'])
        if free is not None and free < 2 * floor(e['data']):
            raise DatabaseError(f'Only {_words(free)} is free on the disk with the databases. Make room first: a history would only fill it', 'conflict')
    databases._save_engine(a, rewind=new)
    try:
        problems = runtime.step(a, 'rewind_set', lambda: tick(a, wait=600))
        if new['on'] and not before['on'] and problems:
            raise DatabaseError('It could not be turned on: ' + '; '.join(problems.values()), 'failed')
    except BaseException:
        if new['on'] and not before['on']:
            databases._save_engine(a, rewind=before)
            with contextlib.suppress(Exception):
                tick(a, wait=60)
        raise
    a.audit_log('DATABASES_REWIND', 'SYSTEM', new)
    return status(a)


def _choose(state, at):
    for run in state['runs']:
        if run['bases'] and run['bases'][0]['at'] <= at and (not run.get('ended') or at <= (run['until'] or 0)):
            return run, [b for b in run['bases'] if b['at'] <= at][-1]
    raise DatabaseError('There is no history of that moment. Choose one within the times shown', 'notfound')


def _stamp(at):
    return datetime.datetime.fromtimestamp(at, datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S.%f+00')


def rewind(a, args):
    """A database as it was at a moment: as a new database, or in place of the current one, which is backed up first."""
    d, at, into = databases.find(a, args.get('name')), args.get('at'), args.get('into')
    if isinstance(at, bool) or not isinstance(at, (int, float)) or not 0 < at < 4e9:
        raise DatabaseError('at must be a time, as seconds since 1970')
    if at > time.time():
        raise DatabaseError('Choose a moment that has passed')
    if into is not None:
        into = databases._name(into)
        if databases._rows(a, 'SELECT 1 FROM managed_databases WHERE name=?', (into,)):
            raise DatabaseError(f'There is already a database named {into}', 'conflict')
    elif args.get('confirm') != d['name']:
        raise DatabaseError('Type the database name to confirm the rewind')
    if not settings(a)['on']:
        raise DatabaseError('Rewind is not turned on for the databases on this server', 'conflict')
    import ats_copies
    e = dict(databases._main(a), **(ats_copies.engine_of(a, d['id']) or {}))
    with contextlib.ExitStack() as held:
        held.enter_context(lock(a, 900))
        state = _state(a, e)
        run, base = _choose(state, at)
        if not run.get('ended'):
            _up_to_now(a, e)
        scratch = held.enter_context(_scratch(a, e, base))
        runtime.step(a, 'rewind_replay', lambda: _replay(a, e, run, base, at, scratch))
        dump = os.path.join(scratch, 'out.dump')
        seen = runtime.step(a, 'rewind_take', lambda: _take(a, d, _mine(e, scratch), dump, at))
        _stop(scratch)
        if not os.path.exists(os.path.join(scratch, 'data', 'postmaster.pid')):
            shutil.rmtree(os.path.join(scratch, 'data'), ignore_errors=True)   # room for what comes next
        out = {'name': into or d['name'], 'from': d['name'], 'at': at, 'last_change': seen}
        if into is not None:
            with databases._lock(a, wait=600):
                new, _ = databases._create(a, into)
                try:
                    runtime.step(a, 'restore', lambda: databases._load(a, new, new['pg'], dump))
                except BaseException:
                    databases._forget(a, new)
                    raise
            out['id'] = new['id']
        else:
            with databases._lock(a, wait=600), databases.at(a, d):
                before = runtime.step(a, 'backup', lambda: databases.dump(a, d, 'before rewind'))
                databases._replace(a, d, dump)
                databases._retain(a, d, 'before rewind', 'local', databases.KEEP_BEFORE_RESTORE)
            out['before'] = before['filename']
    a.audit_log('DATABASE_REWOUND', d['name'], {'at': time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(at)), 'into': into, 'before': out.get('before')})
    return out


def _up_to_now(a, e):
    """Make sure that the changes end after the chosen moment: one more, and wait until the receiver has it."""
    with databases.on(e), databases.admin(a) as c:
        c.query('SELECT txid_current()::text')                 # a transaction of its own, with the time of now
        here = c.query('SELECT pg_current_wal_lsn()::text').rows[0][0]
        if not _has(c, here, SLACK):
            raise DatabaseError(f'The receiver does not have the newest changes yet. Try again in a minute; its log: journalctl -u {unit(e)}', 'failed')


@contextlib.contextmanager
def _scratch(a, e, base):
    """A place beside the data, and room in it. What an attempt that was cut off left is removed first."""
    import ats_restore_test
    where = os.path.dirname(e['data'])
    for leaf in os.listdir(where):
        if leaf.startswith(SCRATCH):
            ats_restore_test._clear(os.path.join(where, leaf))
    needed, free = 2 * base.get('raw', 0) + GIB, a._free_bytes(where)
    if free is not None and free < needed:
        raise DatabaseError(f'Going back needs about {_words(needed)} of free space for a while, and {_words(free)} is free', 'failed')
    place = tempfile.mkdtemp(prefix=SCRATCH, dir=where)
    socket = tempfile.mkdtemp(prefix='ats-rewind-')            # a socket's path must stay short
    try:
        for path in (place, socket):
            shutil.chown(path, user=databases.OS_USER, group=databases.OS_USER)
            os.chmod(path, 0o700)
        os.symlink(socket, os.path.join(place, 'socket'))
        yield place
    finally:
        ats_restore_test._clear(place)
        shutil.rmtree(socket, ignore_errors=True)


def _mine(e, scratch):
    return {'data': os.path.join(scratch, 'data'), 'socket': os.readlink(os.path.join(scratch, 'socket')), 'bin': e['bin'], 'version': e.get('version'), 'port': e['port']}


FETCH = """#!/bin/sh
# One file of changes, for the PostgreSQL that goes back. The newest one may still be growing, and may get its final name right now.
for again in 1 2 3; do
    if [ -f {wal}/"$1".gz ]; then exec gzip -dc {wal}/"$1".gz > "$2"; fi
    if [ -f {wal}/"$1" ]; then exec cp {wal}/"$1" "$2"; fi
    if [ -f {wal}/"$1".partial.gz ]; then exec gzip -dc {wal}/"$1".partial.gz > "$2"; fi
    if [ -f {wal}/"$1".partial ]; then cp {wal}/"$1".partial "$2" && exit 0; fi
    sleep 0.2
done
exit 1
"""


def _replay(a, e, run, base, at, scratch):
    mine = _mine(e, scratch)
    data = mine['data']
    os.mkdir(data, 0o700)
    shutil.chown(data, user=databases.OS_USER, group=databases.OS_USER)
    databases._as_postgres(['nice', '-n', '10', 'tar', '-xzf', os.path.join(_run_folder(e, run), base['dir'], 'base.tar.gz'), '-C', data], timeout=6 * 3600)
    fetch = os.path.join(scratch, 'fetch')
    files = {fetch: FETCH.format(wal=shlex.quote(os.path.join(_run_folder(e, run), 'wal'))), os.path.join(data, 'recovery.signal'): '', os.path.join(data, 'postgresql.auto.conf'): '',
             os.path.join(data, 'pg_hba.conf'): databases.HBA, os.path.join(data, 'pg_ident.conf'): databases.IDENT, os.path.join(data, 'postgresql.conf'): _conf(mine, fetch, at)}
    with contextlib.suppress(FileNotFoundError):
        os.unlink(os.path.join(data, 'standby.signal'))
    for path, text in files.items():
        runtime.atomic(path, text)
        shutil.chown(path, user=databases.OS_USER, group=databases.OS_USER)
    log = os.path.join(scratch, 'log')
    try:
        _start(a, mine, log)
    except DatabaseError:
        said = _tail(log)
        # The chain ends before that moment, and everything up to that moment is known to be in it: its end is how things were then.
        if not run.get('ended') or 'before configured recovery target was reached' not in said:
            raise DatabaseError('The history could not be replayed: ' + (said.strip().splitlines() or ['no details'])[-1][-300:], 'failed') from None
        runtime.atomic(os.path.join(data, 'postgresql.conf'), _conf(mine, fetch, None))
        shutil.chown(os.path.join(data, 'postgresql.conf'), user=databases.OS_USER, group=databases.OS_USER)
        try:
            _start(a, mine, log)
        except DatabaseError:
            raise DatabaseError('The history could not be replayed: ' + (_tail(log).strip().splitlines() or ['no details'])[-1][-300:], 'failed') from None


def _start(a, mine, log):
    """Start it, and wait until it has replayed everything it should and is open."""
    databases._as_postgres(['nice', '-n', '10', mine['bin'] + '/pg_ctl', '-D', mine['data'], '-l', log, '-W', 'start'], timeout=60)
    end = time.monotonic() + 6 * 3600
    with databases.on(mine):
        while True:
            with contextlib.suppress(DatabaseError, pg.PgError, pg.PgTimeout, pg.PgUnavailable), databases.admin(a, timeout=10) as c:
                if c.query('SELECT pg_is_in_recovery()::text').rows[0][0] == 'false':
                    return
            time.sleep(.2)
            alive = subprocess.run([mine['bin'] + '/pg_isready', '-q', '-h', mine['socket'], '-p', str(mine['port'])], timeout=30).returncode < 2
            if not alive and not _runs(mine['data']) or time.monotonic() > end:
                raise DatabaseError('it stopped', 'failed')


def _runs(data):
    with contextlib.suppress(OSError, ValueError, IndexError), open(os.path.join(data, 'postmaster.pid')) as stream:
        return os.path.exists('/proc/%d' % int(stream.read().split()[0]))
    return False


def _tail(path):
    try:
        with open(path, errors='replace') as stream:
            return stream.read()[-20000:]
    except OSError:
        return ''


def _conf(mine, fetch, at):
    """Nobody but root on this server reaches it, it writes nothing that has to last, and it stops at the moment."""
    target = f"recovery_target_time = '{_stamp(at)}'\nrecovery_target_action = 'promote'\n" if at else ''
    return f"""listen_addresses = ''
port = {mine['port']}
unix_socket_directories = '{mine['socket']}'
unix_socket_permissions = 0700
cluster_name = 'ats-rewind'
restore_command = '/bin/sh {fetch} %f %p'
recovery_target_timeline = 'current'
{target}hot_standby = off
archive_mode = off
synchronous_standby_names = ''
shared_buffers = 64MB
max_connections = 20
max_locks_per_transaction = 256
max_wal_senders = 0
fsync = off
full_page_writes = off
autovacuum = off
password_encryption = 'scram-sha-256'
log_min_error_statement = panic
"""


def _take(a, d, mine, target, at):
    """Write the one database out, with its own maintenance user's rights (never the superuser's: what it holds is not ours)."""
    with databases.on(mine):
        with databases.admin(a) as c:
            if not c.query('SELECT 1 FROM pg_database WHERE datname = $1', [d['pg']]).rows:
                raise DatabaseError(f"{d['name']} did not exist yet at that moment", 'notfound')
            last = c.query('SELECT extract(epoch FROM pg_last_xact_replay_timestamp())::text').rows[0][0]
            users = [r[0] for r in c.query("SELECT rolname::text FROM pg_roles WHERE rolname = $1 OR rolname ~ $2", [d['pg'] + '_rw', '^' + d['pg'] + '_l[0-9a-f]{6}$']).rows]
        with databases.admin(a, d['pg'], timeout=60) as inside:
            for role in users:                                 # as ats_databases._own_everything, with the users of that time
                inside.run(f"REASSIGN OWNED BY {pg.name(role)} TO {pg.name(databases._roles(d)['own'])}")
        with databases._maintenance(a, d) as env:
            databases._tool(a, 'pg_dump', ['--format=custom', '--file=' + target, d['pg']], env)
    return min(float(last), at) if last else None


def _stop(scratch):
    with contextlib.suppress(DatabaseError, subprocess.SubprocessError):
        databases._as_postgres([os.path.join(_bin(scratch), 'pg_ctl'), '-D', os.path.join(scratch, 'data'), '-m', 'immediate', '-w', 'stop'], timeout=70)


def _bin(scratch):
    with open(os.path.join(scratch, 'data', 'PG_VERSION')) as stream:
        return databases.bindir(stream.read().strip())


def run(a, op, args):
    return (rewind if op == 'databases.rewind' else set_settings)(a, args)
