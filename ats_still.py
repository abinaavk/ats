"""The data of a Docker Compose app on two servers: whole copies of one moment, never half of one. Part of ats_copies.py; see docs/live-copies.md.

What runs inside such an app is not known to ATS. It may be PostgreSQL, MySQL, Redis or anything else that keeps its data in many files
which only make sense together, so following file by file would give a copy that no database can open. What every serious one survives is
a power cut: all files as they were at one instant. So that is what is passed on.

On the primary, make():
  1. everything that changed is copied to a second folder beside the data, while the app runs, until little is left
  2. all containers of the app are paused, what changed since is copied too, and they go on. That takes a moment, and it is measured
  3. a list of every file says what the copy holds (the manifest). While there is none, the copy is not whole and nobody reads it

On the secondary, take():
  1. a second folder is brought to exactly that state, out of an older copy and the blocks that changed
  2. it takes the place of the data in one step (renameat2), when all of it is on the disk. So at every instant the data folder here holds
     one whole copy, and that is what the app starts with when this server takes over

Changing places on purpose loses nothing: the app is stopped first, and the last state goes the same way. When the primary fails, what was
saved since the last copy is missing.
"""
import contextlib
import ctypes
import fcntl
import json
import os
import shutil
import stat
import subprocess
import threading
import time

import ats_manage_runtime as runtime

BLOCK = 1024 * 1024
LITTLE = 32 * BLOCK                # with no more than this left to copy, the containers are paused
MOST = 60                          # seconds the containers may ever stand still
SPARE = 1024 ** 3                  # bytes that have to stay free
PAUSED = {}                        # in the daemon of a secondary: {set id: how long the last copy held the app up}
FICLONE = 0x40049409
_libc = ctypes.CDLL(None, use_errno=True)



def StillError(message, code='failed'):
    import ats_move
    return ats_move.MoveError(message, code)


# ── places ──────────────────────────────────────────────────────────────────
def _data(a, name):
    return runtime.paths(a, runtime.row(a, name))[1]


def _beside(data, what):
    return os.path.join(os.path.dirname(data), f'.{os.path.basename(data)}.ats-{what}')


def _note(a, ident, name, what):
    folder = os.path.join(a.ATS_HOME, 'moves')
    os.makedirs(folder, mode=0o700, exist_ok=True)
    return os.path.join(folder, f'{ident}.{name}.{what}.json')


def _load(path):
    try:
        with open(path) as stream:
            return json.load(stream)
    except (OSError, ValueError):
        return None


def is_compose(a, name):
    return runtime.row(a, name)['runtime'] == 'compose'


def _flush(path):
    """Everything written to the disk this folder is on."""
    at = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        if _libc.syncfs(at):
            os.sync()
    except AttributeError:
        os.sync()
    finally:
        os.close(at)


# ── the primary: one moment of everything ───────────────────────────────────
def problems(a, name):
    """What stands in the way of a live copy of this app, on the server it runs on."""
    data, found = _data(a, name), []
    if os.path.isdir(data):
        try:
            _room(a, data, _beside(data, 'still'))
        except Exception as error:
            found.append(f'{name}: {error}.')
    return found


def _look(root):
    """{path: [kind, size, mtime, ctime, mode, uid, gid, link]} of everything under root."""
    found, stack = {}, [root]
    while stack:
        folder = stack.pop()
        try:
            inside = list(os.scandir(folder))
        except OSError:
            continue
        for entry in inside:
            try:
                info = entry.stat(follow_symlinks=False)
                kind = 'l' if stat.S_ISLNK(info.st_mode) else 'd' if stat.S_ISDIR(info.st_mode) else 'f' if stat.S_ISREG(info.st_mode) else None
                if kind:                                     # a socket or a pipe is made anew by whoever uses it
                    found[os.path.relpath(entry.path, root)] = [kind, info.st_size if kind == 'f' else 0, info.st_mtime_ns, info.st_ctime_ns, stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid,
                                                                os.readlink(entry.path) if kind == 'l' else None]
            except OSError:
                continue
            if kind == 'd':
                stack.append(entry.path)
    return found


def _remove(path):
    if os.path.isdir(path) and not os.path.islink(path):
        shutil.rmtree(path)
    elif os.path.lexists(path):
        os.unlink(path)


def _copy(source, target, until=None):
    """Make target the same as source. Where the file system can share blocks that is instant; otherwise only the blocks that differ are written."""
    with open(source, 'rb', buffering=0) as read, os.fdopen(os.open(target, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), 'r+b', buffering=0) as write:
        try:
            fcntl.ioctl(write.fileno(), FICLONE, read.fileno())
            return 0
        except OSError:
            pass
        before, at = os.fstat(write.fileno()).st_size, 0
        while True:
            if until and time.monotonic() > until:
                raise StillError(f'More changed than can be copied in {MOST} seconds, so the containers were let go on. ATS tries again')
            block = os.pread(read.fileno(), BLOCK, at)
            if not block:
                break
            if at < before:
                if os.pread(write.fileno(), len(block), at) != block:
                    os.pwrite(write.fileno(), block, at)
            elif block.count(0) != len(block):               # a hole stays a hole
                os.pwrite(write.fileno(), block, at)
            at += len(block)
        os.ftruncate(write.fileno(), at)
        return at


def _pass(data, copy, known, until=None):
    """Bring the copy up to what is there now. Returns (the listing, bytes looked at, whether anything was different). `known` is
    {path: what the source was when it was last copied} and is changed."""
    began = time.time_ns()
    found, moved, different = _look(data), 0, False
    for path in sorted(set(known) - set(found), reverse=True):
        different = True
        _remove(os.path.join(copy, path))
        del known[path]
    for path, entry in sorted(found.items()):
        old = known.get(path)
        if old == entry:
            continue
        target, kind = os.path.join(copy, path), entry[0]
        different = different or kind != 'd' or not old or old[4:7] != entry[4:7]
        if old and old[0] != kind or kind == 'l':
            _remove(target)
        if kind == 'd':
            os.makedirs(target, mode=0o700, exist_ok=True)
        elif kind == 'l':
            os.symlink(entry[7], target)
        else:
            try:
                _copy(os.path.join(data, path), target, until)
            except FileNotFoundError:                        # gone meanwhile, which the next pass sees
                known.pop(path, None)
                continue
            moved += entry[1]
        # Changed a moment ago: it may change again within the same tick of the clock, and look the same. So it counts as not copied.
        if until is None and max(entry[2], entry[3]) > began - 2 * 10 ** 9:
            known[path] = [kind, -1]
        else:
            known[path] = entry
    return found, moved, different


def make(a, rec, name):
    """A whole copy of this moment, beside the data. Nothing happens when nothing changed since the last one."""
    import ats_compose
    s = runtime.row(a, name)
    data, began = _data(a, name), time.monotonic()
    copy, manifest, remember = _beside(data, 'still'), _note(a, rec['id'], name, 'still'), _note(a, rec['id'], name, 'still-known')
    os.makedirs(data, exist_ok=True)
    if os.path.islink(data) or os.path.islink(copy):
        raise StillError(f'{data} is a link')
    _drop(a, rec['id'], name, data, ('next', 'half'), ('tree-', 'have'))      # from when this server was the secondary
    last, known = _load(manifest), _load(remember) or {}
    if not os.path.isdir(copy):
        last, known = None, {}
        os.makedirs(copy, mode=0o700)
    _room(a, data, copy)
    _flush(data)                                             # a file changed through memory gets its new time only when it is written out
    if last and {p: e for p, e in _look(data).items()} == known:
        return last['about']
    with contextlib.suppress(FileNotFoundError):
        os.unlink(manifest)                                  # from here on the copy is not one moment
    with contextlib.suppress(FileNotFoundError):
        os.unlink(remember)
    passes, before = 0, None
    while passes < 5:
        _, moved, _ = _pass(data, copy, known)
        runtime.atomic(remember, json.dumps(known))
        passes += 1
        if moved <= LITTLE or before is not None and moved > before * .7:
            break
        before = moved
        _flush(data)
    with a.service_lock(name):                               # no deployment and no backup meanwhile
        _flush(data)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(remember)
        stopped = time.monotonic()
        with ats_compose.still(a, s):
            _flush(data)
            found, _, _ = _pass(data, copy, known, time.monotonic() + MOST)
            time.sleep(.01)
        paused = time.monotonic() - stopped
    _flush(copy)
    about = {'copy': f'{time.time_ns():x}', 'at': time.time(), 'pause': round(paused, 2), 'took': round(time.monotonic() - began, 1), 'bytes': sum(e[1] for e in found.values())}
    runtime.atomic(remember, json.dumps(known))
    runtime.atomic(manifest, json.dumps({'about': about, 'files': sorted([p] + e for p, e in found.items())}))
    return about


def _drop(a, ident, name, data, folders, notes):
    for what in folders:
        _remove(_beside(data, what))
    folder = os.path.join(a.ATS_HOME, 'moves')
    for leaf in os.listdir(folder) if os.path.isdir(folder) else ():
        if leaf.startswith(tuple(f'{ident}.{name}.{x}' for x in notes)):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(os.path.join(folder, leaf))


def _room(a, data, copy):
    """Before anything is written: the live data goes first."""
    used = lambda path: int(subprocess.run(['du', '-s', '-B1', path], capture_output=True, text=True).stdout.split('\t')[0] or 0) if os.path.isdir(path) else 0
    missing, free = max(0, used(data) - used(copy)), a._free_bytes(os.path.dirname(data))
    if free is not None and free < missing + SPARE:
        raise StillError(f'A live copy of a Compose app needs room for its data a second time. {(missing + SPARE) / 1024 ** 3:.1f} GB is needed and {free / 1024 ** 3:.1f} GB is free', 'conflict')


_READ, _JOBS, _LOCK = {}, {}, threading.Lock()


def _manifest(a, rec, name):
    path = _note(a, rec['copy'], name, 'still')
    try:
        key = (path, os.stat(path).st_mtime_ns)
    except OSError:
        raise StillError('There is no whole copy right now', 'notfound') from None
    if _READ.get('key') != key:
        _READ.update(key=key, value=_load(path))
    return _READ['value']


def answer(a, rec, name, turn):
    """The other server asks for a whole copy, again and again until it is there. One at a time, in the daemon."""
    if isinstance(turn, bool) or not isinstance(turn, int):
        raise ValueError('Unknown turn')
    key = (rec['copy'], name)
    with _LOCK:
        job = _JOBS.get(key)
        if job and job['state'] == 'running':
            return {'state': 'running'}
        if not job or job['turn'] != turn:
            job = _JOBS[key] = {'turn': turn, 'state': 'running', 'about': None, 'error': None}
            threading.Thread(target=_work, args=(a, rec['copy'], name, job), daemon=True).start()
        return {k: job[k] for k in ('state', 'about', 'error')}


def _work(a, ident, name, job):
    try:
        job['about'] = make(a, {'id': ident}, name)
        job['state'] = 'done'
    except Exception as error:
        job['error'] = a.redact_repo_url(str(error) or type(error).__name__)[:600]
        job['state'] = 'failed'


def files(a, rec, name):
    """The listing of the copy, as ats_move.files gives one: with the times the original had, so that the last state, which comes from the
    data itself, is known to be the same where it is."""
    return [[p, k, link if k == 'l' else size, 0 if k != 'f' else m, 0 if k != 'f' else c, mode & 0o777 if k != 'l' else 0] for p, k, size, m, c, mode, _, _, link in _manifest(a, rec, name)['files']]


def owners(a, rec, name, after):
    out = [[p, uid, gid, mode] for p, _, _, _, _, mode, uid, gid, _ in _manifest(a, rec, name)['files'] if p > after]
    return {'owners': out[:5000], 'more': len(out) > 5000}


def source(a, rec, name):
    _manifest(a, rec, name)
    return _beside(_data(a, name), 'still')


# ── the secondary: a whole copy takes the place of a whole copy ─────────────
def _swap(one, other):
    """Two folders change names, in one step where the system can."""
    try:
        if not _libc.renameat2(-100, os.fsencode(one), -100, os.fsencode(other), 2):        # RENAME_EXCHANGE
            return
    except AttributeError:
        pass
    aside = other + '-aside'
    os.rename(other, aside)
    os.rename(one, other)
    os.rename(aside, one)


def _mend(data, fresh):
    """After a cut in the middle of the three steps above."""
    aside = data + '-aside'
    if os.path.isdir(aside):
        if not os.path.lexists(data):
            os.rename(aside, data)
        else:
            _remove(fresh)
            os.rename(aside, fresh)


def _known(a, ident, name, tree):
    """What is known of the files in a folder goes by the folder itself, whatever its name is now."""
    return _note(a, ident, name, f'tree-{os.stat(tree).st_ino}')


def _forget(a, ident, name, tree):
    if os.path.isdir(tree):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(_known(a, ident, name, tree))
        shutil.rmtree(tree)


def _second(a, ident, name, data):
    """The folder the next copy is made in. The first time it starts as what is here, so that only changes cross."""
    fresh, half = _beside(data, 'next'), _beside(data, 'half')
    _mend(data, fresh)
    _remove(half)
    if os.path.isdir(fresh) and not os.path.islink(fresh):
        return fresh
    if os.path.isdir(data) and os.listdir(data):
        _room(a, data, fresh)
        done = subprocess.run(['cp', '--archive', '--reflink=auto', '--sparse=auto', data, half], capture_output=True, text=True)
        if done.returncode:
            _remove(half)
            raise StillError('The copy could not be prepared: ' + done.stderr.strip()[-300:])
        os.rename(half, fresh)
        runtime.atomic(_known(a, ident, name, fresh), json.dumps(_load(_known(a, ident, name, data)) or {}))
    else:
        os.makedirs(fresh, mode=0o755)
        runtime.atomic(_known(a, ident, name, fresh), '{}')   # a folder that is gone may have had the same number
    return fresh


def _honest(tree, remember):
    """Forget what is no longer as it was written down: an app that was tried with this folder changed files in it."""
    known = _load(remember) or {}
    for path, entry in list(known.items()):
        try:
            info = os.lstat(os.path.join(tree, path))
            same = entry == ['l'] or info.st_size == entry[0] and info.st_mtime_ns == entry[1]
        except OSError:
            same = False
        if not same:
            del known[path]
    runtime.atomic(remember, json.dumps(known))


def _catch_up(data, fresh, theirs, remember):
    """The folder the next copy is made in is one copy behind. What the data here has of that already does not have to cross again."""
    newer, known = _load(theirs) or {}, _load(remember) or {}
    for path, entry in newer.items():
        if known.get(path) == entry or len(entry) != 3:
            continue
        source, target = os.path.join(data, path), os.path.join(fresh, path)
        try:
            info = os.lstat(source)
            if not stat.S_ISREG(info.st_mode) or (info.st_size, info.st_mtime_ns) != tuple(entry[:2]) or os.path.realpath(os.path.dirname(target)) != os.path.normpath(os.path.join(os.path.realpath(fresh), os.path.dirname(path))):
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            if os.path.isdir(target) or os.path.islink(target):
                _remove(target)
            _copy(source, target)
            os.chown(target, info.st_uid, info.st_gid)
            os.chmod(target, stat.S_IMODE(info.st_mode))
            os.utime(target, ns=(info.st_mtime_ns, info.st_mtime_ns))
        except OSError:                                      # something else is in its place, or it is gone: then it crosses
            continue
        known[path] = entry
    runtime.atomic(remember, json.dumps(known))


def _made(ask, name, patience=6 * 3600):
    """Have the other server make a whole copy, and wait for it."""
    turn, end = int(time.time() * 1000), time.monotonic() + patience
    while True:
        answer = ask('still', name=name, turn=turn)
        if answer['state'] == 'done':
            return answer['about']
        if answer['state'] == 'failed':
            raise StillError(f"On the other server: {answer['error']}")
        if time.monotonic() > end:
            raise StillError('The other server took too long to make a copy')
        time.sleep(.3)


def take(a, ask, ident, name, say=None, last=False):
    """Bring the newest whole copy here. `last`: the app is stopped on the other server, so its data itself is the last word.
    Returns the bytes that crossed."""
    import ats_compose
    import ats_move
    data, place = _data(a, name), _note(a, ident, name, 'have')
    if os.path.islink(data):
        raise StillError(f'{data} is a link')
    about = None
    if not last:
        about = _made(ask, name)
        PAUSED[ident] = about['pause']
        have = _load(place) or {}
        if have.get('copy') == about['copy'] and os.path.isdir(data) and have.get('tree') == os.stat(data).st_ino:
            return 0
    _drop(a, ident, name, data, ('still',), ('still',))
    fresh = _second(a, ident, name, data)
    remember = _known(a, ident, name, fresh)
    _honest(fresh, remember)
    if os.path.isdir(data):
        _catch_up(data, fresh, _known(a, ident, name, data), remember)
    area = 'data' if last else 'still'
    crossed = ats_move.copy_files(a, ask, ident, name, area, True, say, root=fresh, remember=remember)
    ats_compose.own(a, name, ask, root=fresh, area=area)
    shutil.copystat(data, fresh) if os.path.isdir(data) else os.chmod(fresh, 0o755)
    shutil.chown(fresh, user=a.SERVICE_USER, group=a.SERVICE_GROUP)
    _flush(fresh)
    tree, old = os.stat(fresh).st_ino, os.stat(data).st_ino if os.path.isdir(data) else None
    # Written down before it happens: what is here is known by the folder, so a cut on either side of the step leaves the truth.
    runtime.atomic(place, json.dumps({'copy': about['copy'] if about else 'last', 'tree': tree, 'at': about['at'] if about else time.time(), 'pause': about['pause'] if about else None,
                                      'before': old if last else None}))
    if old is None:
        os.rename(fresh, data)
    else:
        _swap(fresh, data)
    _flush(os.path.dirname(data))
    return crossed


def back(a, ident, name):
    """Changing places failed after the last state was put in place and the app was tried with it. The folder from before is a whole copy; this one is
    not any more."""
    data, place = _data(a, name), _note(a, ident, name, 'have')
    fresh, have = _beside(data, 'next'), _load(place) or {}
    _mend(data, fresh)
    if not have.get('before') or not os.path.isdir(data) or os.stat(data).st_ino != have.get('tree'):
        return
    if os.path.isdir(fresh) and os.stat(fresh).st_ino == have['before']:
        _swap(fresh, data)
        _forget(a, ident, name, fresh)
    with contextlib.suppress(FileNotFoundError):
        os.unlink(place)


def clear(a, ident, name):
    """This server changed its part in the set, or the set ended: only the data itself stays."""
    try:
        data = _data(a, name)
    except Exception:                                        # the service is gone already, and its folders with it
        data = None
    if data:
        _mend(data, _beside(data, 'next'))
        _drop(a, ident, name, data, ('still', 'next', 'half'), ('still', 'tree-', 'have'))


def ready(a, name):
    """Before the app starts here because the other server is gone."""
    data = _data(a, name)
    _mend(data, _beside(data, 'next'))


def shown(a, ident, name):
    """For the page: when the last whole copy is from, and how long the app stood still for it."""
    for what in ('still', 'have'):
        value = _load(_note(a, ident, name, what))
        if value:
            value = value.get('about') or value
            return {'at': value.get('at'), 'pause': value.get('pause')}
    return None
