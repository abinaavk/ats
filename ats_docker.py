"""Docker's disk space: what the builds of ATS's own services leave behind is cleared again. See docs/docker-space.md.

Every deployment of a Docker or Compose service makes new image layers, and the old ones stay: as images without a name, and as build
cache, which nothing ever shows. A busy server loses tens of gigabytes that way.

Nothing is guessed here. Around each build, what Docker holds before and after is compared, and only what the build itself added is
written down as made by ATS (ATS_HOME/docker.json). Only what stands there can ever be removed, and of that it keeps
  - what the present and the previous successful build of every service used, so that an update or a rollback is as quick as before
  - every image a container was made from, running or not, and every image that has a name ATS did not give it
  - whatever was needed within the last few days (only while the disk has room)

Volumes, containers, networks, and the images and cache of everything else on the server are never touched. All of it goes through
Docker's own programming interface, which refuses on its own to remove an image that a container uses.
"""
import contextlib
import datetime
import fcntl
import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import time
import urllib.parse

import ats_manage_runtime as runtime

OPS = {'docker.space.get', 'docker.tidy', 'docker.tidy.set'}
DAYS = (1, 90, 7)                  # lowest, highest, what is offered
FULL = 85                          # percent of the disk: from here on nothing waits for its days
KEPT = 2                           # builds of a service whose images and cache stay: the present one and the one before
HOUR = 4                           # when the nightly round is made
DAY = 86400
API = (1, 44)                      # the newest version of Docker's interface this was written against
ID = re.compile(r'[a-z0-9]{20,40}')


class DockerError(Exception):
    pass


# ── Docker's own interface ──────────────────────────────────────────────────
class _Connection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(os.environ.get('ATS_DOCKER_SOCKET') or '/var/run/docker.sock')


class Engine:
    """The Docker of this server. `with Engine() as d:` raises DockerError where there is none."""

    def __init__(self, timeout=90):
        self.timeout, self.version = timeout, None

    def __enter__(self):
        reply, _ = self._send('GET', '/_ping', timeout=10)
        try:
            self.version = min(API, tuple(int(x) for x in (reply.getheader('Api-Version') or '').split('.')))
        except ValueError:
            raise DockerError('Docker gave an answer ATS does not know') from None
        return self

    def __exit__(self, *_):
        return False

    def _send(self, method, path, timeout=None):
        link = _Connection('docker', timeout=timeout or self.timeout)
        try:
            link.request(method, path, headers={'Content-Length': '0'} if method == 'POST' else {})
            reply = link.getresponse()
            return reply, reply.read()
        except (OSError, http.client.HTTPException) as error:
            raise DockerError(f'Docker does not answer: {error}') from None
        finally:
            link.close()

    def ask(self, method, path, **query):
        reply, body = self._send(method, f'/v{self.version[0]}.{self.version[1]}{path}' + ('?' + urllib.parse.urlencode(query) if query else ''))
        try:
            value = json.loads(body) if body.strip() else None
        except ValueError:
            value = None
        if reply.status >= 400:
            raise DockerError(str((value or {}).get('message') if isinstance(value, dict) else '')[:300] or f'Docker answered {reply.status}')
        return value

    def cache(self):
        """{id: {size, shared, busy, used}}: every piece of build cache. `shared`: an image holds the same layer, so it costs nothing extra."""
        rows = (self.ask('GET', '/system/df', type='build-cache') or {}).get('BuildCache') or []
        return {r['ID']: {'size': max(0, r.get('Size') or 0), 'shared': bool(r.get('Shared')), 'busy': bool(r.get('InUse')),
                          'used': _when(r.get('LastUsedAt') or r.get('CreatedAt'))} for r in rows if ID.fullmatch(r.get('ID') or '')}

    def images(self, sizes=False):
        """{id: {tags, size}}. With `sizes`, size is what only this image takes; finding that out reads every image, so it is asked for only when needed."""
        rows = (self.ask('GET', '/system/df', type='image') or {}).get('Images') if sizes else self.ask('GET', '/images/json')
        out = {}
        for r in rows or []:
            names = [t for t in r.get('RepoTags') or [] if t != '<none>:<none>']
            out[r['Id']] = {'tags': names, 'size': max(0, (r.get('Size') or 0) - max(0, r.get('SharedSize') or 0)), 'whole': max(0, r.get('Size') or 0)}
        return out

    def used(self):
        """The images containers were made from, whatever state those are in, by ID and by the name they were started with."""
        rows = self.ask('GET', '/containers/json', all='true') or []
        return {x for r in rows for x in (r.get('ImageID'), r.get('Image')) if x}


def _when(text):
    """Seconds since 1970 of Docker's own times, which have nanoseconds; None for its "never"."""
    found = re.match(r'(\d{4})-(\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)$', text or '')
    if not found or found[1] == '0001':
        return None
    return datetime.datetime.fromisoformat(f'{found[1]}-{found[2]}' + found[4].replace('Z', '+00:00')).timestamp() + float(found[3] or 0)


# ── what is written down ────────────────────────────────────────────────────
def _path(a):
    return os.path.join(a.ATS_HOME, 'docker.json')


def read(a):
    """{cache: {id: seconds}, images: {id: {names, needed}}, builds: {service: [{at, cache, images}]}, on, days, last}. The seconds say when it was last needed."""
    try:
        with open(_path(a)) as stream:
            value = json.load(stream)
    except (FileNotFoundError, ValueError):
        value = {}
    value = value if isinstance(value, dict) else {}
    return {'cache': value.get('cache') or {}, 'images': value.get('images') or {}, 'builds': value.get('builds') or {}, 'last': value.get('last'),
            'on': value.get('on') is not False, 'days': value.get('days') or DAYS[2]}


@contextlib.contextmanager
def _change(a):
    """Read, change, write: one at a time, because several services may be built at once."""
    with open(os.path.join(a.ATS_HOME, 'docker.lock'), 'a') as stream:
        os.chmod(stream.name, 0o600)
        fcntl.flock(stream, fcntl.LOCK_EX)
        state = read(a)
        yield state
        runtime.atomic(_path(a), json.dumps(state, indent=1))


@contextlib.contextmanager
def _building(a, alone=False):
    """Builds may run side by side; clearing waits for none of them and keeps new ones waiting for the moment it takes."""
    with open(os.path.join(a.ATS_HOME, 'docker-builds.lock'), 'a') as stream:
        os.chmod(stream.name, 0o600)
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB if alone else fcntl.LOCK_SH)
        except BlockingIOError:
            raise a.ServiceOpError('A service is being built right now. Try again when that is done', 'busy') from None
        yield


def _others(a, began, ended, expected):
    """Whether somebody else built at the same time, by Docker's own history: then it cannot be said whose the new cache is, and none of it is claimed.
    None where this Docker keeps no history."""
    try:
        done = subprocess.run(['docker', 'buildx', 'history', 'ls', '--format', 'json', '--no-trunc'], capture_output=True, text=True, timeout=30)
        rows = [json.loads(line) for line in done.stdout.splitlines() if line.strip()] if done.returncode == 0 else None
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    if not rows:
        return None
    return sum(1 for r in rows if (_when(r.get('created_at')) or 0) <= ended and (_when(r.get('completed_at')) or ended) >= began) > expected


@contextlib.contextmanager
def watch(a, name, names, builds=1):
    """Around a build: what it adds to Docker is written down as ATS's. `names`: the images it makes or fetches, `builds`: how many of them it makes.
    A server where Docker cannot be asked builds all the same."""
    with _building(a):
        before, began = None, time.time()
        try:
            with Engine() as d:
                before = set(d.cache()), set(d.images())
        except (DockerError, KeyError, TypeError, ValueError) as error:
            a.logger.info(f'[{name}] What this build adds to Docker is not recorded: {error}')
        good = False
        try:
            yield
            good = True
        finally:
            if before:
                try:
                    _note(a, name, names, builds, before, began, good)
                except (DockerError, KeyError, TypeError, ValueError, OSError) as error:
                    a.logger.warning(f'[{name}] What this build added to Docker was not recorded: {error}')


def _note(a, name, names, builds, before, began, good):
    ended = time.time()
    with Engine() as d:
        cache, images = d.cache(), d.images()
    touched = [i for i, c in cache.items() if i not in before[0] or (c['used'] or 0) >= began]
    mixed = builds and _others(a, began, ended, builds)
    here = {i: [t for t in image['tags'] if t in names] for i, image in images.items()}
    here = {i: found for i, found in here.items() if found}
    with _change(a) as state:
        for i in touched:
            if i in state['cache'] or (i not in before[0] and not mixed):
                state['cache'][i] = ended
        for i, found in here.items():
            if i in state['images'] or i not in before[1]:
                known = state['images'].setdefault(i, {'names': []})
                known['names'], known['needed'] = sorted(set(known['names']) | set(found)), ended
        if good:
            rows = state['builds'].get(name) or []
            if rows and rows[0]['images'] == sorted(here):            # the same version once more, out of the cache: the one before it stays the one before
                touched, rows = sorted(set(touched) | set(rows[0]['cache'])), rows[1:]
            state['builds'][name] = ([{'at': ended, 'cache': touched, 'images': sorted(here)}] + rows)[:KEPT]


# ── what may go ─────────────────────────────────────────────────────────────
def _look(a, d, state, sizes=True):
    """(cache, images, what may go, state brought up to date). `state` is changed: what is gone from Docker is forgotten, what is needed now is dated now."""
    now = time.time()
    cache, images, used = d.cache(), d.images(sizes), d.used()
    services = {r['name'] for r in a.db.query('SELECT name FROM services', fetch_all=True)}
    state['builds'] = {n: rows for n, rows in state['builds'].items() if n in services}
    kept = {x for rows in state['builds'].values() for build in rows[:KEPT] for x in build['cache'] + build['images']}
    state['cache'] = {i: now if i in kept else max(at, cache[i]['used'] or 0) for i, at in state['cache'].items() if i in cache}
    state['images'] = {i: image for i, image in state['images'].items() if i in images}
    old_cache, old_images = {}, {}
    for i, at in state['cache'].items():
        if i not in kept and not cache[i]['busy'] and not cache[i]['shared']:
            old_cache[i] = at
    for i, image in state['images'].items():
        if i in kept or i in used or used & set(images[i]['tags']) or set(images[i]['tags']) - set(image['names']):
            image['needed'] = now
        else:
            old_images[i] = image['needed']
    return cache, images, old_cache, old_images


def _disk(d):
    """(total, used, percent) of the disk Docker writes to."""
    place = (d.ask('GET', '/info') or {}).get('DockerRootDir') or '/var/lib/docker'
    while not os.path.isdir(place) and place != '/':
        place = os.path.dirname(place)
    usage = shutil.disk_usage(place)
    return usage.total, usage.used, round(usage.used * 100 / (usage.used + usage.free or 1))


def space(a, args=None):
    """What Docker takes on this server, and how much of it can be cleared."""
    state = read(a)
    out = {'on': state['on'], 'days': state['days'], 'limits': list(DAYS[:2]), 'full': FULL, 'last': state['last']}
    try:
        with Engine() as d:
            cache, images, old_cache, old_images = _look(a, d, state)
            total, used, percent = _disk(d)
            everything = (d.ask('GET', '/system/df', type='image') or {}).get('LayersSize') or 0
    except DockerError as error:
        return dict(out, available=False, problem=str(error))
    alone = {i: c['size'] for i, c in cache.items() if not c['shared']}
    clear = sum(alone[i] for i in old_cache) + sum(images[i]['size'] for i in old_images)
    ours = sum(size for i, size in alone.items() if i in state['cache'])
    return dict(out, available=True, disk={'total': total, 'used': used, 'percent': percent}, images={'count': len(images), 'bytes': everything},
                cache={'bytes': sum(alone.values()), 'ats': ours, 'other': sum(alone.values()) - ours},
                clear={'bytes': clear, 'images': len(old_images), 'cache': len(old_cache), 'cache_bytes': sum(alone[i] for i in old_cache)},
                services=len(state['builds']))


def _tidy(a, days, why):
    """Remove what is no longer needed since `days` days. Each thing is looked at again right before."""
    limit = time.time() - days * DAY
    freed, gone, pieces, left = 0, 0, 0, []
    with _building(a, alone=True), Engine() as d, _change(a) as state:
        for turn in range(4):                                # a piece of cache another one was made from goes only after that one
            cache, images, old_cache, old_images = _look(a, d, state, sizes=not turn)
            if not turn:
                for i, at in old_images.items():
                    if at <= limit:
                        try:
                            d.ask('DELETE', '/images/' + i, noprune='true')
                        except DockerError as error:         # Docker knows of a use that could not be seen here: it stays
                            left.append(str(error))
                            continue
                        freed, gone = freed + images[i]['size'], gone + 1
                if gone:
                    continue
            ids = [i for i, at in old_cache.items() if at <= limit]
            done = 0
            for n in range(0, len(ids), 50):
                answer = d.ask('POST', '/build/prune', all='true', filters=json.dumps({'id': ['^(' + '|'.join(ids[n:n + 50]) + ')$']})) or {}
                done += len(answer.get('CachesDeleted') or [])
                freed += answer.get('SpaceReclaimed') or 0
            pieces += done
            if not done:
                break
        _look(a, d, state, sizes=False)
        state['last'] = {'at': time.time(), 'bytes': freed, 'images': gone, 'cache': pieces, 'why': why}
    if gone or pieces:
        a.logger.info(f'Docker: {gone} old images and {pieces} pieces of build cache removed, {freed / 1024 ** 3:.2f} GB free again ({why})')
    for problem in left[:3]:
        a.logger.info('Docker kept an old image: ' + problem)
    return state['last']


def tidy(a, args=None):
    """Now, and without waiting for the days."""
    try:
        return dict(space(a), cleared=_tidy(a, 0, 'asked for'))
    except DockerError as error:
        raise a.ServiceOpError(str(error), 'unsupported') from None


def set_settings(a, args):
    on, days = args.get('on'), args.get('days')
    if on is not None and not isinstance(on, bool):
        raise a.ServiceOpError('on must be true or false', 'validation')
    if days is not None and (not isinstance(days, int) or isinstance(days, bool) or not DAYS[0] <= days <= DAYS[1]):
        raise a.ServiceOpError(f'days must be a whole number from {DAYS[0]} to {DAYS[1]}', 'validation')
    with _change(a) as state:
        state.update({k: v for k, v in (('on', on), ('days', days)) if v is not None})
    return space(a)


# ── on its own ──────────────────────────────────────────────────────────────
def round_(a, now=None):
    """Once an hour: clear in the night, and at any hour while the disk is nearly full."""
    state, now = read(a), now or time.time()
    if not state['on'] or not (state['cache'] or state['images']):
        return None
    last = (state['last'] or {}).get('at') or 0
    try:
        with Engine() as d:
            full = _disk(d)[2] >= FULL
        if full:
            return _tidy(a, 0, 'the disk is nearly full')
        if (time.localtime(now).tm_hour == HOUR and now - last > DAY / 2) or now - last > 2 * DAY:
            return _tidy(a, state['days'], 'nightly')
    except (DockerError, a.ServiceOpError) as error:         # no Docker, or a build is running: the next hour will do
        a.logger.info(f'Docker was not cleared: {error}')
    return None


async def worker(a):
    import asyncio
    while True:
        await asyncio.sleep(3600)
        try:
            await asyncio.to_thread(round_, a)
        except Exception:
            a.logger.exception('Clearing Docker failed')


def run(a, op, args):
    return {'docker.space.get': space, 'docker.tidy': tidy, 'docker.tidy.set': set_settings}[op](a, args)
