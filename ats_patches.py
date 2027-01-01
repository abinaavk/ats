"""Linux updates: which wait on this server, which of them are security updates, and installing them. See docs/linux-updates.md.

For Debian, Ubuntu and what is made from them (Raspberry Pi OS): apt decides what there is and does the work. ATS adds what one wants
to know before pressing a button on a machine that runs more than ATS's sites: which running programs the update restarts, whether the
server itself has to restart afterwards, and which sites still run with the old files.

What it never does: remove a package, touch one that is held, answer a question about a changed settings file (yours stays), restart the
server, or install anything that was not already in the package lists of this server.
"""
import collections
import glob
import json
import os
import re
import shutil
import subprocess
import threading
import time

OPS = {'linux.updates.get', 'linux.updates.check', 'linux.updates.install', 'linux.updates.restart'}
PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
EVERY, LISTS = 6 * 3600, 20 * 3600                       # seconds between two looks, and how old the package lists may be
RESTART_FILE = '/var/run/reboot-required'
LINE = re.compile(r'^Inst (?P<name>[a-z0-9][a-z0-9+.-]*)(?::\w+)?(?: \[(?P<old>[^\]]+)\])? \((?P<new>\S+) (?P<from>[^)\[]*?)(?: \[[^\]]*\])?\)')
NAME = re.compile(r'[a-z0-9][a-z0-9+.-]{0,127}')
SECURITY = re.compile(r'Debian-Security:|-security\b', re.I)
KEEP_YOURS = ['-o', 'Dpkg::Options::=--force-confdef', '-o', 'Dpkg::Options::=--force-confold']
WAIT = ['-o', 'DPkg::Lock::Timeout=300', '-o', 'Dpkg::Use-Pty=0']
BOOT = 200 * 1024 ** 2                                   # what a new kernel needs in a /boot of its own
_file = None                                             # where the daemon keeps what it found (worker)


class Problem(Exception):
    """Why this server's updates cannot be read, in words for the page."""


# ── asking apt ──────────────────────────────────────────────────────────────
def _env():
    # needrestart would restart "outdated" services at the end, ATS and its sites among them: list only, and ATS says what is left.
    return dict(os.environ, DEBIAN_FRONTEND='noninteractive', LC_ALL='C', PATH=PATH, NEEDRESTART_MODE='l', NEEDRESTART_SUSPEND='1', APT_LISTCHANGES_FRONTEND='none')


def _ask(argv, timeout=120):
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL, env=_env())
    except FileNotFoundError:
        raise Problem(f'{argv[0]} is not on this server') from None
    except subprocess.TimeoutExpired:
        raise Problem(f'{argv[0]} did not answer in time') from None
    if done.returncode:
        text = (done.stderr or done.stdout).strip()
        if 'dpkg --configure -a' in text:
            raise Problem('An earlier installation on this server was interrupted. Run "sudo dpkg --configure -a" there first')
        raise Problem(('apt says: ' + next((x for x in text.splitlines() if x.startswith('E:')), (text.splitlines() or ['it failed'])[-1]))[:300])
    return done.stdout


def unsupported(release='/etc/os-release'):
    """Why updates are not ATS's business here, or None."""
    try:
        with open(release) as stream:
            text = stream.read().lower()
    except OSError:
        text = ''
    if 'umbrel' in text or os.path.isdir('/etc/rugix'):
        return 'This server updates its system as a whole, from its own settings page'
    if not shutil.which('apt-get', path=PATH) or not shutil.which('dpkg', path=PATH):
        return 'Linux updates work on servers with Debian, Ubuntu or Raspberry Pi OS'
    return None


def parse(text):
    """[{'name', 'from', 'to', 'security'}] of a simulated run. 'from' is None for a package that comes along new."""
    found = []
    for line in text.splitlines():
        match = LINE.match(line)
        if match:
            found.append({'name': match['name'], 'from': match['old'], 'to': match['new'], 'security': bool(SECURITY.search(match['from']))})
    return found


def _fixed(names):
    """Of these packages, the ones with a security update among the versions after the installed one. Ubuntu often offers a newer
    version from its ordinary updates, which contains the security update and does not say so."""
    found = set()
    for i in range(0, len(names), 100):
        name, newer = None, False
        for line in _ask(['apt-cache', 'policy', *names[i:i + 100]]).splitlines():
            if line and not line[0].isspace():
                name, newer = line.rstrip(':'), False
            elif line.strip() == 'Version table:':
                newer = True                                            # newest first, down to the installed one (***)
            elif line.startswith(' ***'):
                newer = False
            elif newer and '/' in line and SECURITY.search(line):
                found.add(name.split(':')[0])
    return found


def waiting():
    """(every update that can be installed, the held packages that have one, and the ones apt leaves out because others would have to go or
    because Ubuntu hands them out bit by bit)."""
    text = _ask(['apt-get', '-s', '-q', '--with-new-pkgs', 'upgrade'])
    packages = parse(text)
    unclear = [p['name'] for p in packages if p['from'] and not p['security']]
    fixed = _fixed(unclear) if unclear else set()
    for p in packages:
        p['security'] = p['security'] or p['name'] in fixed
    held = []
    for name in _ask(['apt-mark', 'showhold']).split():
        policy = _ask(['apt-cache', 'policy', name])
        here, there = re.search(r'Installed: (\S+)', policy), re.search(r'Candidate: (\S+)', policy)
        if here and there and here[1] != there[1] and '(none)' not in (here[1], there[1]):
            held.append({'name': name, 'from': here[1], 'to': there[1]})
    kept = re.search(r'^The following packages have been kept back:\n((?:  .*\n)+)', text, re.M)
    left = sorted(set(kept[1].split()) - {h['name'] for h in held}) if kept else []
    return packages, held, left


def marks_security():
    """Whether this distribution says which updates are security updates at all. Raspberry Pi OS on 32 bits does not."""
    return bool(SECURITY.search(_ask(['apt-cache', 'policy'])))


def by_itself():
    """Whether the server installs security updates on its own (unattended-upgrades)."""
    if not shutil.which('unattended-upgrade', path=PATH):
        return False
    return bool(re.search(r'APT::Periodic::Unattended-Upgrade "([1-9]\d*|always)"', _ask(['apt-config', 'dump'])))


def lists_age():
    """Seconds since the package lists were fetched, or None."""
    times = []
    for path in ('/var/lib/apt/periodic/update-success-stamp', '/var/lib/apt/lists/partial', '/var/lib/apt/lists'):
        try:
            times.append(os.stat(path).st_mtime)
        except OSError:
            continue
    return max(0, time.time() - max(times)) if times else None


# ── what an update touches ──────────────────────────────────────────────────
def _active(units):
    done = subprocess.run(['systemctl', 'is-active', *units], capture_output=True, text=True, timeout=20, env=_env()) if units else None
    return [u for u, state in zip(units, done.stdout.split()) if state == 'active'] if done else []


QUIET = re.compile(r'(systemd-|apt-|getty|user@|dbus|polkit|packagekit|motd|snapd|ua-|ubuntu-|unattended|e2scrub|fwupd|man-db|logrotate|dpkg-|plymouth|console-|keyboard-|rc-local)')
DOCKER = {'docker-ce', 'docker.io', 'containerd.io', 'containerd', 'runc'}


def touched(names):
    """Running programs that are restarted while these packages are installed: [{'name', 'what'}]. A package that brings a service of its own restarts
    it; small ones of the system itself are left out."""
    out, containers = [], None
    for name in names:
        try:
            files = _ask(['dpkg', '-L', name], 20).splitlines()
        except Problem:
            continue
        units = sorted({os.path.basename(f) for f in files if re.fullmatch(r'(/usr)?/lib/systemd/system/[A-Za-z0-9:_.\\-]+\.service', f) and '@' not in f})
        units = [u for u in units if not QUIET.match(u)]
        if name.startswith('postgresql-') and name.removeprefix('postgresql-').isdigit():
            units.append(f"postgresql@{name.removeprefix('postgresql-')}-main.service")
        running = _active(units)
        if name in DOCKER and (running or name == 'runc'):
            if containers is None:
                try:
                    containers = len(_ask(['docker', 'ps', '-q'], 20).split())
                except Problem:
                    containers = 0
            if containers:
                out.append({'name': 'Docker', 'what': f"{'its one container stops' if containers == 1 else f'all {containers} running containers stop'} and start again"})
        elif running:
            out.append({'name': ', '.join(u.removesuffix('.service') for u in running), 'what': 'restarts'})
    return [x for i, x in enumerate(out) if x not in out[:i]]


def restart_needed(running=None, boot='/boot'):
    """Why the server has to restart before everything new is in use, or None."""
    if os.path.exists(RESTART_FILE):
        try:
            with open(RESTART_FILE + '.pkgs') as stream:
                names = sorted(set(stream.read().split()))
        except OSError:
            names = []
        return {'packages': names[:10], 'since': int(os.stat(RESTART_FILE).st_mtime)}
    running = running or os.uname().release
    flavour = running.rsplit('-', 1)[-1]                 # generic, amd64, v8
    try:
        with open('/proc/uptime') as stream:
            started = time.time() - float(stream.read().split()[0])
    except (OSError, ValueError):
        return None
    for path in glob.glob(os.path.join(boot, 'vmlinuz-*')):
        version = os.path.basename(path).removeprefix('vmlinuz-')
        if version != running and version.endswith(flavour) and os.stat(path).st_ctime > started:
            return {'packages': ['linux-image-' + version], 'since': int(os.stat(path).st_ctime)}
    return None


def stale(a, root='/proc'):
    """Running sites of ATS with files of the system in use that an update has replaced: they have the old ones until they restart."""
    groups = {}
    for folder in glob.glob(os.path.join(root, '[0-9]*')):
        try:
            with open(os.path.join(folder, 'cgroup')) as stream:
                unit = next((x for x in reversed(re.split(r'[/\n]', stream.read())) if x.endswith('.service')), None)
            if not unit or groups.get(unit):
                continue
            with open(os.path.join(folder, 'maps')) as stream:
                groups[unit] = any(re.search(r' (/usr)?/(lib|lib64|bin|sbin)/\S+ \(deleted\)$', line.rstrip('\n')) for line in stream)
        except OSError:
            continue
    names = [r['name'] for r in a.db.query('SELECT name FROM services ORDER BY name', fetch_all=True)]
    return [n for n in names if groups.get(n + '.service')]


# ── what is known ───────────────────────────────────────────────────────────
def _path(a):
    return os.path.join(a.ATS_HOME, 'linux-updates.json')


def read(path):
    try:
        with open(path) as stream:
            value = json.load(stream)
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def look(a, refresh=False):
    """Look now and keep it. `refresh`: fetch the package lists first."""
    import ats_manage_runtime as runtime
    before, state = read(_path(a)), {'at': int(time.time()), 'problem': None}
    why = unsupported()
    if why:
        state.update(supported=False, problem=why, packages=[], held=[], left=[])
    else:
        state['supported'] = True
        try:
            if refresh:
                try:
                    _ask(['apt-get', 'update', '-q', '-o', 'Acquire::Retries=2', *WAIT], 600)
                except Problem as problem:               # one broken source of packages: the others are still good
                    state['lists_problem'] = str(problem)
            packages, held, left = waiting()
            state.update(packages=packages, held=held, left=left, marked=marks_security(), by_itself=by_itself(), touches=touched([p['name'] for p in packages if p['from']]),
                         touches_security=touched([p['name'] for p in packages if p['from'] and p['security']]))
        except Problem as problem:
            state.update(problem=str(problem), packages=before.get('packages') or [], held=before.get('held') or [], left=before.get('left') or [])
        age = lists_age()
        state.update(lists=int(time.time() - age) if age is not None else None, restart=restart_needed(), stale=stale(a))
    security = any(p['security'] for p in state['packages'])
    state['since'] = (before.get('since') or state['at']) if security else None
    state['last'] = before.get('last')
    runtime.atomic(_path(a), json.dumps(state))
    return state


def cached():
    """What the fleet view shows of it: two numbers and a date. None before the first look, or where ATS does not do this."""
    state = read(_file) if _file else {}
    if not state.get('supported') or state.get('problem'):
        return None
    return {'security': sum(p['security'] for p in state['packages']), 'other': sum(not p['security'] for p in state['packages']), 'since': state.get('since'),
            'restart': (restart_needed() or {}).get('since'), 'at': state['at']}


# ── doing it ────────────────────────────────────────────────────────────────
def _run(a, argv, timeout):
    """apt in a scope of its own, outside ATS's and the job's own control group: a restart of either in the middle must not stop dpkg half-way."""
    scope = ['systemd-run', '--scope', '--quiet', '--collect', '--description=Linux updates, started by ATS', '--'] if shutil.which('systemd-run', path=PATH) and os.path.isdir('/run/systemd/system') else []
    log, tail = getattr(a, 'api_log', lambda message, level='info': None), collections.deque(maxlen=12)
    process = subprocess.Popen(scope + argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, text=True, errors='replace', env=_env())
    timer = threading.Timer(timeout, process.terminate)                       # not for a slow one: only for one that hangs
    timer.start()
    try:
        for line in process.stdout:
            line = line.rstrip()
            if line:
                tail.append(line[:300])
                if not line.startswith(('Reading', 'Building', '(Reading')):
                    log(line[:200])
        code = process.wait()
    finally:
        timer.cancel()
    if code:
        text = ' '.join(tail)
        if 'dpkg --configure -a' in text:
            raise a.ServiceOpError('An earlier installation on this server was interrupted. Run "sudo dpkg --configure -a" there, then try again.', 'busy')
        if 'Could not get lock' in text or 'Unable to acquire' in text:
            raise a.ServiceOpError('Another program is installing updates on this server right now. Try again in a few minutes.', 'busy')
        raise a.ServiceOpError('apt could not finish: ' + ' | '.join([x for x in tail if x.startswith(('E:', 'dpkg: error', 'Errors'))] or list(tail)[-3:])[:600])


def _plan(a, what):
    """(the command, what it will do), from a run that only simulates."""
    packages, *_ = waiting()
    wanted = [p['name'] for p in packages if p['from'] and (p['security'] or what == 'all')]
    if not wanted:
        return None, []
    command = ['--no-remove', '--with-new-pkgs', 'upgrade'] if what == 'all' else ['--no-remove', '--only-upgrade', '--no-install-recommends', 'install', *wanted]
    text = _ask(['apt-get', '-s', '-q', *command])
    gone = re.findall(r'^Remv (\S+)', text, re.M)
    if gone:
        raise a.ServiceOpError(f"These updates would remove {', '.join(gone[:5])}, which ATS never does. Install them in a terminal on the server.", 'conflict')
    return ['apt-get', '-y', '-q', *KEEP_YOURS, *WAIT, *command], parse(text)


def install(a, args):
    """Install the security updates, or everything. Runs as a job."""
    import ats_manage_runtime as runtime
    what = args.get('what', 'security')
    if set(args) - {'what'} or what not in ('security', 'all'):
        raise a.ServiceOpError('what must be security or all', 'validation')
    why = unsupported()
    if why:
        raise a.ServiceOpError(why + '.', 'unsupported')
    log = getattr(a, 'api_log', lambda message, level='info': None)
    with runtime.global_lock(a):                         # no deploy in the middle of it: Docker, Python or git may be among the packages
        try:
            def fetch():
                try:
                    _ask(['apt-get', 'update', '-q', '-o', 'Acquire::Retries=2', *WAIT], 600)
                except Problem as problem:
                    log(f'The package lists could not be fully refreshed ({problem}). Going on with the ones that are here.', 'warn')
            runtime.step(a, 'prepare', fetch)
            command, plan = _plan(a, what)
            if not command:
                return dict(look(a), installed=[])
            if any(p['name'].startswith('linux-image') for p in plan) and os.path.ismount('/boot') and shutil.disk_usage('/boot').free < BOOT:
                raise a.ServiceOpError('The /boot partition is too full for a new kernel. Run "sudo apt autoremove --purge" on the server, which takes old kernels away, then try again.', 'conflict')
            log(f"Installing {len(plan)} package{'s' * (len(plan) != 1)}")
            runtime.step(a, 'install', lambda: _run(a, command, 3 * 3600))
        except Problem as problem:
            raise a.ServiceOpError(str(problem) + '.') from None
        except a.ServiceOpError as error:
            _remember(a, {'at': int(time.time()), 'what': what, 'error': str(error)[:300]})
            raise
        done = [{k: p[k] for k in ('name', 'from', 'to')} for p in plan]
        _remember(a, {'at': int(time.time()), 'what': what, 'count': len(done), 'names': [p['name'] for p in done][:200], 'error': None})
        state = look(a)
    a.audit_log('LINUX_UPDATES', 'SYSTEM', {'what': what, 'count': len(done)})
    return dict(state, installed=done)


def _remember(a, last):
    import ats_manage_runtime as runtime
    runtime.atomic(_path(a), json.dumps(dict(read(_path(a)), last=last)))


def restart_sites(a, args):
    """Restart, one after the other, the sites that still run with files an update replaced."""
    log, done, failed = getattr(a, 'api_log', lambda message, level='info': None), [], []
    for name in stale(a):
        s = a.db.query('SELECT * FROM services WHERE name=?', (name,), fetch_one=True)
        try:
            log(f'Restarting {name}')
            a.service_restart(name, dict(s), log=log)
            done.append(name)
        except Exception as error:                       # the next one may be fine
            failed.append(name)
            log(f'{name}: {error}', 'error')
    if failed:
        look(a)
        raise a.ServiceOpError(f"{', '.join(failed)} did not come back after the restart. {'The others did.' if done else ''}".strip())
    return dict(look(a), restarted=done)


def get(a, args=None):
    state = read(_path(a))
    if not state.get('at'):
        state = look(a)
    elif state.get('supported'):
        state.update(restart=restart_needed(), stale=stale(a))             # these change without a new look
    return state


async def worker(a):
    """Look a few times a day. The package lists are fetched when the server has not done it itself for a day."""
    import asyncio
    global _file
    _file = _path(a)
    await asyncio.sleep(90)                              # a server that has just started has other things to do
    while True:
        try:
            state = read(_file)
            if time.time() - (state.get('at') or 0) > EVERY - 60:
                age = await asyncio.to_thread(lists_age)
                await asyncio.to_thread(look, a, age is None or age > LISTS)
        except Exception as error:
            a.logger.warning(f'Linux updates: {type(error).__name__}: {str(error)[:200]}')
        await asyncio.sleep(1800)


def run(a, op, args):
    if op == 'linux.updates.check':
        return look(a, refresh=True)
    return {'linux.updates.get': get, 'linux.updates.install': install, 'linux.updates.restart': restart_sites}[op](a, args)
