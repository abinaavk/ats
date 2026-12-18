"""Update this Global's ATS checkout and Monitor companion from their git remotes, safely.

Only a fast-forward is ever applied, a checkout with local changes is refused, the new code must import
(or compile) before it is kept, and a failed check puts the previous commit back. The daemon then re-executes
itself in place so the new code runs without a unit name, a reboot or an operator.
"""
import os
from pathlib import Path
import pwd
import subprocess
import sys
import threading
import time

import ats_status

LOCK = threading.Lock()
ENV = {'PATH': '/usr/local/bin:/usr/bin:/bin', 'GIT_TERMINAL_PROMPT': '0', 'LC_ALL': 'C'}


class UpdateError(ValueError):
    """A failure whose message is written here and safe to return to the signed caller."""


def checkout_owner(directory):
    """The account that owns a checkout, when the root daemon should act as it rather than as root; otherwise None.

    A checkout owned by a person (e.g. /home/abi/ats cloned over SSH) can only be fetched with that person's GitHub
    credentials, and files root writes into it (new code, __pycache__) would no longer be theirs to update by hand."""
    if os.geteuid() != 0:
        return None
    try:
        uid = Path(directory).stat().st_uid
        return pwd.getpwuid(uid) if uid != 0 else None
    except (OSError, KeyError):
        return None


def as_owner(owner):
    """subprocess.run arguments that run a command as `owner` (with its HOME, so its git and SSH settings apply)."""
    if not owner:
        return {'env': dict(ENV, HOME=os.environ.get('HOME', '/root'))}
    return {'user': owner.pw_uid, 'group': owner.pw_gid, 'extra_groups': [], 'env': dict(ENV, HOME=owner.pw_dir, USER=owner.pw_name, LOGNAME=owner.pw_name)}


def git(directory, *args, timeout=60, check=True, owner=None):
    try:
        # safe.directory: root updating a checkout its operator owns (see ats_status._git); without it git refuses the repository.
        result = subprocess.run(['git', '-c', 'core.hooksPath=/dev/null', '-c', 'safe.directory=' + str(directory), '-C', str(directory), *args], capture_output=True, text=True,
                                timeout=timeout, stdin=subprocess.DEVNULL, **as_owner(owner))
    except subprocess.TimeoutExpired:
        raise UpdateError(f'git {args[0]} timed out') from None
    except OSError:
        raise UpdateError('git is not installed on this server') from None
    if check and result.returncode:
        lines = [x for x in (result.stderr or result.stdout).strip().splitlines() if x.strip()]
        raise UpdateError(f'git {args[0]} failed: ' + (lines[-1][:200] if lines else 'no details'))
    return result.stdout.strip()


def git_ok(directory, *args, owner=None):
    """True when the git command exits 0 (used for yes/no questions such as merge-base --is-ancestor)."""
    return subprocess.run(['git', '-c', 'safe.directory=' + str(directory), '-C', str(directory), *args], capture_output=True,
                          stdin=subprocess.DEVNULL, timeout=30, **as_owner(owner)).returncode == 0


def directories(adapter=None):
    """The two checkouts this daemon runs: ATS itself and, if installed, the Monitor companion."""
    adapter = adapter or os.environ.get('ATS_MONITOR_ADAPTER')
    result = {'ats': Path(__file__).resolve().parent}
    if adapter and Path(adapter).is_file():
        result['companion'] = Path(adapter).resolve().parent
    return result


def check_code(name, directory, owner=None):
    """The new code must at least compile - every top-level .py file, including app.py, which the daemon re-executes
    (`app.py server serve`) and the Monitor runs for every operation (`app.py --api`) - and ATS's modules must import."""
    directory = Path(directory)
    files = sorted(str(p) for p in directory.glob('*.py') if p.is_file())
    checks = [[sys.executable, '-I', '-m', 'py_compile', *files]] if files else []
    if name == 'ats':
        code = ('import sys; sys.path.insert(0, sys.argv[1]); import ats_cluster, ats_remote, ats_terminal, ats_server_cli, ats_update, ats_status')
        checks.append([sys.executable, '-I', '-c', code, str(directory)])
    for argv in checks:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL, cwd=str(directory), **as_owner(owner))
        if result.returncode:
            raise UpdateError('the new code failed its check: ' + ((result.stderr or '').strip().splitlines() or ['no details'])[-1][:200])


def fetch(directory, target, owner):
    """Fetch as the checkout's owner, whose GitHub credentials (an SSH key for a private repo) root usually lacks;
    if that fails, try root as well, for hosts where root is the one set up with credentials."""
    try:
        git(directory, 'fetch', '--quiet', 'origin', target, timeout=180, owner=owner)
    except UpdateError as exc:
        if not owner:
            raise
        try:
            git(directory, 'fetch', '--quiet', 'origin', target, timeout=180)
        except UpdateError:
            raise UpdateError(f'{exc} (as {owner.pw_name}; as root too)') from None


def _me():
    try:
        return pwd.getpwuid(os.geteuid()).pw_name
    except KeyError:
        return str(os.geteuid())


def _target(directory, owner, branch=None):
    current = git(directory, 'rev-parse', '--abbrev-ref', 'HEAD', owner=owner)
    return branch or os.environ.get('ATS_UPDATE_BRANCH') or (None if current == 'HEAD' else current) or 'main'


AUTH_HINTS = ('publickey', 'repository exists', 'repository not found', 'could not read username', 'authentication failed',
              'permission denied', 'host key verification failed')


def access_fix(error, directory, user):
    """One plain sentence on how to let `user` fetch this checkout, or '' when the error is not about access."""
    if not any(hint in error.lower() for hint in AUTH_HINTS):
        return ''
    return (f'{user} cannot read the origin repository. If its URL is right, make the checkout belong to the account that '
            f'has a GitHub key (sudo chown -R <that account>: {directory}), or give {user} read access (a read-only deploy key or token).')


def check_access(directory):
    """Whether an update could fetch this checkout now, tried exactly as fetch() does: as the owner, then as root.
    Read-only: `git ls-remote` asks the remote for the branch's commit and changes nothing on disk."""
    directory = Path(directory)
    owner = checkout_owner(directory)
    user = owner.pw_name if owner else _me()
    try:
        target = _target(directory, owner)
    except UpdateError as exc:
        return {'ok': False, 'user': user, 'error': str(exc), 'fix': ''}
    first = None
    for who in ([owner, None] if owner else [None]):
        try:
            git(directory, 'ls-remote', 'origin', 'refs/heads/' + target, timeout=30, owner=who)
            return {'ok': True, 'user': who.pw_name if who else _me(), 'branch': target}
        except UpdateError as exc:
            first = first or exc            # the owner's error is the one worth showing
    return {'ok': False, 'user': user, 'branch': target, 'error': str(first), 'fix': access_fix(str(first), directory, user)}


def access(dirs=None):
    """check_access for each checkout this daemon would update: {'ats': ..., 'companion': ...}."""
    return {name: check_access(path) for name, path in (dirs or directories()).items()}


ACCESS_TTL = 6 * 3600
_access = {'at': 0.0, 'result': None, 'running': False}
_access_lock = threading.Lock()


def _refresh_access():
    try:
        result = access()
    except Exception as exc:                # never let a background check take the daemon down
        result = {'error': f'{type(exc).__name__}'}
    with _access_lock:
        _access.update(at=time.time(), result=result, running=False)


def access_cached():
    """The last update-access result, refreshed in the background every few hours (and after each update) so the
    status reply never waits on the network. None until the first check finishes."""
    with _access_lock:
        stale = time.time() - _access['at'] > ACCESS_TTL
        if stale and not _access['running']:
            _access['running'] = True
            threading.Thread(target=_refresh_access, daemon=True).start()
        return _access['result']


def forget_access():
    with _access_lock:
        _access['at'] = 0.0


def update_one(name, directory, branch=None):
    """Fast-forward one checkout. Returns what changed; raises UpdateError and leaves the checkout as it was."""
    directory = Path(directory)
    owner = checkout_owner(directory)
    if git(directory, 'rev-parse', '--is-inside-work-tree', check=False, owner=owner) != 'true':
        raise UpdateError(f'{name}: {directory} is not a git checkout')
    if git(directory, 'status', '--porcelain', '--untracked-files=no', owner=owner):
        raise UpdateError(f'{name}: the checkout has local changes; commit or discard them first')
    before = git(directory, 'rev-parse', 'HEAD', owner=owner)
    current = git(directory, 'rev-parse', '--abbrev-ref', 'HEAD', owner=owner)
    detached = current == 'HEAD'
    target = branch or os.environ.get('ATS_UPDATE_BRANCH') or (None if detached else current) or 'main'
    fetch(directory, target, owner)
    incoming = git(directory, 'rev-parse', 'FETCH_HEAD', owner=owner)
    if incoming == before:
        return {'changed': False, 'before': before[:7], 'after': before[:7], 'commits': [], 'detached': detached}
    if not git_ok(directory, 'merge-base', '--is-ancestor', before, incoming, owner=owner):
        raise UpdateError(f'{name}: this checkout has commits that {target} does not; it cannot be fast-forwarded')
    commits = git(directory, 'log', '--format=%s', f'{before}..{incoming}', '-n', '10', owner=owner).splitlines()
    if detached:
        git(directory, 'checkout', '--quiet', '--detach', incoming, owner=owner)
    else:
        git(directory, 'merge', '--ff-only', '--quiet', incoming, owner=owner)
    try:
        check_code(name, directory, owner)
    except (UpdateError, subprocess.SubprocessError) as exc:
        if detached:
            git(directory, 'checkout', '--quiet', '--detach', before, owner=owner)
        else:
            git(directory, 'reset', '--quiet', '--hard', before, owner=owner)
        raise UpdateError(f'{name}: {exc}; the previous version was restored') from None
    ats_status.forget()
    return {'changed': True, 'before': before[:7], 'after': incoming[:7], 'commits': commits, 'detached': detached}


def schedule_restart(delay=1.5):
    """Re-execute this daemon in place after the reply has been sent. The PID, environment and arguments stay the same."""
    def restart():
        time.sleep(delay)
        argv = list(getattr(sys, 'orig_argv', None) or [sys.executable, *sys.argv])
        os.execv(sys.executable, argv)
    threading.Thread(target=restart, daemon=True).start()


def update(targets='both', restart=True, dirs=None, restarter=schedule_restart):
    if targets not in ('ats', 'companion', 'both'):
        raise UpdateError('Choose ats, companion or both')
    if not LOCK.acquire(blocking=False):
        raise UpdateError('An update is already running')
    try:
        dirs = dirs or directories()
        wanted = [name for name in ('ats', 'companion') if targets in ('both', name)]
        if 'companion' in wanted and 'companion' not in dirs:
            if targets == 'companion':
                raise UpdateError('The Monitor companion is not installed on this server')
            wanted.remove('companion')
        result, failure = {}, None
        for name in wanted:
            try:
                result[name] = update_one(name, dirs[name])
            except UpdateError as exc:
                # ATS may already be on its new commit: still restart into it below, so the files on disk and the running
                # daemon never differ (modules imported later would otherwise mix two versions), then report the failure.
                failure = exc
                break
        result['restart'] = bool(restart and result.get('ats', {}).get('changed'))
        if result['restart']:
            restarter()
        if failure:
            done = ' ATS itself was updated and is restarting.' if result['restart'] else (' ATS itself was updated.' if result.get('ats', {}).get('changed') else '')
            raise UpdateError(str(failure) + done)
        return result
    finally:
        forget_access()
        LOCK.release()
