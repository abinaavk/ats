"""Update this Global's ATS checkout and Monitor companion from their git remotes, safely.

Servers set up by the one-line installer have no git checkout: each version is unpacked in <base>/releases/<tag> and
<base>/current points at the one that runs. For those, update_release() downloads the newest GitHub release, checks it
against the release's SHA256SUMS (and its minisign signature when ATS_RELEASE_PUBKEY is set), unpacks it beside the
others, checks the code, and only then moves `current`. The previous two versions are kept to go back to.

A git checkout of the official repository that stands on main moves to the newest release's tag in the same way (see followed()):
merged work reaches a server only once it is part of a published version. Until the first version exists it follows main, and a
checkout of another branch or another repository, or one with ATS_UPDATE_BRANCH, goes on following its branch. go_back() puts
the version before back.

Only a fast-forward is ever applied, a checkout with local changes is refused, the new code must import
(or compile) before it is kept, and a failed check puts the previous commit back. The daemon then re-executes
itself in place so the new code runs without a unit name, a reboot or an operator.
"""
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import threading
import time

import ats_status

LOCK = threading.Lock()
ENV = {'PATH': '/usr/local/bin:/usr/bin:/bin', 'GIT_TERMINAL_PROMPT': '0', 'LC_ALL': 'C'}


class UpdateError(ValueError):
    """A failure whose message is written here and safe to return to the signed caller."""


class NoRelease(UpdateError):
    """GitHub answered that the repository has no published version."""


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
    """The checkouts this daemon runs: ATS itself and, on a server set up with a separate copy of the Monitor, that copy.
    The one that comes with ATS (companion/) is updated with it."""
    import ats_adapter
    adapter = ats_adapter.separate(adapter)
    result = {'ats': Path(__file__).resolve().parent}
    if adapter:
        result['companion'] = Path(adapter).resolve().parent
    return result


def check_code(name, directory, owner=None):
    """The new code must at least compile - every top-level .py file, including app.py, which the daemon re-executes
    (`app.py server serve`) and the Monitor runs for every operation (`app.py --api`) - and ATS's modules must import."""
    directory = Path(directory)
    files = sorted(str(p) for pattern in ('*.py', 'companion/*.py') for p in directory.glob(pattern) if p.is_file())
    # Compile in memory (-B, compile()): py_compile writes __pycache__, which the root daemon may own in a checkout that
    # belongs to someone else, so the check failed with "Permission denied" on code that was fine (server2, /home/abi/ats).
    compiler = 'import sys\nfor path in sys.argv[1:]:\n    with open(path, "rb") as handle:\n        compile(handle.read(), path, "exec")'
    checks = [[sys.executable, '-I', '-B', '-c', compiler, *files]] if files else []
    if name == 'ats':
        code = ('import sys; sys.path.insert(0, sys.argv[1]); import ats_cluster, ats_remote, ats_terminal, ats_server_cli, ats_update, ats_status, ats_adapter')
        checks.append([sys.executable, '-I', '-B', '-c', code, str(directory)])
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


def check_access(directory, name='ats'):
    """Whether an update could fetch this checkout now, tried exactly as fetch() does: as the owner, then as root.
    Read-only: `git ls-remote` asks the remote for the branch's commit and changes nothing on disk. `newer` names the version
    an update would bring, or None: only the server itself can tell, since the Monitor may run without any ATS checkout."""
    directory = Path(directory)
    try:                                                     # known without asking anyone, so also when GitHub does not answer
        here = {'previous': (previous(directory) or {}).get('name'), 'undone': undone(directory)}
    except UpdateError:
        here = {}
    if release_base(directory) is not None and not (directory / '.git').exists():
        repo = RELEASE_REPOS.get(name, 'ats')
        try:
            latest = latest_tag(repo)
        except UpdateError as exc:
            return {'ok': False, 'user': _me(), 'error': str(exc), 'fix': '', **here}
        return {'ok': True, 'user': _me(), 'branch': 'releases', 'newer': latest if number(latest) > number(directory.name) else None, **here}
    owner = checkout_owner(directory)
    user = owner.pw_name if owner else _me()
    try:
        kind, target = followed(directory, name, owner)
    except UpdateError as exc:
        return {'ok': False, 'user': user, 'error': str(exc), 'fix': '', **here}
    first = None
    for who in ([owner, None] if owner else [None]):
        try:
            if kind == 'release':
                lines = [line.split() for line in git(directory, 'ls-remote', 'origin', f'refs/tags/{target}', f'refs/tags/{target}^{{}}', timeout=30, owner=who).splitlines()]
                if not lines:
                    raise UpdateError(f'the origin repository has no tag {target}')
                commit = lines[-1][0]                 # the commit itself (^{}) comes last when the tag is an object of its own
                newer = None if git_ok(directory, 'merge-base', '--is-ancestor', commit, 'HEAD', owner=owner) else target
                return {'ok': True, 'user': who.pw_name if who else _me(), 'branch': 'releases', 'newer': newer, **here}
            tip = git(directory, 'ls-remote', 'origin', 'refs/heads/' + target, timeout=30, owner=who).split()
            newer = tip[0][:7] if tip and not git_ok(directory, 'merge-base', '--is-ancestor', tip[0], 'HEAD', owner=owner) else None
            return {'ok': True, 'user': who.pw_name if who else _me(), 'branch': target, 'newer': newer, **here}
        except UpdateError as exc:
            first = first or exc            # the owner's error is the one worth showing
    return {'ok': False, 'user': user, 'branch': target, 'error': str(first), 'fix': access_fix(str(first), directory, user), **here}


def access(dirs=None):
    """check_access for each checkout this daemon would update: {'ats': ..., 'companion': ...}."""
    return {name: check_access(path, name) for name, path in (dirs or directories()).items()}


ACCESS_TTL = 3600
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
    """The last update-access result, refreshed in the background every hour (and after each update) so the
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


# ── servers set up by the installer: tagged releases ────────────────────────────────────────────────────────────────
RELEASE_REPOS = {'ats': 'ats', 'companion': 'ats-monitor'}
GITHUB = os.environ.get('ATS_RELEASE_GITHUB', 'https://github.com/abinaavk')
GITHUB_API = os.environ.get('ATS_RELEASE_API', 'https://api.github.com/repos/abinaavk')
TAG = re.compile(r'v\d{1,4}\.\d{1,4}\.\d{1,4}')
KEEP_RELEASES = 3


def release_base(directory):
    """<base> when `directory` is <base>/releases/<version> and <base>/current links to it; else None."""
    directory = Path(directory)
    base = directory.parent.parent
    current = base / 'current'
    if directory.parent.name == 'releases' and current.is_symlink() and current.resolve() == directory.resolve():
        return base
    return None


def _download(url, dest, limit=200 * 1024 * 1024):
    import urllib.request
    req = urllib.request.Request(url, headers={'User-Agent': 'ats-update', 'Accept': 'application/octet-stream'})
    try:
        with urllib.request.urlopen(req, timeout=60) as r, open(dest, 'wb') as out:
            total = 0
            while True:
                block = r.read(1024 * 1024)
                if not block:
                    break
                total += len(block)
                if total > limit:
                    raise UpdateError('the release download is larger than expected')
                out.write(block)
    except OSError as exc:
        raise UpdateError(f'could not download {url.rsplit("/", 1)[-1]} ({getattr(exc, "reason", exc)})') from None


def number(tag):
    """(1, 2, 3) for v1.2.3, and (0, 0, 0) for anything else, so versions can be compared."""
    return tuple(int(x) for x in tag[1:].split('.')) if TAG.fullmatch(str(tag)) else (0, 0, 0)


def latest_tag(repo):
    import urllib.error
    import urllib.request
    req = urllib.request.Request(f'{GITHUB_API}/{repo}/releases/latest', headers={'User-Agent': 'ats-update', 'Accept': 'application/vnd.github+json'})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            tag = json.loads(r.read(1_000_000)).get('tag_name', '')
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise NoRelease(f'{repo} has no published version yet') from None
        raise UpdateError(f'could not ask GitHub for the newest {repo} release (HTTP {exc.code})') from None
    except (OSError, ValueError) as exc:
        raise UpdateError(f'could not ask GitHub for the newest {repo} release ({getattr(exc, "reason", exc)})') from None
    if not TAG.fullmatch(str(tag)):
        raise UpdateError(f'{repo} has no release that looks like v1.2.3')
    return tag


def verify_release(folder, asset, repo, tag):
    import hashlib
    sums = (Path(folder) / 'SHA256SUMS').read_text(errors='replace')
    expected = next((line.split()[0] for line in sums.splitlines() if len(line.split()) == 2 and line.split()[1].lstrip('*') == asset), None)
    if not expected or not re.fullmatch('[0-9a-f]{64}', expected):
        raise UpdateError(f'{asset} is not listed in the release checksums')
    digest = hashlib.sha256()
    with open(Path(folder) / asset, 'rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            digest.update(block)
    if digest.hexdigest() != expected:
        raise UpdateError('the download does not match its SHA-256 checksum')
    key = os.environ.get('ATS_RELEASE_PUBKEY')
    if key:
        if not shutil.which('minisign'):
            raise UpdateError('minisign is needed to check the release signature (apt install minisign)')
        _download(f'{GITHUB}/{repo}/releases/download/{tag}/SHA256SUMS.minisig', str(Path(folder) / 'SHA256SUMS.minisig'))
        r = subprocess.run(['minisign', '-Vm', str(Path(folder) / 'SHA256SUMS'), '-P', key, '-x', str(Path(folder) / 'SHA256SUMS.minisig')],
                           capture_output=True, text=True, timeout=30)
        if r.returncode:
            raise UpdateError('the release signature is not valid')


def _unpack(archive, target):
    """Unpack a release tarball, refusing links, devices and paths that leave the target."""
    import tarfile
    target = Path(target)
    with tarfile.open(archive, 'r:gz') as tar:
        members = tar.getmembers()
        top = {m.name.split('/', 1)[0] for m in members if m.name}
        if len(top) != 1:
            raise UpdateError('the release archive has an unexpected layout')
        for m in members:
            rel = m.name.split('/', 1)[1] if '/' in m.name else ''
            if not rel:
                continue
            if m.issym() or m.islnk() or not (m.isfile() or m.isdir()) or rel.startswith('/') or '..' in rel.split('/'):
                raise UpdateError(f'the release archive contains an unsafe entry ({m.name[:80]})')
            dest = target / rel
            if m.isdir():
                dest.mkdir(parents=True, exist_ok=True)
            else:
                dest.parent.mkdir(parents=True, exist_ok=True)
                with tar.extractfile(m) as src, open(dest, 'wb') as out:
                    shutil.copyfileobj(src, out)
                os.chmod(dest, 0o755 if m.mode & 0o100 else 0o644)


def _point(base, version_dir):
    """Move <base>/current to version_dir in one step (a new link renamed over the old one)."""
    tmp = Path(base) / f'.current-{secrets.token_hex(4)}'
    os.symlink(str(version_dir), tmp)
    os.replace(tmp, Path(base) / 'current')


def official(url, repo):
    """Whether a checkout's origin is the repository whose releases these are. A copy of it (a fork, a mirror) has versions of its own."""
    url = re.sub(r'(?<=://)[^/@]*@', '', str(url or '').strip()).rstrip('/').removesuffix('.git')
    host, _, owner = GITHUB.partition('://')[2].partition('/')
    return url.lower() in {f'{GITHUB}/{repo}'.lower(), f'git@{host}:{owner}/{repo}'.lower(), f'ssh://{host}/{owner}/{repo}'.lower()}


def followed(directory, name, owner=None, branch=None):
    """What a git checkout gets its updates from: ('release', 'v1.2.3') or ('branch', 'main')."""
    target = _target(directory, owner, branch)
    repo = RELEASE_REPOS.get(name, 'ats')
    if branch or os.environ.get('ATS_UPDATE_BRANCH') or target != 'main' or not official(git(directory, 'config', '--get', 'remote.origin.url', check=False, owner=owner), repo):
        return 'branch', target
    try:
        return 'release', latest_tag(repo)
    except NoRelease:
        # The first version is not out yet: main, as before. A checkout that has been on a version never goes back to following main.
        if git(directory, 'tag', '--list', 'v[0-9]*', owner=owner):
            raise UpdateError(f'GitHub lists no version of {repo}, although this server already had one. Nothing was changed; try again later') from None
        return 'branch', target


# The version before, to go back to, and a version that was taken back because it did not start. Kept beside the code they are about.
def _note(directory, leaf):
    directory = Path(directory)
    base = release_base(directory)
    if base is not None and not (directory / '.git').exists():
        return base / ('.' + leaf)
    folder = directory / '.git'
    return (folder if folder.is_dir() else Path(git(directory, 'rev-parse', '--absolute-git-dir'))) / ('ats-' + leaf)


def _read_note(directory, leaf):
    try:
        value = json.loads(_note(directory, leaf).read_text())
    except (OSError, ValueError, UpdateError):
        return None
    return value if isinstance(value, dict) else None


def _write_note(directory, leaf, value):
    path = _note(directory, leaf)
    fresh = path.with_name(path.name + '.new')
    fresh.write_text(json.dumps(value))
    os.chmod(fresh, 0o644)                                  # whatever umask the caller runs with: root acts on what it says
    os.replace(fresh, path)


def remember(directory, ref, name):
    """Write down what ran until now. A failure to do so never stops an update that worked."""
    try:
        _write_note(directory, 'previous', {'ref': ref, 'name': name, 'at': int(time.time())})
        _note(directory, 'undone').unlink(missing_ok=True)
    except (OSError, UpdateError):
        pass


def previous(directory):
    """{'ref', 'name'} of the version that ran before this one and is still here, or None."""
    value = _read_note(directory, 'previous')
    if not value or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,99}', str(value.get('ref'))):
        return None
    base = release_base(directory)
    if base is not None and not (Path(directory) / '.git').exists():
        here = (base / 'releases' / value['ref']).is_dir() and value['ref'] != Path(directory).name
    else:
        runs = git(directory, 'rev-parse', 'HEAD', check=False)
        here = bool(runs) and runs != value['ref'] and git_ok(directory, 'cat-file', '-e', value['ref'] + '^{commit}')
    return {'ref': value['ref'], 'name': str(value.get('name'))[:40]} if here else None


def undone(directory):
    """'v1.2.0' when that version was installed here, did not start, and was taken back by itself (watch()); else None."""
    value = _read_note(directory, 'undone')
    return str(value.get('name'))[:40] if value else None


def update_release(name, directory, tag=None):
    """Install the newest release of `name` beside the running one and switch to it. Raises UpdateError and changes nothing
    when anything fails before the switch."""
    import tempfile
    directory = Path(directory)
    base = release_base(directory)
    if base is None:
        raise UpdateError(f'{name}: {directory} is not an installed release')
    repo = RELEASE_REPOS[name]
    before = directory.name
    tag = tag or latest_tag(repo)
    if number(tag) <= number(before):                       # the newest one runs, or a newer one than GitHub names
        return {'changed': False, 'before': before, 'after': before, 'commits': [], 'release': True}
    target = base / 'releases' / tag
    if target.exists():                                     # it ran here before and someone went back: it was checked then
        return _switch(name, base, directory, target)
    asset = f'{repo}-{tag}.tar.gz'
    with tempfile.TemporaryDirectory(prefix='ats-update-') as tmp:
        _download(f'{GITHUB}/{repo}/releases/download/{tag}/{asset}', str(Path(tmp) / asset))
        _download(f'{GITHUB}/{repo}/releases/download/{tag}/SHA256SUMS', str(Path(tmp) / 'SHA256SUMS'))
        verify_release(tmp, asset, repo, tag)
        staging = base / 'releases' / f'.{tag}-{secrets.token_hex(4)}'
        try:
            staging.mkdir(mode=0o755)
            _unpack(str(Path(tmp) / asset), staging)
            check_code(name, staging)
            os.rename(staging, target)
        except (UpdateError, OSError, subprocess.SubprocessError) as exc:
            shutil.rmtree(staging, ignore_errors=True)
            raise UpdateError(f'{name}: {exc}; the running version was kept') from None
    done = _switch(name, base, directory, target)
    # Keep the newest few versions (the running one and the one before it always stay).
    versions = sorted((p for p in (base / 'releases').iterdir() if p.is_dir() and not p.name.startswith('.') and p not in (target, directory)),
                      key=lambda p: p.stat().st_mtime, reverse=True)
    for old in versions[KEEP_RELEASES - 2:]:
        shutil.rmtree(old, ignore_errors=True)
    return done


def _switch(name, base, directory, target):
    """Run another installed version: check it, point `current` at it, and remember the one that ran."""
    try:
        check_code(name, target)
    except (UpdateError, subprocess.SubprocessError) as exc:
        raise UpdateError(f'{name}: {exc}; the running version was kept') from None
    _point(base, target)
    remember(target, directory.name, directory.name)
    ats_status.forget()
    return {'changed': True, 'before': directory.name, 'after': target.name, 'commits': [], 'release': True}


def label(directory, commit='HEAD', owner=None):
    """What a commit is called: its version when it is one, else its short hash."""
    tags = [t for t in git(directory, 'tag', '--points-at', commit, owner=owner, check=False).split() if TAG.fullmatch(t)]
    return max(tags, key=number) if tags else git(directory, 'rev-parse', '--short=7', commit, owner=owner)


def _clean(name, directory, owner):
    if git(directory, 'rev-parse', '--is-inside-work-tree', check=False, owner=owner) != 'true':
        raise UpdateError(f'{name}: {directory} is not a git checkout')
    if git(directory, 'status', '--porcelain', '--untracked-files=no', owner=owner):
        raise UpdateError(f'{name}: the checkout has local changes; commit or discard them first')


def go_back(name, directory):
    """Run the version that ran before this one. What runs now is remembered in its place, so the same button undoes this."""
    directory = Path(directory)
    earlier = previous(directory)
    if not earlier:
        raise UpdateError(f'{name}: there is no earlier version on this server to go back to')
    base = release_base(directory)
    if base is not None and not (directory / '.git').exists():
        return _switch(name, base, directory, base / 'releases' / earlier['ref'])
    owner = checkout_owner(directory)
    _clean(name, directory, owner)
    before = git(directory, 'rev-parse', 'HEAD', owner=owner)
    was = label(directory, before, owner)
    _stand_on(directory, earlier['ref'], owner)
    try:
        check_code(name, directory, owner)
    except (UpdateError, subprocess.SubprocessError) as exc:
        _stand_on(directory, before, owner)
        raise UpdateError(f'{name}: {exc}; the running version was kept') from None
    remember(directory, before, was)
    ats_status.forget()
    return {'changed': True, 'before': was, 'after': earlier['name'], 'commits': []}


def _stand_on(directory, commit, owner):
    """Put a clean checkout on a commit: its branch moves along, a detached one stays detached."""
    if git(directory, 'rev-parse', '--abbrev-ref', 'HEAD', owner=owner) == 'HEAD':
        git(directory, 'checkout', '--quiet', '--detach', commit, owner=owner)
    else:
        git(directory, 'reset', '--quiet', '--hard', commit, owner=owner)


def _incoming(directory, kind, target, before, owner):
    """Fetch what to move to. Returns (commit, whether this checkout already holds it and maybe more)."""
    if kind == 'release':
        ref = f'refs/tags/{target}'
        if not git_ok(directory, 'rev-parse', '--verify', '--quiet', ref + '^{commit}', owner=owner):
            fetch(directory, f'{ref}:{ref}', owner)
        incoming = git(directory, 'rev-parse', ref + '^{commit}', owner=owner)
    else:
        fetch(directory, target, owner)
        incoming = git(directory, 'rev-parse', 'FETCH_HEAD', owner=owner)
    related = lambda a, b: git_ok(directory, 'merge-base', '--is-ancestor', a, b, owner=owner)
    if not related(before, incoming) and not related(incoming, before) and git(directory, 'rev-parse', '--is-shallow-repository', owner=owner) == 'true':
        git(directory, 'fetch', '--quiet', '--unshallow', 'origin', timeout=180, owner=owner)      # the installer's copy has one commit: which came first cannot be told
    return incoming, kind == 'release' and related(incoming, before)


def update_one(name, directory, branch=None):
    """Fast-forward one checkout to the newest version, or to its branch (followed()). Returns what changed; raises UpdateError and
    leaves the checkout as it was."""
    directory = Path(directory)
    if release_base(directory) is not None and not (directory / '.git').exists():
        return update_release(name, directory)
    owner = checkout_owner(directory)
    _clean(name, directory, owner)
    before = git(directory, 'rev-parse', 'HEAD', owner=owner)
    detached = git(directory, 'rev-parse', '--abbrev-ref', 'HEAD', owner=owner) == 'HEAD'
    kind, target = followed(directory, name, owner, branch)
    incoming, held = _incoming(directory, kind, target, before, owner)
    was = label(directory, before, owner)
    if incoming == before or held:
        # A server that followed main until the first version came out can be ahead of it: it stays where it is until a version has that too.
        return {'changed': False, 'before': was, 'after': was, 'commits': [], 'detached': detached, **({'ahead_of': target} if incoming != before else {})}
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
        _stand_on(directory, before, owner)
        raise UpdateError(f'{name}: {exc}; the previous version was restored') from None
    remember(directory, before, was)
    ats_status.forget()
    return {'changed': True, 'before': was, 'after': label(directory, incoming, owner), 'commits': commits, 'detached': detached}


RESTART_PATIENCE = 15 * 60


def schedule_restart(delay=1.5, undo=None):
    """Restart this daemon after the reply has been sent. With `undo` (undo_command()) systemd does it, which then also puts the version
    before back when the new one does not stay up. Without one, or where systemd does not run the daemon, it re-executes itself in place:
    the PID, environment and arguments stay the same."""
    def restart():
        time.sleep(delay)
        # Replacing the process ends whatever it is doing. A backup or a deployment holds its service's lock: let it finish.
        deadline = time.monotonic() + RESTART_PATIENCE
        while getattr(sys.modules.get('__main__'), '_INPROC_LOCKS', None) and time.monotonic() < deadline:
            time.sleep(1)
        unit = unit_of(os.getpid()) if undo else None
        if unit:
            try:
                schedule_units_restart([unit], delay=0, undo=undo)
                return
            except (UpdateError, OSError, subprocess.SubprocessError):
                pass                                           # no systemd to ask: in place, as below
        argv = list(getattr(sys, 'orig_argv', None) or [sys.executable, *sys.argv])
        os.execv(sys.executable, argv)
    threading.Thread(target=restart, daemon=True).start()


class NotUnderSystemd(UpdateError):
    pass


def schedule_units_restart_later(unit, undo=None):
    return schedule_units_restart([unit], undo=undo)


def undo_command(directory):
    """Shell commands that put the version before back and write down which one did not start. For watch(): by then the new code may not
    run at all, so nothing here needs Python."""
    directory = Path(directory)
    earlier = previous(directory)
    if not earlier:
        return None
    base, note = release_base(directory), _note(directory, 'undone')
    if base is not None and not (directory / '.git').exists():
        running, link = (base / 'current').resolve().name, str(base / '.current-undo')
        still = f'[ "$(readlink -f {shlex.quote(str(base / "current"))})" = {shlex.quote(str((base / "current").resolve()))} ]'
        steps = [['ln', '-sfn', str(base / 'releases' / earlier['ref']), link], ['mv', '-T', link, str(base / 'current')]]
    else:
        owner = checkout_owner(directory)
        running = label(directory, owner=owner)
        move = ['checkout', '--quiet', '--force', '--detach'] if git(directory, 'rev-parse', '--abbrev-ref', 'HEAD', owner=owner) == 'HEAD' else ['reset', '--quiet', '--hard']
        ask = shlex.join(['git', '-c', f'safe.directory={directory}', '-C', str(directory), 'rev-parse', 'HEAD'])
        still = f'[ "$({ask})" = {git(directory, "rev-parse", "HEAD", owner=owner)} ]'
        steps = [[*(['setpriv', f'--reuid={owner.pw_uid}', f'--regid={owner.pw_gid}', '--clear-groups', 'env', f'HOME={owner.pw_dir}'] if owner else []),
                  'git', '-c', 'core.hooksPath=/dev/null', '-c', f'safe.directory={directory}', '-C', str(directory), *move, earlier['ref']]]
    text = json.dumps({'name': running, 'at': int(time.time())})
    # Only while that version is still the one here: someone may have updated again, or gone back, in the meantime.
    return ' && '.join([still, *(shlex.join(step) for step in steps)]) + f' && printf %s {shlex.quote(text)} > {shlex.quote(str(note))}'


def _undo(directory, back):
    """For a restarter: how to take a new version back. Nothing when it was itself put back, or there is nothing before it."""
    try:
        command = None if back else undo_command(directory)
    except (UpdateError, OSError, subprocess.SubprocessError):
        command = None                                         # the update itself worked: restart into it all the same
    return {'undo': command} if command else {}


def update(targets='both', restart=True, dirs=None, restarter=None, back=False):
    """Update to the newest version, or with back=True put the version before back. ATS restarts when its code changed."""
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
                result[name] = go_back(name, dirs[name]) if back else update_one(name, dirs[name])
            except UpdateError as exc:
                # ATS may already be on its new commit: still restart into it below, so the files on disk and the running
                # daemon never differ (modules imported later would otherwise mix two versions), then report the failure.
                failure = exc
                break
        result['restart'] = bool(restart and result.get('ats', {}).get('changed'))
        if result['restart']:
            restarter() if restarter else schedule_restart(**_undo(dirs['ats'], back))
        if failure:
            done = ' ATS itself was updated and is restarting.' if result['restart'] else (' ATS itself was updated.' if result.get('ats', {}).get('changed') else '')
            raise UpdateError(str(failure) + done)
        return result
    finally:
        forget_access()
        LOCK.release()


def server_update(targets='both', dirs=None, restarter=schedule_units_restart_later, back=False):
    """update() from outside the daemon (`app.py --api ats.update.server`): the daemon's own unit is restarted by systemd. Also when
    nothing new arrived but the daemon still runs older code, which an update that was cut off before its restart leaves behind."""
    dirs = dirs or directories()
    unit = local_state(dirs['ats'])['unit']
    if not unit:
        raise NotUnderSystemd('The ATS daemon was not found running under systemd, so nothing was updated')
    result = update(targets, dirs=dirs, restarter=lambda: restarter(unit, **_undo(dirs['ats'], back)), back=back)
    if not result['restart'] and targets != 'companion' and local_state(dirs['ats'])['stale']:
        restarter(unit)
        result['restart'] = True
    return result


# ── the primary Local: the Monitor's Update button on its own row ───────────────────────────────────────────────────────
# A Global updates itself through the signed channel and re-executes in place. The Local's daemon is a systemd unit the
# Monitor reaches only through the root-only CLI (`app.py --api ats.update`), and the Monitor imports ATS's modules too,
# so after the pull both units are restarted by systemd a few seconds later, once the reply is back in the browser.
UNIT = re.compile(r'[A-Za-z0-9][A-Za-z0-9@_.:-]{0,127}\.service\Z')
RESTART_DELAY = 3
PROVE = 25                              # seconds a new version has to stay up before it is kept


def unit_of(pid):
    """The systemd service a process runs in, from its cgroup ('ats.service'), or None."""
    try:
        with open(f'/proc/{int(pid)}/cgroup') as handle:
            for line in handle:
                leaf = line.strip().rsplit('/', 1)[-1]
                if UNIT.match(leaf):
                    return leaf
    except (OSError, ValueError):
        pass
    return None


def daemon_pids(directory=None):
    """Processes running this checkout's daemon (`app.py --daemon` or `app.py server serve`), never a CLI call like this one."""
    script = str(Path(directory or Path(__file__).resolve().parent) / 'app.py')
    found = []
    for entry in os.listdir('/proc'):
        if not entry.isdigit() or int(entry) == os.getpid():
            continue
        try:
            with open(f'/proc/{entry}/cmdline', 'rb') as handle:
                argv = [part.decode(errors='replace') for part in handle.read().split(b'\0') if part]
        except OSError:
            continue
        if script in argv and ('--daemon' in argv or argv[-2:] == ['server', 'serve']):
            found.append(int(entry))
    return found


def _started(pid):
    try:
        return os.stat(f'/proc/{pid}').st_ctime
    except OSError:
        return None


def local_state(directory=None):
    """{'unit', 'stale'}: the daemon's unit, and whether code on disk is newer than the running daemon (pulled by hand
    or by an update whose restart never happened), so the Monitor can say "Restart needed"."""
    directory = Path(directory or Path(__file__).resolve().parent)
    pids = daemon_pids(directory)
    unit = next(filter(None, map(unit_of, pids)), None)
    started = min(filter(None, map(_started, pids)), default=None)
    newest = max((p.stat().st_mtime for p in directory.glob('*.py') if p.is_file()), default=0)
    return {'unit': unit, 'stale': bool(started and newest > started + 1)}


def schedule_units_restart(units, delay=RESTART_DELAY, undo=None):
    """Ask systemd to restart `units` in `delay` seconds, from a transient timer of its own, so the restart outlives the
    processes it restarts (this CLI call and the Monitor that asked). reset-failed first: rapid restarts must not leave a
    unit in start-limit-hit and down. With `undo` (undo_command()) the first unit is looked at again after a while: when it
    is not running, or had to be started more than once, those commands put the version before back and it is restarted."""
    units = list(dict.fromkeys(u for u in units if isinstance(u, str) and UNIT.match(u)))
    run = shutil.which('systemd-run', path=ENV['PATH'])
    ctl = shutil.which('systemctl', path=ENV['PATH'])
    if not units or not run or not ctl or not os.path.isdir('/run/systemd/system'):
        raise UpdateError('ATS was updated, but systemd could not be asked to restart it here; restart ATS and the Monitor by hand')
    script = f'{shlex.join([ctl, "reset-failed", *units])}; {shlex.join([ctl, "restart", *units])}'
    if undo:
        first = shlex.quote(units[0])
        script += (f'; sleep {PROVE}; if {ctl} is-active --quiet {first} && [ "$({ctl} show -p NRestarts --value {first})" = 0 ]; then exit 0; fi'
                   f'; echo "The new version did not stay up, so the one before it is put back"; {{ {undo}; }} && {script}')
    result = subprocess.run([run, f'--on-active={int(delay)}', '--timer-property=AccuracySec=500ms', f'--unit=ats-restart-{secrets.token_hex(4)}', '--collect', '--quiet',
                             '--description=ATS update: restart ATS and the Monitor', '/bin/sh', '-c', script],
                            capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    if result.returncode:
        raise UpdateError('ATS was updated, but its restart could not be scheduled: ' + ((result.stderr or '').strip().splitlines() or ['no details'])[-1][:200])
    return units


def monitor_checkout(units):
    """The git checkout the Monitor runs from, read from its own systemd unit; None when there is none to update."""
    ctl = shutil.which('systemctl', path=ENV['PATH'])
    for unit in units if ctl else ():
        try:
            shown = subprocess.run([ctl, 'show', '-p', 'WorkingDirectory', '--value', unit], capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            continue
        folder = Path(shown.stdout.strip().lstrip('-!') or '/')
        if folder.is_absolute() and all((folder / leaf).is_file() for leaf in ('app.py', 'manage_api.py', 'cluster_support.py')) and (folder / '.git').exists():
            return folder.resolve()
    return None


def update_monitor(directory):
    """Fast-forward the Monitor's own checkout like any other, with its Python packages when requirements.txt changed.
    Never raises: ATS itself is updated either way, and the Monitor keeps running what it had."""
    directory = Path(directory)
    owner = checkout_owner(directory)
    requirements, python = directory / 'requirements.txt', directory / 'venv' / 'bin' / 'python'
    try:
        old = requirements.read_bytes() if requirements.is_file() else b''
        before = git(directory, 'rev-parse', 'HEAD', owner=owner)
        done = update_one('companion', directory)
        if done['changed'] and python.is_file() and requirements.is_file() and requirements.read_bytes() != old:
            installed = subprocess.run([str(python), '-m', 'pip', 'install', '--quiet', '--disable-pip-version-check', '-r', str(requirements)], capture_output=True,
                                       text=True, timeout=240, stdin=subprocess.DEVNULL, cwd=str(directory), **as_owner(owner))
            if installed.returncode:
                _stand_on(directory, before, owner)
                raise UpdateError('its new Python packages could not be installed; the previous version was restored')
        return done
    except (UpdateError, OSError, subprocess.SubprocessError) as exc:
        return {'changed': False, 'error': str(exc).replace('companion: ', '')[:300] or type(exc).__name__}


def local_update(also_restart=(), dirs=None, restarter=schedule_units_restart, back=False):
    """Update the Local's ATS checkout and the Monitor's own (the first unit in `also_restart` that runs one); restart the
    daemon and those units when new code arrived or the daemon still runs older code than the files on disk. Returns what
    changed and what restarts."""
    if not LOCK.acquire(blocking=False):
        raise UpdateError('An update is already running')
    try:
        directory = (dirs or directories())['ats']
        result = {'ats': go_back('ats', directory) if back else update_one('ats', directory)}
        state = local_state(directory)
        extra = [u for u in (also_restart or []) if isinstance(u, str) and UNIT.match(u)]
        monitor = monitor_checkout(extra)
        if monitor and monitor != Path(directory).resolve() and not back:
            result['monitor'] = update_monitor(monitor)
        needed = result['ats']['changed'] or state['stale']
        if needed and not state['unit']:
            raise UpdateError('ATS was updated, but its daemon was not found running under systemd; restart it by hand')
        fresh = (result.get('monitor') or {}).get('changed')
        more = _undo(directory, back) if result['ats']['changed'] else {}
        result['restart'] = restarter([state['unit'], *extra] if needed else extra, **more) if needed or fresh else []
        return result
    finally:
        forget_access()
        LOCK.release()
