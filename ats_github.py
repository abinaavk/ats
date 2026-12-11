"""github.com access through the GitHub CLI (gh) instead of tokens inside repository URLs.

The operator logs the service user in once on each server:   sudo -u <service user> -H gh auth login   (choose HTTPS).
From then on every git command ATS runs as that user is given gh as its credential helper for https://github.com only, so:
  * repository URLs are plain https://github.com/owner/name(.git): no token in the ATS database, .git/config, process
    arguments or logs;
  * a URL that still carries a token is converted on the next update, but only after a fetch through gh has succeeded,
    so a service never loses access because gh is not ready;
  * when gh is missing or not logged in nothing changes: URLs with tokens keep working exactly as before.

ATS_GITHUB_CLI=off disables all of this (the test suites set it so the host's own gh login cannot change their results).
"""
import os
import re
import shutil
import subprocess
import threading
import time

HOST = 'github.com'
CACHE_SECONDS = 60
_TOKEN_URL = re.compile(r'^https://[^/@\s]+@(github\.com/.+)$', re.I)
_GITHUB_HTTPS = re.compile(r'^https://(?:[^/@\s]+@)?github\.com/', re.I)
_AUTH_FAILURE = re.compile(r'could not read Username|Authentication failed|terminal prompts disabled|Repository not found|'
                           r'Invalid username or password|returned error: 40[13]', re.I)
_ACCOUNT = re.compile(r'(?:account|as)\s+([A-Za-z0-9-]{1,39})\b')

_cache = {}
_lock = threading.Lock()


def enabled():
    return (os.environ.get('ATS_GITHUB_CLI') or '').strip().lower() not in ('0', 'off', 'false', 'no')


def is_github(url):
    return bool(_GITHUB_HTTPS.match(url or ''))


def has_token(url):
    return bool(_TOKEN_URL.match(url or ''))


def plain(url):
    """https://TOKEN@github.com/o/r.git -> https://github.com/o/r.git; anything else is returned unchanged."""
    found = _TOKEN_URL.match(url or '')
    return 'https://' + found.group(1) if found else url


def status(service_user, *, refresh=False):
    """{'installed', 'logged_in', 'account', 'reason', 'path'} for gh as `service_user`; cached for a minute."""
    key = str(service_user)
    now = time.monotonic()
    with _lock:
        hit = _cache.get(key)
        if hit and not refresh and now - hit[0] < CACHE_SECONDS:
            return dict(hit[1])
    path = shutil.which('gh')
    if not enabled():
        result = {'installed': bool(path), 'logged_in': False, 'account': '', 'path': path or '', 'reason': 'turned off by ATS_GITHUB_CLI'}
    elif not path:
        result = {'installed': False, 'logged_in': False, 'account': '', 'path': '', 'reason': 'the GitHub CLI (gh) is not installed'}
    else:
        argv = [path, 'auth', 'status', '--hostname', HOST]
        if os.geteuid() == 0 and str(service_user) not in ('root', '0'):
            argv = ['sudo', '-u', str(service_user), '-H'] + argv
        try:
            run = subprocess.run(argv, capture_output=True, text=True, timeout=15, stdin=subprocess.DEVNULL,
                                 env=dict(os.environ, GH_PROMPT_DISABLED='1', GH_NO_UPDATE_NOTIFIER='1'))
            text = (run.stdout or '') + (run.stderr or '')
            ok = run.returncode == 0
            account = (_ACCOUNT.search(text).group(1) if ok and _ACCOUNT.search(text) else '')
            result = {'installed': True, 'logged_in': ok, 'account': account, 'path': path,
                      'reason': '' if ok else f'{service_user} is not logged in to GitHub with gh'}
        except (OSError, subprocess.TimeoutExpired) as exc:
            result = {'installed': True, 'logged_in': False, 'account': '', 'path': path, 'reason': f'gh auth status failed: {exc}'}
    with _lock:
        _cache[key] = (now, result)
    return dict(result)


def ready(service_user):
    return status(service_user)['logged_in']


def helper_args(service_user):
    """git -c options that make gh the credential helper for https://github.com (empty when gh is not ready).
    The empty value first clears any helper configured elsewhere for that host, as `gh auth setup-git` does."""
    state = status(service_user)
    if not state['logged_in']:
        return []
    return ['-c', f'credential.https://{HOST}.helper=', '-c', f'credential.https://{HOST}.helper=!{state["path"]} auth git-credential']


def wrap(cmd, service_user):
    """Give a `git ...` command gh as its github.com credential helper; any other command is returned unchanged."""
    if not cmd or os.path.basename(str(cmd[0])) != 'git':
        return list(cmd)
    extra = helper_args(service_user)
    return [cmd[0], *extra, *cmd[1:]] if extra else list(cmd)


_reads = {}


def can_read(url, service_user):
    """Whether git, with gh as its helper and as `service_user`, can read `url` (a quick ls-remote; cached a minute)."""
    key = (str(service_user), url)
    hit = _reads.get(key)
    if hit and time.monotonic() - hit[0] < CACHE_SECONDS:
        return hit[1]
    argv = wrap(['git', 'ls-remote', '--exit-code', '--', url, 'HEAD'], service_user)
    if os.geteuid() == 0 and str(service_user) not in ('root', '0'):
        argv = ['sudo', '-u', str(service_user), '-H'] + argv
    try:
        ok = subprocess.run(argv, capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL,
                            env=dict(os.environ, GIT_TERMINAL_PROMPT='0')).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        ok = False
    _reads[key] = (time.monotonic(), ok)
    return ok


def preferred(url, service_user):
    """The URL to store for a new or edited service: without its token once gh can read that repository. A token that
    reaches something gh's account cannot (another organisation, say) is kept, so it keeps working."""
    if not has_token(url) or not ready(service_user):
        return url
    clean = plain(url)
    return clean if can_read(clean, service_user) else url


def hint(output, url, service_user):
    """One sentence to append to a failed clone/pull of a github.com repository that looks like an authentication problem."""
    if not is_github(url) or has_token(url) or not _AUTH_FAILURE.search(output or ''):
        return ''
    state = status(service_user)
    if not state['installed']:
        return (f' If the repository is private, install the GitHub CLI (gh) and log {service_user} in once: '
                f'sudo -u {service_user} -H gh auth login (choose HTTPS).')
    if not state['logged_in']:
        return f' If the repository is private, log {service_user} in to GitHub once: sudo -u {service_user} -H gh auth login (choose HTTPS).'
    who = f' ({state["account"]})' if state['account'] else ''
    return f' gh is logged in as {service_user}{who}, but that GitHub account cannot read this repository.'
