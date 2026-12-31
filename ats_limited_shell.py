"""A terminal for someone who may use one without getting the server: a shell as an ordinary user that sees almost nothing of it.

The Monitor's administrator chooses, account by account and server by server, who may open a terminal. An administrator gets the
ordinary one (ats_terminal.py). Everyone else gets this one:

  * a system user of its own for each account, made when the administrator turns it on, with no password, no login shell, no other group and
    no sudo. ats-shell-<name>-<six letters>; its folder is /var/lib/ats-shell/<user>.
  * inside a systemd sandbox whose file system starts EMPTY. Only the programs in /usr, a few harmless files of /etc and the user's
    own folder are put into it. The services, their environment files and databases, ATS, other people's folders, the Docker and
    database sockets are not merely unreadable there, they are not there. So it does not depend on the permissions of any file.
  * it reaches the internet, but not this server's own ports, other machines on its network, or a cloud provider's metadata address:
    a database or an app that trusts "localhost" stays out of reach. Names are looked up with public DNS servers.
  * no privileges can be gained (NoNewPrivileges, no capabilities), and memory, processes and time are limited.

Before the prompt appears, the sandbox itself checks that all this is true (CHECK below). If any of it is not, or this server cannot
make such a sandbox, the terminal says so and ends. There is no other way in and nothing falls back to a wider shell.

Turning it off ends the open shells at once. The user and its folder stay, so nothing someone made is lost; `userdel <user>` and
removing the folder take them away for good.

State: the registry's kv entry "limited_shells": {account id: {"user", "name", "on"}}.
"""
import hashlib
import ipaddress
import json
import os
import pwd
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import threading

KV = 'limited_shells'
HOMES = '/var/lib/ats-shell'
PREFIX = 'ats-shell-'
ACCOUNT = re.compile(r'[A-Za-z0-9]{1,32}')
USER = re.compile(r'ats-shell-[a-z0-9]{1,12}-[0-9a-f]{6}')
PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
OLDEST_SYSTEMD = 247                  # the first with ProtectProc
HOURS = 12
MEMORY = '1G'
TASKS = 256
DNS = ('1.1.1.1', '8.8.8.8', '2606:4700:4700::1111')

# All of the server that is in the sandbox. A line that starts with - may be missing.
PROGRAMS = ('/usr', '-/bin', '-/sbin', '-/lib', '-/lib32', '-/lib64', '-/libx32')
FILES = ('passwd', 'group', 'nsswitch.conf', 'host.conf', 'hosts', 'services', 'protocols', 'os-release', 'debian_version', 'localtime', 'timezone', 'locale.alias',
         'locale.conf', 'default/locale', 'ld.so.cache', 'ld.so.conf', 'ld.so.conf.d', 'ssl/certs', 'ssl/openssl.cnf', 'ca-certificates', 'pki/tls/certs', 'pki/ca-trust/extracted', 'alternatives', 'profile', 'profile.d',
         'bash.bashrc', 'bashrc', 'bash_completion', 'bash_completion.d', 'inputrc', 'terminfo', 'mime.types', 'magic', 'python3')
# Never this machine or its neighbours. Its own public addresses are added when a shell opens.
# Written as addresses: systemd takes its words for them ("localhost") only when they stand alone.
CLOSED = ('127.0.0.0/8', '::1/128', '169.254.0.0/16', 'fe80::/64', '224.0.0.0/4', 'ff00::/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '0.0.0.0/8', 'fc00::/7', '::/128', '::ffff:0:0/96')
HIDDEN_IN_USR = ('/usr/local/etc',)

# Runs inside, as the user, before the shell. $1: user id, $2: "address:port" that must not answer, the rest: what must not be readable.
CHECK = r'''
no() { printf '\r\nThis server cannot make a safe terminal (%s), so none was opened. Ask an administrator to look at it.\r\n' "$1"; exit 97; }
[ "$(id -u)" = "$1" ] && [ "$1" != 0 ] || no "wrong user"
[ "$(id -G)" = "$(id -g)" ] || no "extra groups"
grep -q '^NoNewPrivs:[[:space:]]*1$' /proc/self/status || no "privileges are not locked"
grep -q '^CapBnd:[[:space:]]*0*$' /proc/self/status || no "capabilities"
shift
IFS=, read -r -a open <<< "$1"; shift
for a in "${open[@]}"; do
  if timeout 2 bash -c 'exec 3<>"/dev/tcp/${0%:*}/${0##*:}"' "$a" 2>/dev/null; then no "it reaches this server's own ports"; fi
done
for p in "$@"; do
  if [ -r "$p" ] || [ -x "$p" ]; then no "it can see files it should not"; fi
done
touch "$HOME/.ats-check" 2>/dev/null && rm -f "$HOME/.ats-check" || no "no folder of its own"
[ -e "$HOME/.hushlogin" ] || { printf 'A limited terminal in your own folder. The services on this server are not visible here; manage them in the Monitor.\r\n'; : > "$HOME/.hushlogin"; }
exec bash --login
'''


class ShellError(ValueError):
    """A reason written here and safe to show."""


def _run(argv, timeout=20):
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL, env={'PATH': PATH, 'LANG': 'C.UTF-8'})


def _systemd_version():
    try:
        return int(re.search(r'\d+', _run(['systemctl', '--version']).stdout).group())
    except (OSError, AttributeError, subprocess.SubprocessError):
        return 0


def problem():
    """Why this server cannot make a limited terminal, or ''."""
    if os.environ.get('ATS_TERMINAL', '').lower() in ('off', '0', 'false', 'no'):
        return 'Terminals are turned off on this server (ATS_TERMINAL=off)'
    if os.geteuid() != 0:
        return 'ATS does not run as root here, so it cannot make a user for it'
    if not os.path.isdir('/run/systemd/system') or not shutil.which('systemd-run', path=PATH):
        return 'This server does not run systemd'
    if _systemd_version() < OLDEST_SYSTEMD:
        return f'Its systemd is older than version {OLDEST_SYSTEMD}'
    if not os.path.exists('/sys/fs/cgroup/cgroup.controllers'):
        return 'It uses the old control groups (v1), which cannot keep the terminal away from the server\'s own ports'
    if not shutil.which('useradd', path=PATH):
        return 'It has no useradd'
    if not os.path.exists('/bin/bash'):
        return 'It has no bash'
    return ''


# ── who has one ─────────────────────────────────────────────────────────────
def _all(store):
    value = store.kv_get(KV)
    return value if isinstance(value, dict) else {}


def _account(value):
    if not isinstance(value, dict) or not ACCOUNT.fullmatch(str(value.get('id') or '')):
        raise ShellError('The account is missing')
    return str(value['id']), re.sub(r'[\x00-\x1f\x7f]', '', str(value.get('name') or value['id']))[:80]


def user_name(ident, name):
    """The user for an account. The six letters keep two accounts apart whose names look alike."""
    plain = re.sub(r'[^a-z0-9]', '', name.lower())[:12] or 'user'
    return PREFIX + plain + '-' + hashlib.sha256(ident.encode()).hexdigest()[:6]


def listing(store):
    reason = problem()
    return {'available': not reason, 'reason': reason, 'accounts': [dict(v, id=k) for k, v in _all(store).items()]}


def _ordinary(user):
    """The user's entry, checked to still be the powerless one ATS made."""
    try:
        entry = pwd.getpwnam(user)
    except KeyError:
        raise ShellError(f'The user {user} is gone from this server. An administrator can turn the terminal off and on again.') from None
    if entry.pw_uid == 0 or set(os.getgrouplist(user, entry.pw_gid)) != {entry.pw_gid}:
        raise ShellError(f'The user {user} was given more than ATS gave it, so its terminal stays closed.')
    return entry


def allow(store, account):
    """The administrator turned it on for this account: make its user (once) and remember it. Returns what was made."""
    ident, name = _account(account)
    reason = problem()
    if reason:
        raise ShellError(reason)
    saved = _all(store)
    user = (saved.get(ident) or {}).get('user') or user_name(ident, name)
    made = False
    try:
        pwd.getpwnam(user)
        if ident not in saved:
            raise ShellError(f'This server already has a user {user} that ATS did not make')
    except KeyError:
        result = _run(['useradd', '--system', '--user-group', '--no-create-home', '--home-dir', os.path.join(HOMES, user), '--shell', '/usr/sbin/nologin',
                       '--comment', 'ATS limited terminal', user])
        if result.returncode:
            raise ShellError('The user could not be made: ' + (result.stderr.strip().splitlines() or ['useradd failed'])[-1][:200]) from None
        made = True
    entry = _ordinary(user)
    home = os.path.join(HOMES, user)
    os.makedirs(HOMES, mode=0o711, exist_ok=True)
    os.chmod(HOMES, 0o711)
    if not os.path.isdir(home) or os.path.islink(home):
        os.mkdir(home, 0o700)
    os.chown(home, entry.pw_uid, entry.pw_gid)
    os.chmod(home, 0o700)
    saved[ident] = {'user': user, 'name': name, 'on': True}
    store.kv_set(KV, saved)
    return {'user': user, 'home': home, 'made': made}


def forbid(store, ident):
    """Turned off: end its shells now. The user and the folder stay."""
    saved = _all(store)
    if ident not in saved:
        return {'off': True, 'user': None}
    saved[ident] = dict(saved[ident], on=False)
    store.kv_set(KV, saved)
    _run(['systemctl', 'stop', f"{saved[ident]['user']}-*.service"])
    return {'off': True, 'user': saved[ident]['user']}


# ── opening one ─────────────────────────────────────────────────────────────
def _own_addresses():
    """This server's addresses, the public ones too: a connection to them never leaves the machine."""
    try:
        found = [a.get('local') for link in json.loads(_run(['ip', '-j', 'addr']).stdout or '[]') for a in link.get('addr_info') or []]
        return sorted({str(ipaddress.ip_address(a)) for a in found if a})
    except (OSError, ValueError, subprocess.SubprocessError):
        raise ShellError('This server\'s own addresses could not be read') from None


def private_paths(store=None):
    """What the check inside must not be able to read: all that would hurt if the sandbox were not what it should be."""
    found = ['/etc/ats', '/etc/shadow', '/etc/sudoers', '/etc/cloudflared', '/etc/systemd/system', '/root', '/run/docker.sock', '/var/run/docker.sock', '/run/ats-ai', '/run/ats-postgres',
             '/run/postgresql', '/run/systemd/private', '/run/dbus/system_bus_socket', '/var/lib/docker', '/var/lib/postgresql', '/var/log', os.path.dirname(os.path.abspath(__file__))]
    if store is not None:
        found.append(os.path.abspath(store.path))
    try:
        import ats_server_cli
        settings = ats_server_cli.ats_settings()
        found += [settings.get('default_storage'), ats_server_cli.ats_home_of(settings)]
        db = sqlite3.connect(f'file:{ats_server_cli.ats_database()}?mode=ro', uri=True, timeout=2)
        try:
            found += [row[0] for row in db.execute('SELECT storage_path FROM services')]
        finally:
            db.close()
    except (ImportError, OSError, ValueError, sqlite3.Error, KeyError, TypeError, AttributeError):
        pass
    return sorted({p for p in found if isinstance(p, str) and p.startswith('/') and p != '/'})


def _resolver():
    path = os.path.join(HOMES, 'resolv.conf')
    text = ''.join(f'nameserver {a}\n' for a in DNS)
    try:
        with open(path) as f:
            if f.read() == text:
                return path
    except OSError:
        pass
    fresh = f'{path}.{secrets.token_hex(4)}'
    with open(fresh, 'w') as f:
        f.write(text)
    os.chmod(fresh, 0o644)
    os.replace(fresh, path)
    return path


def properties(user, inside, hidden, own):
    """The sandbox, as systemd-run's -p options."""
    quoted = lambda p: '"' + p.replace('\\', '\\\\').replace('"', '\\"').replace('%', '%%').replace(':', '\\:') + '"'
    # Folders of the services or ATS could be inside /usr, which is shown: those are closed there.
    shut = [p for p in {os.path.realpath(p) for p in hidden} | set(HIDDEN_IN_USR) if p.startswith('/usr/') or p.startswith(('/bin/', '/lib'))]
    out = ['TemporaryFileSystem=/:ro', 'TemporaryFileSystem=/dev/shm:rw,nosuid,nodev,mode=1777', 'InaccessiblePaths=-/dev/mqueue']
    out += [f'BindReadOnlyPaths={p}' for p in PROGRAMS]
    out += [f'BindReadOnlyPaths=-/etc/{f}' for f in FILES]
    out += [f'BindReadOnlyPaths={_resolver()}:/etc/resolv.conf', f'BindPaths={os.path.join(HOMES, user)}:{inside}']
    out += [f'InaccessiblePaths=-{quoted(p)}' for p in sorted(shut)]
    out += ['PrivateTmp=yes', 'PrivateDevices=yes', 'ProtectProc=invisible', 'ProtectKernelTunables=yes', 'ProtectKernelModules=yes', 'ProtectKernelLogs=yes', 'ProtectControlGroups=yes',
            'ProtectClock=yes', 'ProtectHostname=yes', 'NoNewPrivileges=yes', 'CapabilityBoundingSet=', 'AmbientCapabilities=', 'RestrictSUIDSGID=yes', 'RestrictNamespaces=yes',
            'RestrictRealtime=yes', 'LockPersonality=yes', 'SystemCallArchitectures=native', 'RestrictAddressFamilies=AF_INET AF_INET6', 'KeyringMode=private', 'RemoveIPC=yes', 'UMask=0077']
    out += ['IPAddressDeny=' + ' '.join(CLOSED + tuple(own))]
    out += [f'MemoryMax={MEMORY}', 'MemorySwapMax=0', f'TasksMax={TASKS}', 'CPUWeight=20', 'IOWeight=20', f'RuntimeMaxSec={HOURS}h', 'TimeoutStopSec=5', 'SendSIGHUP=yes', 'KillMode=control-group', 'OOMPolicy=kill']
    return out


def _tripwire(own):
    """A port on this server for the check inside to fail to reach. Closed again after half a minute."""
    sockets, places = [], []
    for address in ['127.0.0.1'] + [a for a in own if ':' not in a and not a.startswith('127.')][:3]:
        s = socket.socket()
        try:
            s.bind((address, 0))
            s.listen(4)
        except OSError:
            s.close()
            continue
        sockets.append(s)
        places.append('%s:%d' % s.getsockname())
    if not places:
        raise ShellError('The check of the sandbox could not be prepared')
    timer = threading.Timer(30, lambda: [s.close() for s in sockets])
    timer.daemon = True
    timer.start()
    return places


def command(store, account):
    """(argv, environment, unit, user) that opens the shell of this account. Run it as root on a terminal of its own."""
    ident, _ = _account(account)
    reason = problem()
    if reason:
        raise ShellError('No limited terminal can be opened on this server. ' + reason)
    saved = _all(store).get(ident)
    if not saved or not saved.get('on') or not USER.fullmatch(str(saved.get('user'))):
        raise ShellError('This account has no terminal on this server. An administrator can turn it on under Settings, People.')
    user = saved['user']
    entry = _ordinary(user)
    own, hidden = _own_addresses(), private_paths(store)
    inside, unit = '/home/' + user[len(PREFIX):], f'{user}-{secrets.token_hex(4)}'
    env = {'HOME': inside, 'USER': user, 'LOGNAME': user, 'SHELL': '/bin/bash', 'TERM': 'xterm-256color', 'COLORTERM': 'truecolor', 'PATH': PATH, 'LANG': 'C.UTF-8'}
    argv = ['systemd-run', '--quiet', '--pty', '--collect', f'--unit={unit}', '--description=ATS limited terminal', f'--uid={entry.pw_uid}', f'--gid={entry.pw_gid}', f'--working-directory={inside}']
    argv += [f'--setenv={k}={v}' for k, v in env.items()]
    for p in properties(user, inside, hidden, own):
        argv += ['-p', p]
    # systemd replaces ${NAME} in a command itself; "$$" is how it is told to leave a dollar sign alone.
    argv += ['--'] + [a.replace('$', '$$') for a in ['/bin/bash', '-c', CHECK, 'ats-check', str(entry.pw_uid), ','.join(_tripwire(own))] + hidden]
    return argv, {'PATH': PATH, 'TERM': 'xterm-256color', 'LANG': 'C.UTF-8', 'SYSTEMD_TINT_BACKGROUND': '0', 'SYSTEMD_ADJUST_TERMINAL_TITLE': '0'}, unit, user


def stop(unit):
    """End a shell with everything it started, also what was sent to the background."""
    if re.fullmatch(USER.pattern + r'-[0-9a-f]{8}', str(unit)):
        _run(['systemctl', 'stop', unit + '.service'])


def running(user):
    """How many shells of this user are open."""
    shown = _run(['systemctl', 'list-units', '--plain', '--no-legend', '--state=active,activating', f'{user}-*.service']).stdout
    return len(shown.splitlines())
