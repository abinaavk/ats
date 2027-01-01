"""Restart a Cloudflare tunnel without its sites missing a visit.

cloudflared reads its file only when it starts, so every new or removed site takes a restart. During a restart nothing connects the
tunnel, and visitors of every site on it get Cloudflare's error page. Cloudflare lets several cloudflared processes serve one tunnel, so
for the time of the restart a second one takes over:

    1. a second cloudflared starts with the new file and connects            both serve
    2. the normal unit is restarted and connects again                       the second one serves
    3. the second one is asked to finish what it has, and ends               the normal one serves

The second one is a transient systemd unit (<unit>-relief-<hex>) with the command, account and environment of the normal one. It ends by
itself after a few minutes should ATS be stopped halfway. When it cannot be started the file is checked: one cloudflared refuses is an
error before anything was touched, and otherwise the tunnel is restarted the plain way.

A request that is being answered when its cloudflared is asked to stop is finished, up to GRACE seconds. A connection that stays open
longer (a live chat, a big download) is cut then, and has to connect again.
"""
import json
import os
import re
import secrets
import shlex
import shutil
import subprocess
import time
import urllib.error
import urllib.request

PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
MARK = '-relief-'
CONNECTS = 30                           # seconds the second one gets to connect
FOLLOWS = 8                             # seconds to wait for the rest of its connections (cloudflared makes four, one after the other)
SETTLE = 2.0                            # seconds for Cloudflare to send visitors to a new connection before the old ones leave
GRACE = 30                              # what cloudflared gives open requests by default when it is asked to stop
LONGEST = 300                           # the second one ends by itself after this


def _run(argv, timeout=60):
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL, env={'PATH': PATH, 'LC_ALL': 'C'})


def tools():
    """(systemctl, systemd-run) of a host that systemd runs, or None: then a plain restart is all there is."""
    found = shutil.which('systemctl', path=PATH), shutil.which('systemd-run', path=PATH)
    return found if all(found) and os.path.isdir('/run/systemd/system') else None


def shown(unit, *names):
    """The unit's properties as systemd has them. Environment files can be listed more than once, so every value is a list."""
    out = {name: [] for name in names}
    result = _run(['systemctl', 'show', *(f'--property={n}' for n in names), unit], 15)
    for line in result.stdout.splitlines():
        name, mark, value = line.partition('=')
        if mark and name in out and value:
            out[name].append(value)
    return out


def command(exec_start):
    """The argv of a unit's ExecStart as `systemctl show` prints it, or None for anything that is not one cloudflared."""
    found = re.search(r'argv\[\]=(.*?) ; ignore_errors=', exec_start or '')
    try:
        argv = shlex.split(found.group(1)) if found else []
    except ValueError:
        return None
    return argv if argv and os.path.basename(argv[0]).startswith('cloudflared') and 'tunnel' in argv else None


def second(argv):
    """The same command for the second process: a metrics address of its own (two cannot share one) and no pid file."""
    kept, skip = [], False
    for word in argv[1:]:
        if skip:
            skip = False
        elif word in ('--metrics', '--pidfile'):
            skip = True
        elif not word.startswith(('--metrics=', '--pidfile=')):
            kept.append(word)
    return [argv[0], '--metrics', '127.0.0.1:0', *kept]


def _listening(pid):
    """Local TCP ports a process listens on: cloudflared's metrics server is its only one, on an address it picks itself."""
    inodes = set()
    try:
        for fd in os.listdir(f'/proc/{pid}/fd'):
            try:
                target = os.readlink(f'/proc/{pid}/fd/{fd}')
            except OSError:
                continue
            if target.startswith('socket:['):
                inodes.add(target[8:-1])
    except OSError:
        return []
    ports = []
    for table in ('tcp', 'tcp6'):
        try:
            with open(f'/proc/{pid}/net/{table}') as lines:
                for line in list(lines)[1:]:
                    words = line.split()
                    if words[3] == '0A' and words[9] in inodes:
                        ports.append(int(words[1].rpartition(':')[2], 16))
        except (OSError, IndexError, ValueError):
            continue
    return ports


def connections(unit):
    """How many connections to Cloudflare the unit's cloudflared has, asked at its own /ready; None when it cannot be asked."""
    pid = (shown(unit, 'MainPID')['MainPID'] or ['0'])[0]
    if not pid.isdigit() or pid == '0':
        return None
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for port in _listening(pid):
        try:
            try:
                reply = opener.open(f'http://127.0.0.1:{port}/ready', timeout=2)
            except urllib.error.HTTPError as error:            # 503 while it has none
                reply = error
            count = json.loads(reply.read(4096)).get('readyConnections')
            if isinstance(count, int):
                return count
        except (OSError, ValueError, AttributeError):
            continue
    return None


def wait_connected(unit, wanted, seconds):
    """Wait until the unit has `wanted` connections, or at least one when the time is up. True, False, or None when it cannot be asked."""
    deadline, count = time.monotonic() + seconds, None
    while True:
        count = connections(unit)
        if count is not None and count >= wanted:
            return True
        if time.monotonic() >= deadline:
            return None if count is None else count > 0
        time.sleep(0.25)


def _options(properties):
    """What the second unit takes over from the normal one, as systemd-run options."""
    options = []
    for name in ('User', 'Group', 'WorkingDirectory'):
        for value in properties[name]:
            if value not in ('', '[not set]'):
                options += ['-p', f'{name}={value}']
    for value in properties['Environment']:
        for item in shlex.split(value):
            options += [f'--setenv={item}']
    for value in properties['EnvironmentFiles']:               # "/etc/x (ignore_errors=yes)"
        path, _, rest = value.partition(' (ignore_errors=')
        options += ['-p', f"EnvironmentFile={'-' if rest.startswith('yes') else ''}{path}"]
    return options


def _refused(argv):
    """Why cloudflared refuses the file it is started with, or None when it takes it (or none is named)."""
    config = next((argv[i + 1] for i, word in enumerate(argv[:-1]) if word == '--config'), None) or next((w[9:] for w in argv if w.startswith('--config=')), None)
    if not config:
        return None
    try:
        result = _run([argv[0], 'tunnel', '--config', config, 'ingress', 'validate'], 30)
    except (OSError, subprocess.SubprocessError):
        return None
    if not result.returncode:
        return None
    lines = [x for x in (result.stderr or result.stdout or '').splitlines() if x.strip()]
    return lines[-1][:240] if lines else 'validation failed'


class Refused(RuntimeError):
    """cloudflared does not take the new file. The running tunnel was not touched."""


def relieve(unit, log=None):
    """Start the second cloudflared and wait until it serves. Returns its unit name, or None when there is none and the plain way is left."""
    say = log or (lambda *a: None)
    if not tools():
        return None
    found = shown(unit, 'ActiveState', 'ExecStart', 'User', 'Group', 'WorkingDirectory', 'Environment', 'EnvironmentFiles')
    argv = command(' '.join(found['ExecStart']))
    if found['ActiveState'] != ['active'] or not argv:
        return None                                            # nothing is served now, or it is not a cloudflared we can start twice
    had = connections(unit)
    name = f"{unit.removesuffix('.service')}{MARK}{secrets.token_hex(3)}"
    start = ['systemd-run', '--quiet', '--collect', f'--unit={name}', f'--description=Serves the tunnel of {unit} while that restarts',
             '-p', 'Type=notify', '-p', f'TimeoutStartSec={CONNECTS}', '-p', f'TimeoutStopSec={GRACE + 5}', '-p', f'RuntimeMaxSec={LONGEST}', *_options(found), '--', *second(argv)]
    try:
        result = _run(start, CONNECTS + 15)                    # Type=notify: back once it is connected
        error = ((result.stderr or '').strip()[-300:] or 'it did not connect') if result.returncode else ''
    except (OSError, subprocess.SubprocessError) as problem:
        error = type(problem).__name__
    if error:
        dismiss(name)
        why = _refused(argv)
        if why:
            raise Refused(f'cloudflared refuses the new configuration: {why}. The tunnel goes on with the one it had')
        say(f'{unit}: no second cloudflared for the restart ({error}), so its sites can miss a visit')
        return None
    wait_connected(name, min(had or 2, 4), FOLLOWS)
    time.sleep(SETTLE)
    return name


def dismiss(name):
    """Ask the second one to end. It finishes the requests it has, so nobody waits for it."""
    try:
        _run(['systemctl', 'stop', '--no-block', name], 15)
    except (OSError, subprocess.SubprocessError):
        pass


def patient(unit):
    """Let the restart wait until open requests are finished: many units stop cloudflared hard after 15 seconds. Returns how to undo it."""
    limit = (shown(unit, 'TimeoutStopUSec')['TimeoutStopUSec'] or [''])[0]
    seconds = {'1min 30s': 90, 'infinity': 10**6}.get(limit) or (int(limit[:-1]) if re.fullmatch(r'\d+s', limit) else 0 if limit else 90)
    if 'min' in limit or seconds > GRACE:
        return lambda: None
    folder = f"/run/systemd/system/{unit.removesuffix('.service')}.service.d"
    path = os.path.join(folder, '50-ats-restart.conf')
    try:
        os.makedirs(folder, exist_ok=True)
        with open(path, 'w') as out:
            out.write(f'[Service]\nTimeoutStopSec={GRACE + 5}s\n')
        _run(['systemctl', 'daemon-reload'])
    except (OSError, subprocess.SubprocessError):
        pass

    def undo():
        try:
            os.unlink(path)
            os.rmdir(folder)
        except OSError:
            pass
        try:
            _run(['systemctl', 'daemon-reload'])
        except (OSError, subprocess.SubprocessError):
            pass
    return undo


def restart(unit, plain, log=None):
    """plain() restarts the unit and raises when that fails; here it does so while a second cloudflared serves the tunnel."""
    name = relieve(unit, log)
    if not name:
        return plain()
    undo = patient(unit)
    try:
        plain()                                                # when this fails the second one goes on: it keeps the sites up while the old file is put back
        if wait_connected(unit, 1, CONNECTS) is not False:     # a unit that is not Type=notify is "started" before it is connected
            wait_connected(unit, 2, FOLLOWS)
            time.sleep(SETTLE)
            dismiss(f"{unit.removesuffix('.service')}{MARK}*")
    finally:
        undo()
