"""A program that is ready before it is needed, for what the pages read.

Almost every figure in the Monitor comes from ATS's own command line, and on a paired server from remote_host.py first. Each is a Python
program that loads some hundred modules and then works for a few milliseconds; on a Raspberry Pi the loading alone takes a second or two.
So one of each kind stays loaded. It answers every question in a copy of itself (fork), which is gone afterwards like the program it stands
in for: nothing is remembered from one question to the next.

  * only questions that change nothing come here (GET); everything else starts its own program, as ever;
  * it is a shortcut and never a requirement: no answer, for whatever reason, means None, and the caller starts the program itself;
  * it ends when a file of ATS, of the Monitor or of their settings changed, so that it never runs old code, and after IDLE seconds
    without a question, so that it holds no memory nobody uses;
  * only the account that started it can open its socket, and both ends check who the other one is.

    python3 warm.py ats /path/to/ats/app.py NAME            (started by ready(), never by hand)
    python3 warm.py adapter /path/to/remote_host.py NAME
"""
import contextlib
import hashlib
import json
import os
import re
import signal
import socket
import stat
import struct
import sys
import tempfile
import time

IDLE = 15 * 60
AT_ONCE = 8                     # more questions at the same time than this start their own programs
LONGEST = 150                   # seconds a copy may live; the callers give up earlier
LIMIT = 1024 * 1024             # a question
HELLO = 2                       # seconds until it has to say that it took the question
HERE = os.path.dirname(os.path.abspath(__file__))


class TooSlow(Exception):
    pass


def off():
    return os.environ.get('ATS_MONITOR_WARM') == '0' or not hasattr(os, 'fork') or not hasattr(socket, 'SO_PEERCRED')


def _parts(command):
    """(True when it goes through sudo, [python, script]) of the command that is stood in for, or (False, None) for any other kind."""
    through = command[:2] == ['sudo', '-n']
    rest = list(command[2:] if through else command)
    return through, rest if len(rest) == 2 and rest[1].endswith('.py') and os.path.isabs(rest[1]) else None


def _folder(through):
    """Where the socket is: a folder of this account alone, or root's own when the program runs as root through sudo. None when someone
    else made one of that name."""
    path, owner = ('/run/ats-ready', 0) if through else (os.path.join(tempfile.gettempdir(), f'ats-ready-{os.geteuid()}'), os.geteuid())
    if os.geteuid() == owner:
        with contextlib.suppress(FileExistsError):
            os.mkdir(path, 0o755 if through else 0o700)
    seen = os.lstat(path)
    return path if stat.S_ISDIR(seen.st_mode) and seen.st_uid == owner and not seen.st_mode & 0o022 else None


def _name(kind, command):
    """One for each program AND what decides how it behaves, so that an answer never comes from one with other settings."""
    about = sorted(f'{k}={v}' for k, v in os.environ.items() if k.startswith(('ATS_', 'MONITOR_', 'PYTHON')) or k in ('PATH', 'HOME', 'TZ', 'LANG', 'LC_ALL'))
    return kind + ('-root-' if command[0] == 'sudo' else '-') + hashlib.sha256('\0'.join([*command, str(os.geteuid()), os.getcwd(), *about]).encode()).hexdigest()[:24]


def _account(line):
    """The account at the other end."""
    return struct.unpack('3i', line.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i')))[1]


def ask(kind, command, question, timeout):
    """The answer (bytes) of the program that is ready, or None. TimeoutError when it took the question and did not finish it in time."""
    through, program = _parts(command)
    if off() or not program:
        return None
    try:
        folder = _folder(through)
        if not folder:
            return None
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as line:
            line.settimeout(HELLO)
            line.connect(os.path.join(folder, _name(kind, command)))
            if _account(line) != (0 if through else os.geteuid()):
                return None
            line.sendall(json.dumps(question).encode())
            line.shutdown(socket.SHUT_WR)
            if line.recv(1) != b'\1':                              # nobody took it: it is busy, or ends right now
                return None
            line.settimeout(timeout)
            parts = []
            while True:
                try:
                    part = line.recv(65536)
                except TimeoutError:
                    raise TooSlow from None
                if not part:
                    break
                parts.append(part)
        said = b''.join(parts)
        return said[:-1] if said.endswith(b'\0') else None         # without its last byte it was cut off
    except TooSlow:
        raise TimeoutError from None
    except (OSError, ValueError):
        return None


_started = {}


def ready(kind, command):
    """Have one ready for the next question. Returns at once; only one of them stays when several are started, and one that does not start
    (sudo may allow ATS alone) is not tried again for ten minutes."""
    through, program = _parts(command)
    if off() or not program or time.monotonic() - _started.get((kind, *command), -1e9) < 600 and not _gone(kind, command, through):
        return
    import subprocess
    with contextlib.suppress(OSError, ValueError):
        name = _name(kind, command)
        _started[(kind, *command)] = time.monotonic()
        subprocess.Popen([*command[:-1], os.path.join(HERE, 'warm.py'), kind, program[1], name], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True)


def _gone(kind, command, through):
    """True when one did start, and ended since as it should (a file changed, or nobody asked for long): it leaves its lock file behind."""
    try:
        folder = _folder(through)
        return bool(folder) and os.path.exists(os.path.join(folder, _name(kind, command) + '.ended'))
    except OSError:
        return False


# ── the program itself ──────────────────────────────────────────────────────
def _changed(script):
    """A mark of every file whose change means: load again."""
    marks = []
    folders = {HERE, os.path.dirname(os.path.abspath(script)), os.environ.get('ATS_MODULE_DIR') or HERE}
    for folder in sorted(folders):
        with contextlib.suppress(OSError):
            with os.scandir(folder) as entries:
                marks += sorted((e.path, e.stat().st_mtime_ns, e.stat().st_size) for e in entries if e.name.endswith('.py'))
    for path in (os.environ.get('ATS_CONFIG_FILE') or '/etc/ats/config.yml', '/etc/localtime', '/etc/resolv.conf'):
        with contextlib.suppress(OSError):
            seen = os.stat(path)
            marks.append((path, seen.st_mtime_ns, seen.st_size))
    return marks


def _ats(script):
    """ATS's command line. Its own modules are not loaded ahead: they look at their settings while they load. What they all need is."""
    import importlib
    sys.path[0] = os.path.dirname(script)
    for name in ('argparse', 'asyncio', 'base64', 'calendar', 'concurrent.futures', 'contextlib', 'csv', 'datetime', 'email.utils', 'fcntl', 'fnmatch', 'getpass', 'glob', 'grp',
                 'gzip', 'hashlib', 'hmac', 'html', 'http.client', 'http.server', 'importlib.util', 'ipaddress', 'logging.handlers', 'multiprocessing', 'pathlib', 'platform', 'pwd',
                 'queue', 'random', 'secrets', 'shlex', 'shutil', 'sqlite3', 'ssl', 'statistics', 'subprocess', 'tarfile', 'textwrap', 'threading', 'unicodedata', 'urllib.request',
                 'uuid', 'xml.etree.ElementTree', 'zipfile', 'zoneinfo', 'yaml', 'psutil', 'prometheus_client', 'requests'):
        with contextlib.suppress(Exception):
            importlib.import_module(name)

    def answer(question):
        import io
        out, sys.stdin = io.StringIO(), io.StringIO(question['input'])
        sys.argv = [script, '--api', question['op']]
        sys.stdout = out
        from ats_headless import main
        code = main(script)
        return json.dumps({'code': code, 'out': out.getvalue()}).encode()
    return answer


def _adapter(script):
    os.environ['ATS_MONITOR_HEADLESS'] = '1'
    sys.path[0] = os.path.dirname(script)
    sys.argv = [script]
    import remote_host
    import app          # noqa: F401  (what takes the time)
    return lambda question: json.dumps(remote_host.dispatch(question)).encode()


def serve(kind, script, name):
    import atexit
    import fcntl
    through = name.startswith(kind + '-root-')
    if through and not (os.geteuid() == 0 and os.environ.get('SUDO_UID', '').isdigit()):
        return
    client = int(os.environ['SUDO_UID']) if through else os.geteuid()
    folder = _folder(through)
    if kind == 'ats' and not os.path.isfile(os.path.join(os.path.dirname(script), 'ats_headless.py')):
        return                                                      # some other command line
    if not folder or not re.fullmatch(kind + '-(root-)?[0-9a-f]{24}', name):
        return
    if os.fork():                                                   # its starter (and sudo) need not stay
        os._exit(0)
    os.setsid()
    alone = open(os.path.join(folder, name + '.lock'), 'w')
    try:
        fcntl.flock(alone, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return                                                      # one is there, or on its way
    ended = os.path.join(folder, name + '.ended')
    with contextlib.suppress(FileNotFoundError):
        os.unlink(ended)
    loaded = _changed(script)
    needed = [script, *(v for k, v in os.environ.items() if k.startswith('ATS_') and os.path.isabs(v) and os.path.exists(v))]
    answer = {'ats': _ats, 'adapter': _adapter}[kind](script)
    path = os.path.join(folder, name)
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as door:
        usual = os.umask(0o177)
        door.bind(path)
        os.umask(usual)
        if client != os.geteuid():
            os.chown(path, client, -1)
        door.listen(16)
        door.settimeout(5)
        last, copies = time.monotonic(), set()
        while time.monotonic() - last < IDLE:
            with contextlib.suppress(ChildProcessError):
                while True:
                    done, _ = os.waitpid(-1, os.WNOHANG)
                    if not done:
                        break
                    copies.discard(done)
            try:
                line, _ = door.accept()
            except (TimeoutError, socket.timeout):
                if not all(map(os.path.exists, [path, *needed])):         # removed meanwhile
                    break
                continue
            last = time.monotonic()
            if _changed(script) != loaded:
                line.close()
                break
            if len(copies) >= AT_ONCE or _account(line) != client:
                line.close()
                continue
            child = os.fork()
            if child:
                copies.add(child)
                line.close()
                continue
            code = 1
            try:
                door.close()
                alone.close()
                signal.alarm(LONGEST)
                line.settimeout(LONGEST)
                line.sendall(b'\1')
                raw = b''
                while len(raw) <= LIMIT:
                    part = line.recv(65536)
                    if not part:
                        break
                    raw += part
                said = answer(json.loads(raw))
                line.sendall(said + b'\0')
                code = 0
            except BaseException:                                   # noqa: BLE001  (no answer: the caller starts the program itself, which says what is wrong)
                pass
            finally:
                with contextlib.suppress(BaseException):
                    line.close()
                with contextlib.suppress(BaseException):
                    atexit._run_exitfuncs()
                os._exit(code)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
        with contextlib.suppress(OSError):
            open(ended, 'w').close()


if __name__ == '__main__':
    if sys.argv[1:2] and sys.argv[1] in ('ats', 'adapter') and len(sys.argv) == 4:
        serve(*sys.argv[1:])
    else:
        sys.exit(__doc__)
