"""Claude Code, Codex and Antigravity (agy) sessions started from the Monitor and kept alive by ATS on this server.

A session started here runs inside a detached tmux session of its own, on a tmux server private to ATS (a socket under
the AI user's home, ~/.ats-ai/tmux.sock), as the AI user (ai_user in /etc/ats/config.yml or ATS_AI_USER, else the terminal user, never
root unless ai_allow_root is set). Every ATS_AI_<NAME> option can also be written as ai_<name> in that file, which is
the place to set them: the Monitor reaches ATS through `sudo app.py --api`, and sudo drops the environment. When systemd is present the tmux server is started in a transient scope of its own, outside the
ATS and Monitor units' control groups, so restarting or stopping ATS or the Monitor, or closing the browser, does not end
it. It ends only when it is closed from the Monitor (ai.stop kills its tmux session) or the program itself exits.

The Monitor attaches to one by opening an ordinary ATS terminal whose program is `tmux attach` (ats_terminal target
"ai"); closing that terminal only detaches. The tmux configuration hides everything tmux would add (no status line, no
prefix key), so what the browser shows is the program's own screen.

Requests come only from the signed channel (ats_remote kinds ai.start / ai.stop / ai.send / ai.adopt) or the root-only ATS CLI
(`app.py --api ai.start`), which the Local Monitor runs behind its sign-in. Nothing a caller sends reaches a shell: the
tool is one of two names, the folder is checked as a directory the AI user can enter, a resume id must look like a
session id, and the command line is built here from those checked values.
"""
import glob
import os
import pwd
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import time

TOOLS = ('claude', 'codex', 'agy')             # agy: Google's Antigravity CLI
NAME = re.compile(r'ai-(claude|codex|agy)-[0-9a-f]{8}\Z')
LABELS = {'claude': 'Claude Code', 'codex': 'Codex', 'agy': 'Antigravity (agy)'}
RESUME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{3,79}\Z')
PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
STATE_DIR = '.ats-ai'
TIMEOUT = 15

CONFIG = '''# Written by ATS for sessions started from the Monitor. tmux adds nothing to the screen: no status line, no prefix key.
set -g status off
set -g prefix None
set -g prefix2 None
unbind-key -a -T prefix
set -g mouse on
set -s escape-time 0
set -g history-limit 50000
set -g default-terminal "{term}"
set -as terminal-overrides ",xterm-256color:Tc"
set -as terminal-features ",xterm-256color:RGB:clipboard:focus:sync:usstyle"
set -s extended-keys on
set -g focus-events on
set -g set-clipboard on
set -g allow-passthrough on
set -g window-size latest
set -g aggressive-resize on
set -g remain-on-exit off
set -g destroy-unattached off
set -g set-titles off
set -g bell-action none
set -g visual-bell off
set -g exit-empty on
'''


RESUME_ARGS = {'claude': ['--resume'], 'codex': ['resume'], 'agy': ['--conversation']}


class LaunchError(ValueError):
    """A failure whose message is written here and safe to show an operator."""


def _off(value):
    return (value or '').lower() in ('off', '0', 'false', 'no')


def _settings():
    try:
        import ats_terminal
        return ats_terminal.settings()
    except Exception:
        return {}


def settings_problem():
    """Why this process cannot read the ATS settings file, or '' when it can.

    ats_terminal.settings() answers {} on any failure, which made a Monitor whose Python lacks PyYAML report that ai_user
    was missing although it is set: say what really went wrong instead."""
    try:
        import ats_server_cli
        ats_server_cli.ats_settings()
    except ImportError as exc:
        return (f'This process cannot read the ATS settings file ({exc}), so the AI account set there is unseen. '
                f'Install PyYAML for it ({sys.executable} -m pip install PyYAML) and restart it.')
    except OSError as exc:
        return f'The ATS settings file could not be read here ({exc.strerror or exc}).'
    except Exception:
        return 'The ATS settings file could not be parsed; check /etc/ats/config.yml.'
    return ''


def option(name):
    """ATS_AI_<NAME> from the environment, else ai_<name> in the ATS settings file (/etc/ats/config.yml).

    The settings file is what makes the daemon, `app.py --api` (which the Monitor runs through sudo, and sudo drops the
    environment) and the Monitor itself agree, so set the AI options there rather than only in one service's unit."""
    value = os.environ.get('ATS_AI_' + name.upper())
    if value not in (None, ''):
        return value
    value = _settings().get('ai_' + name)
    if value is None or isinstance(value, (dict, list)):
        return None
    if isinstance(value, bool):
        return '1' if value else 'off'
    return str(value).strip() or None


def max_sessions():
    try:
        return max(1, min(int(option('max') or '8'), 50))
    except ValueError:
        return 8


def ai_user():
    """The account sessions run as: ai_user (ATS_AI_USER), else ATS_TERMINAL_USER, else the ATS service user."""
    name = option('user') or os.environ.get('ATS_TERMINAL_USER') or _settings().get('service_user')
    if not name:
        problem = settings_problem()
        if problem:
            raise LaunchError(problem)
        raise LaunchError('No account is set for AI sessions; add "ai_user: <login>" to /etc/ats/config.yml, '
                          'using the login that has Claude Code, Codex or Antigravity installed')
    try:
        entry = pwd.getpwnam(name)
    except KeyError:
        raise LaunchError(f'The AI sessions account "{name[:40]}" does not exist on this server') from None
    if entry.pw_uid == 0 and option('allow_root') != '1':
        raise LaunchError('AI sessions would run as root. Add "ai_user: <login>" to /etc/ats/config.yml with the normal '
                          'login that has Claude Code, Codex or Antigravity installed (or "ai_allow_root: true" to allow root)')
    if os.geteuid() not in (0, entry.pw_uid):
        raise LaunchError(f'ATS is not running as root here, so it cannot start sessions as {entry.pw_name}')
    return entry


def tmux_bin():
    return shutil.which('tmux', path=PATH)


def _candidates(tool, entry):
    home = entry.pw_dir
    dirs = [os.path.join(home, '.local', 'bin'), os.path.join(home, '.claude', 'local'), os.path.join(home, '.npm-global', 'bin'),
            os.path.join(home, '.bun', 'bin'), os.path.join(home, '.volta', 'bin'), os.path.join(home, '.cargo', 'bin'),
            os.path.join(home, 'bin'), os.path.join(home, '.antigravity', 'bin'), os.path.join(home, '.gemini', 'antigravity-cli', 'bin')]
    nvm = sorted(glob.glob(os.path.join(home, '.nvm', 'versions', 'node', '*', 'bin')), reverse=True)
    return dirs + nvm + PATH.split(':') + ['/opt/homebrew/bin', '/snap/bin']


def find_tool(tool, entry):
    """Absolute path of the program for `tool` as the AI user would find it, or None."""
    override = option(f'{tool}_bin')
    if override:
        return override if os.path.isabs(override) and os.access(override, os.X_OK) else None
    for folder in _candidates(tool, entry):
        path = os.path.join(folder, tool)
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def _scope_tool():
    if os.geteuid() != 0 or _off(option('scope')):        # ai_scope in the settings file, like every ATS_AI_ option
        return None
    tool = shutil.which('systemd-run', path=PATH)
    return tool if tool and os.path.isdir('/run/systemd/system') else None


def _drop_tool():
    """A program that becomes the AI user with its groups (for use inside a systemd scope started as root)."""
    setpriv = shutil.which('setpriv', path=PATH)
    if setpriv:
        return lambda e: [setpriv, f'--reuid={e.pw_uid}', f'--regid={e.pw_gid}', '--init-groups', '--']
    runuser = shutil.which('runuser', path=PATH)
    if runuser:
        return lambda e: [runuser, '-u', e.pw_name, '--']
    return None


def persistent():
    return bool(_scope_tool() and _drop_tool())


def _env(entry, extra_path=()):
    path = ':'.join(list(dict.fromkeys(list(extra_path) + [os.path.join(entry.pw_dir, '.local', 'bin')] + PATH.split(':'))))
    return {'HOME': entry.pw_dir, 'USER': entry.pw_name, 'LOGNAME': entry.pw_name, 'PATH': path, 'SHELL': '/bin/bash',
            'LANG': os.environ.get('LANG') or 'C.UTF-8', 'TERM': 'xterm-256color', 'COLORTERM': 'truecolor'}


def _as_user(entry):
    if os.geteuid() == 0 and entry.pw_uid != 0:
        return {'user': entry.pw_uid, 'group': entry.pw_gid, 'extra_groups': os.getgrouplist(entry.pw_name, entry.pw_gid)}
    return {}


def _run(entry, argv, timeout=TIMEOUT):
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=_env(entry), stdin=subprocess.DEVNULL,
                              cwd='/', **_as_user(entry))
    except subprocess.TimeoutExpired:
        raise LaunchError('tmux did not answer in time') from None
    except OSError as exc:
        raise LaunchError(f'tmux could not be run: {exc.strerror or exc}') from None


def state_dir(entry):
    return os.path.join(entry.pw_dir, STATE_DIR)


def socket_path(entry):
    return os.path.join(state_dir(entry), 'tmux.sock')


def _terminfo():
    for base in ('/usr/share/terminfo', '/lib/terminfo', '/etc/terminfo'):
        if os.path.exists(os.path.join(base, 't', 'tmux-256color')):
            return 'tmux-256color'
    return 'screen-256color'


def _prepare(entry):
    """~/.ats-ai (0700, the AI user's) with the tmux configuration; returns the configuration's path."""
    folder = state_dir(entry)
    try:
        if os.path.islink(folder):
            raise LaunchError(f'{folder} is a link; remove it so ATS can keep its tmux socket there')
        os.makedirs(folder, mode=0o700, exist_ok=True)
        if os.geteuid() == 0:
            os.chown(folder, entry.pw_uid, entry.pw_gid)
        os.chmod(folder, 0o700)
        conf = os.path.join(folder, 'tmux.conf')
        tmp = conf + '.tmp'
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as handle:
            handle.write(CONFIG.format(term=_terminfo()))
        if os.geteuid() == 0:
            os.chown(tmp, entry.pw_uid, entry.pw_gid)
        os.replace(tmp, conf)
    except LaunchError:
        raise
    except OSError as exc:
        raise LaunchError(f'Could not prepare {folder}: {exc.strerror or exc}') from None
    return conf


def _tmux(entry, *args, conf=None):
    tmux = tmux_bin()
    if not tmux:
        raise LaunchError('tmux is not installed on this server; install it (sudo apt install tmux) to start sessions here')
    return [tmux, '-S', socket_path(entry)] + (['-f', conf] if conf else []) + list(args)


def launch_info():
    """What the Monitor needs to offer "New session" for this server. Never raises."""
    info = {'available': False, 'reason': '', 'user': None, 'tools': {t: False for t in TOOLS}, 'persistent': False,
            'home': None, 'max': max_sessions(), 'send': True, 'adopt': True, 'attach_external': True}
    if _off(option('launch')):
        info['reason'] = 'Starting sessions is turned off on this server (ai_launch is off in /etc/ats/config.yml or ATS_AI_LAUNCH=off)'
        return info
    try:
        entry = ai_user()
    except LaunchError as exc:
        info['reason'] = str(exc)
        return info
    info.update(user=entry.pw_name, home=entry.pw_dir, persistent=persistent(),
                tools={t: bool(find_tool(t, entry)) for t in TOOLS})
    if not tmux_bin():
        info['reason'] = 'tmux is not installed on this server; install it (sudo apt install tmux) to start sessions here'
    elif not any(info['tools'].values()):
        info['reason'] = (f'None of claude, codex or agy was found for {entry.pw_name}; install one for that login, '
                          'or give its full path as ai_claude_bin / ai_codex_bin / ai_agy_bin in /etc/ats/config.yml')
    else:
        info['available'] = True
    return info


FORMAT = '\t'.join(['#{session_name}', '#{pane_pid}', '#{session_created}', '#{session_attached}', '#{@ats_tool}',
                    '#{@ats_cwd}', '#{@ats_resume}', '#{pane_current_path}', '#{pane_dead}'])


def list_managed(entry=None):
    """Sessions this server's ATS started that are still running: [{name, tool, pid, started, attached, cwd, resume}]."""
    try:
        entry = entry or ai_user()
    except LaunchError:
        return []
    if not tmux_bin() or not os.path.exists(socket_path(entry)):
        return []
    result = _run(entry, _tmux(entry, 'list-panes', '-a', '-F', FORMAT))
    if result.returncode:
        return []
    found = []
    for line in result.stdout.splitlines():
        parts = line.split('\t')
        if len(parts) != 9 or not NAME.match(parts[0]):
            continue
        if parts[8] == '1':
            # A dead pane kept by remain-on-exit. _settle turns that off after a healthy start, but if it never got that far
            # (tmux timed out, ATS was restarted mid-start) the pane would linger unseen: close it once it is clearly old.
            if parts[2].isdigit() and time.time() - int(parts[2]) > 10 * SETTLE:
                _run(entry, _tmux(entry, 'kill-session', '-t', f'={parts[0]}'))
            continue
        name, pid, created, attached, tool, cwd, resume, current, _ = parts
        found.append({'name': name, 'tool': tool if tool in TOOLS else name.split('-')[1],
                      'pid': int(pid) if pid.isdigit() else None,
                      'started_ts': int(created) if created.isdigit() else None,
                      'attached': int(attached) if attached.isdigit() else 0,
                      'cwd': cwd or current, 'resume': resume or None, 'user': entry.pw_name})
    return found


def _check_folder(entry, cwd):
    if cwd in (None, ''):
        return entry.pw_dir
    if not isinstance(cwd, str) or '\0' in cwd or len(cwd) > 1024 or not os.path.isabs(cwd):
        raise LaunchError('The folder must be an absolute path, like /home/you/project')
    cwd = os.path.normpath(cwd)
    test = shutil.which('test', path=PATH)
    if not test:
        raise LaunchError('This server has no test program to check the folder with')
    result = _run(entry, [test, '-d', cwd, '-a', '-x', cwd])
    if result.returncode:
        raise LaunchError(f'{cwd} is not a folder {entry.pw_name} can open on this server')
    return cwd


def _note_arguments(entry, tool, program, name, resume, by):
    """The options that tell the session who it works for and what it never does (ats_ai_note.py). "ai_note: off" in the
    settings file leaves them out. A note that cannot be made is left out too: the rules are enforced without it."""
    if _off(option('note')):
        return []
    try:
        import ats_ai_access
        import ats_ai_note
        server, never = ats_ai_access.for_note()
        return ats_ai_note.arguments(
            tool, ats_ai_note.text(tool, server, by, never), resume=bool(resume),
            read=lambda path: _run(entry, ['cat', '--', os.path.join(entry.pw_dir, path)]).stdout,
            tool_version=lambda: _run(entry, [program, '--version']).stdout,
            folder=ats_ai_note.folder_maker(lambda argv: _run(entry, argv), state_dir(entry), name))
    except Exception as exc:
        print(f'AI session {name} starts without its note: {type(exc).__name__}: {exc}', file=sys.stderr, flush=True)
        return []


def _remember(entry, name, tool, by):
    import ats_ai_access
    import ats_ai_note
    shown = _run(entry, _tmux(entry, 'display-message', '-p', '-t', f'={name}:', '#{pane_pid}')).stdout.strip()
    if shown.isdigit():
        ats_ai_note.remember(ats_ai_access.SOCKET_DIR, name, tool, int(shown), by)


def start(tool, cwd=None, resume=None, rows=40, cols=120, by=None):
    """Start `tool` in `cwd` (or resume a session) in a new detached tmux session; returns what was started. `by`: the name of the
    Monitor account that asked, for the note the session gets and for the log."""
    if _off(option('launch')):
        raise LaunchError('Starting sessions is turned off on this server (ai_launch is off in /etc/ats/config.yml or ATS_AI_LAUNCH=off)')
    if tool not in TOOLS:
        raise LaunchError('Choose Claude Code, Codex or Antigravity')
    if resume is not None and (not isinstance(resume, str) or not RESUME.match(resume)):
        raise LaunchError('That is not a session id that can be resumed')
    rows = rows if isinstance(rows, int) and not isinstance(rows, bool) and 5 <= rows <= 500 else 40
    cols = cols if isinstance(cols, int) and not isinstance(cols, bool) and 20 <= cols <= 1000 else 120
    entry = ai_user()
    program = find_tool(tool, entry)
    if not program:
        raise LaunchError(f'{tool} is not installed for {entry.pw_name} on this server; install it for that login, '
                          f'or give its full path as ai_{tool}_bin in /etc/ats/config.yml')
    cwd = _check_folder(entry, cwd)
    running = list_managed(entry)
    if len(running) >= max_sessions():
        raise LaunchError(f'{len(running)} sessions started from the Monitor are already running here (limit {max_sessions()}); close one first')
    conf = _prepare(entry)
    name = f'ai-{tool}-{secrets.token_hex(4)}'
    argv = [program] + _note_arguments(entry, tool, program, name, resume, by) + (RESUME_ARGS[tool] + [resume] if resume else [])
    env = _env(entry, [os.path.dirname(program)])
    inner = 'exec ' + shlex.join(['env'] + [f'{k}={v}' for k, v in env.items() if k != 'TERM'] + argv)
    command = _tmux(entry, 'new-session', '-d', '-s', name, '-x', str(cols), '-y', str(rows), '-c', cwd, inner, conf=conf)
    # keep the pane if the program quits at once, so the reason can be read and shown instead of a vanished session
    command += [';', 'set-option', '-w', '-t', name, 'remain-on-exit', 'on',
                ';', 'set-option', '-t', name, '@ats_tool', tool, ';', 'set-option', '-t', name, '@ats_cwd', cwd]
    if resume:
        command += [';', 'set-option', '-t', name, '@ats_resume', resume]
    scope, drop = _scope_tool(), _drop_tool()
    if scope and drop and entry.pw_uid != 0:
        argv_run = [scope, '--scope', '--quiet', '--collect', f'--unit=ats-ai-{name}',
                    f'--description=ATS AI session {name}', '--'] + drop(entry) + command
        kwargs = {}
    else:
        argv_run, kwargs = command, _as_user(entry)
    try:
        result = subprocess.run(argv_run, capture_output=True, text=True, timeout=TIMEOUT, env=env, stdin=subprocess.DEVNULL,
                                cwd='/', **kwargs)
    except subprocess.TimeoutExpired:
        raise LaunchError('tmux did not answer in time') from None
    except OSError as exc:
        raise LaunchError(f'The session could not be started: {exc.strerror or exc}') from None
    if result.returncode:
        detail = (result.stderr or result.stdout or '').strip().splitlines()
        raise LaunchError('The session could not be started' + (': ' + detail[-1][:200] if detail else ''))
    _remember(entry, name, tool, by)
    _run(entry, _tmux(entry, 'source-file', conf))          # an older tmux server picks up the current settings
    _settle(entry, name, tool)
    return {'name': name, 'tool': tool, 'cwd': cwd, 'user': entry.pw_name, 'resume': resume,
            'persistent': bool(scope and drop), 'started_ts': int(time.time())}


SETTLE = 2.0          # seconds a new session is watched for a program that quits at once


def _dead(entry, name):
    """None while the pane runs, else the exit code as text ('' when tmux no longer has the session)."""
    result = _run(entry, _tmux(entry, 'display-message', '-p', '-t', f'={name}:', '#{pane_dead} #{pane_dead_status}'))
    if result.returncode:
        return ''
    dead, _, status = result.stdout.strip().partition(' ')
    return (status.strip() or '?') if dead == '1' else None


def _settle(entry, name, tool):
    """Raise with the program's last words when it quit right after starting; otherwise let it close normally later."""
    deadline = time.monotonic() + SETTLE
    status = None
    while time.monotonic() < deadline:
        status = _dead(entry, name)
        if status is not None:
            break
        time.sleep(0.25)
    if status is None:
        _run(entry, _tmux(entry, 'set-option', '-w', '-t', f'={name}:', 'remain-on-exit', 'off'))
        status = _dead(entry, name)
        if status is None:
            return
    said = ''
    if status != '':
        shown = _run(entry, _tmux(entry, 'capture-pane', '-p', '-J', '-t', f'={name}:', '-S', '-40'))
        lines = [line.strip() for line in (shown.stdout or '').splitlines()
                 if line.strip() and not line.strip().startswith('Pane is dead')]     # tmux's own note on the kept pane
        if lines:
            try:
                from ats_ai_sessions import mask
            except ImportError:
                mask = str
            said = mask(' / '.join(lines[-4:]))[-300:]
    _run(entry, _tmux(entry, 'kill-session', '-t', f'={name}'))
    label = {'claude': 'Claude Code', 'codex': 'Codex', 'agy': 'Antigravity'}.get(tool, tool)
    code = f' (exit code {status})' if status not in ('', '?') else ''
    head = f'{label} quit right after starting{code}'
    if said:
        # The signed channel passes on 300 characters (ats_remote): trim the program's words from the front so its last
        # line, the one that says why, is what arrives.
        room = MESSAGE_LIMIT - len(head) - 2
        raise LaunchError(f'{head}: ' + (said if len(said) <= room else '…' + said[-(room - 1):]))
    raise LaunchError(f'{head}; run {tool} once as {entry.pw_name} in a terminal on this server to see why (often it needs a sign-in first)')


MESSAGE_LIMIT = 300   # what ats_remote relays of a LaunchError


def _known(entry, name):
    if not isinstance(name, str) or not NAME.match(name):
        raise LaunchError('Unknown session')
    if not any(s['name'] == name for s in list_managed(entry)):
        raise LaunchError('That session is no longer running')


def stop(name):
    entry = ai_user()
    _known(entry, name)
    result = _run(entry, _tmux(entry, 'kill-session', '-t', '=' + name))
    if result.returncode:
        raise LaunchError('The session could not be closed')
    return {'stopped': True, 'name': name}


EXTERNAL = re.compile(r'pid-([0-9]{1,9})\Z')
SEND_LIMIT = 8000


def _external(entry, pid):
    """(socket, pane) for a Claude Code / Codex / agy process of the AI user that was started outside ATS but runs inside a
    tmux pane (any tmux server of that user: it inherited TMUX and TMUX_PANE). Raises when it is not such a process."""
    try:
        import ats_ai_sessions as sessions
    except ImportError:
        raise LaunchError('ATS on this server cannot read running sessions') from None
    info = sessions._proc_info(pid)
    if not info:
        raise LaunchError('That session is no longer running')
    if info['user'] != entry.pw_name:
        raise LaunchError(f'That session runs as {info["user"] or "another account"}, not as {entry.pw_name}, so it cannot be opened here')
    if any(a in ('-p', '--print') for a in info['argv']):
        raise LaunchError('That is a one-off (headless) run with no screen to open')
    found = sessions._tmux_of(pid)
    if not found:
        raise LaunchError('That session does not run inside tmux, so its screen cannot be opened from here; '
                          'use Move to ATS to continue it in a session ATS keeps')
    sock, pane = found
    try:
        st = os.stat(sock)
    except OSError:
        raise LaunchError('The tmux server that session runs in is gone') from None
    import stat as stat_mod
    if not stat_mod.S_ISSOCK(st.st_mode) or st.st_uid != entry.pw_uid:
        raise LaunchError('The tmux socket of that session does not belong to ' + entry.pw_name)
    return sock, pane


def _target(entry, name):
    """(tmux argv prefix, pane target) for a managed session name or 'pid-<pid>' of a session in another tmux."""
    if isinstance(name, str) and EXTERNAL.match(name):
        sock, pane = _external(entry, int(EXTERNAL.match(name).group(1)))
        tmux = tmux_bin()
        if not tmux:
            raise LaunchError('tmux is not installed on this server')
        return [tmux, '-S', sock], pane
    _known(entry, name)
    return _tmux(entry), f'={name}:'


def attach(name):
    """(account, argv) for a terminal that shows session `name` (one ATS started, or 'pid-<pid>' for one started elsewhere
    inside tmux); closing that terminal only detaches."""
    if _off(option('launch')):
        raise LaunchError('AI sessions are turned off on this server (ai_launch is off in /etc/ats/config.yml or ATS_AI_LAUNCH=off)')
    entry = ai_user()
    if isinstance(name, str) and EXTERNAL.match(name):
        base, pane = _target(entry, name)
        # show that pane's window, then attach to its session (the user's own tmux keeps its look: status line and all)
        return entry, base + ['select-window', '-t', pane, ';', 'select-pane', '-t', pane, ';', 'attach-session', '-t', pane], _env(entry)
    _known(entry, name)
    return entry, _tmux(entry, 'attach-session', '-t', '=' + name), _env(entry)


def send(name, text):
    """Type `text` into a session and press Enter, as if it were typed in its terminal: a reply to a session waiting for
    you, without opening it. Pasted with bracketed paste, so line breaks stay in one message instead of sending early."""
    if _off(option('launch')):
        raise LaunchError('AI sessions are turned off on this server')
    if not isinstance(text, str) or not text.strip():
        raise LaunchError('Write something to send')
    text = text.replace('\r\n', '\n').replace('\r', '\n').strip('\n')
    if len(text) > SEND_LIMIT or '\0' in text:
        raise LaunchError(f'A reply can be at most {SEND_LIMIT} characters')
    entry = ai_user()
    base, pane = _target(entry, name)
    buffer = 'ats-reply-' + secrets.token_hex(4)
    try:
        loaded = subprocess.run(base + ['load-buffer', '-b', buffer, '-'], input=text, capture_output=True, text=True,
                                timeout=TIMEOUT, env=_env(entry), cwd='/', **_as_user(entry))
    except (subprocess.TimeoutExpired, OSError):
        raise LaunchError('tmux did not take the reply') from None
    if loaded.returncode:
        raise LaunchError('tmux did not take the reply')
    pasted = _run(entry, base + ['paste-buffer', '-p', '-d', '-b', buffer, '-t', pane])
    if pasted.returncode:
        _run(entry, base + ['delete-buffer', '-b', buffer])
        raise LaunchError('The reply could not be typed into that session')
    time.sleep(0.3)                     # let the program take the paste before Enter, or it lands inside the pasted text
    _run(entry, base + ['send-keys', '-t', pane, 'Enter'])
    return {'sent': True, 'name': name, 'chars': len(text)}


def adopt(pid, resume, cwd=None, tool=None, rows=40, cols=120, by=None):
    """Move a session started outside ATS into a session ATS keeps: end its process (it saves as it goes) and resume the
    same conversation here. For a session in a plain terminal, whose screen cannot be opened from anywhere else."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
        raise LaunchError('Unknown session')
    if not isinstance(resume, str) or not RESUME.match(resume):
        raise LaunchError('That session has no id to resume yet; send it a message first')
    entry = ai_user()
    try:
        import ats_ai_sessions as sessions
    except ImportError:
        raise LaunchError('ATS on this server cannot read running sessions') from None
    info = sessions._proc_info(pid)
    if not info:
        raise LaunchError('That session is no longer running')
    if info['user'] != entry.pw_name:
        raise LaunchError(f'That session runs as {info["user"] or "another account"}, not {entry.pw_name}')
    if tool not in (None, info['kind']):
        raise LaunchError('That process is not the session you picked; reload and try again')
    if any(m['pid'] == pid for m in list_managed(entry)):
        raise LaunchError('ATS already keeps that session; open it instead')
    import signal
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    except PermissionError:
        raise LaunchError('ATS may not end that process') from None
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline and sessions._proc_info(pid):
        time.sleep(0.25)
    if sessions._proc_info(pid):
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        time.sleep(0.5)
    started = start(info['kind'], cwd or info['cwd'] or None, resume, rows, cols, by)
    return dict(started, adopted=pid)
