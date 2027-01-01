"""Disposable servers that really run what ATS starts: the real headless CLI, the real daemon loops, real git, real PostgreSQL and a
real small site that writes to SQLite, to PostgreSQL and to a folder. Only systemd, cloudflared, the Monitor's passing on of questions
and Cloudflare itself are played here. A server can lose its power (everything on it dies at once) and boot again.

Used by the tests of moving, copying and taking over (test_move.py). Needs root and PostgreSQL's server programs."""
import fcntl
import itertools
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')
import http.client
import http.server
import json
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path[:0] = [str(HERE), str(ROOT)]
import ats_cluster  # noqa: E402
import ats_judge  # noqa: E402
import database_env  # noqa: E402
import fake_cloudflare  # noqa: E402
import harness  # noqa: E402

REPO = 'https://github.com/o/r.git'
MONITOR = 'e' * 32

# The site. Every write goes to all the places it has, and is answered only when all of them have it.
SERVER = '''
import http.server, json, os, sqlite3, sys, threading, urllib.parse
sys.path.insert(0, %r)
import ats_pgwire as pg
data = os.environ['ATS_DATABASE_DIR']; url = os.environ.get('DATABASE_URL'); lock = threading.Lock()
os.makedirs(data + '/uploads', exist_ok=True)
lite = sqlite3.connect(data + '/app.db', check_same_thread=False); lite.execute('PRAGMA journal_mode=WAL')
lite.execute('CREATE TABLE IF NOT EXISTS notes(n INTEGER PRIMARY KEY)'); lite.commit()
def big(work):
    u = urllib.parse.urlsplit(url)
    with pg.Connection(u.hostname, u.port, u.username, u.path[1:], password=u.password) as c: return work(c)
if url: big(lambda c: c.run('CREATE TABLE IF NOT EXISTS notes(n INTEGER PRIMARY KEY)'))
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def answer(self, value, status=200):
        raw = json.dumps(value).encode(); self.send_response(status); self.send_header('Content-Length', str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        with lock:
            self.answer({'home': data, 'version': VERSION, 'secret': os.environ.get('SECRET'), 'lite': [r[0] for r in lite.execute('SELECT n FROM notes ORDER BY n')],
                         'big': big(lambda c: [int(r[0]) for r in c.query('SELECT n FROM notes ORDER BY n').rows]) if url else None,
                         'files': sorted(int(x) for x in os.listdir(data + '/uploads'))} if self.path == '/state' else {})
    def do_POST(self):
        n = int(self.path[1:])
        try:
            with lock:
                lite.execute('INSERT INTO notes VALUES (?)', (n,)); lite.commit()
                if url: big(lambda c: c.run('INSERT INTO notes VALUES (%%d)' %% n))
                with open(data + '/uploads/%%d' %% n, 'w') as f: f.write('x' * n)
            self.answer({'saved': n})
        except Exception as error:
            self.answer({'error': str(error)}, 500)
VERSION = 1
class S(http.server.ThreadingHTTPServer): daemon_threads = True
S(('127.0.0.1', int(os.environ['PORT'])), H).serve_forever()
''' % str(ROOT)

SYSTEMCTL = '''#!%(python)s
import glob, json, os, re, signal, subprocess, sys, time
state, units = os.environ['FAKE_STATE'], %(units)r
args = [x for x in sys.argv[1:] if not x.startswith('-')]
now = '--now' in sys.argv
verb, names = args[0], args[1:]
with open(state + '/calls.log', 'a') as f: f.write('systemctl ' + ' '.join(sys.argv[1:]) + '\\n')
pidfile = lambda n: state + '/pid_' + n
def pid(n):
    try:
        p, began = open(pidfile(n)).read().split()
        fields = open('/proc/%%s/stat' %% p).read().rsplit(')', 1)[1].split()
        return int(p) if fields[19] == began and fields[0] != 'Z' else None
    except (OSError, ValueError, IndexError): return None
def wants(n): return [os.path.basename(p).removesuffix('.service') for p in glob.glob(units + '/' + n + '.service.wants/*')]
def stop(n):
    for bound in glob.glob(units + '/' + n + '.*.service'):       # the workers of a site are bound to it (ats_background.py)
        if 'BindsTo=' + n + '.service' in open(bound).read(): stop(os.path.basename(bound).removesuffix('.service'))
    p = pid(n)
    if p:
        os.killpg(p, signal.SIGINT if n.startswith('ats-postgres') else signal.SIGTERM)
        for _ in range(600):
            if not pid(n): break
            time.sleep(.05)
        else: os.killpg(p, signal.SIGKILL)
    try: os.unlink(pidfile(n))
    except FileNotFoundError: pass                              # stopped by two at the same moment, which systemd allows too
def start(n):
    if pid(n): return
    if os.path.exists(state + '/refuse_' + n): sys.exit('refused by the test')
    text = open(units + '/' + n + '.service').read() if n != 'cloudflared' else 'ExecStart=cloudflared'      # the one from before ATS
    for extra in glob.glob(units + '/' + n + '.service.d/*.conf'): text += open(extra).read()
    get = lambda k: re.findall('^' + k + '=(.*)$', text, re.M)
    if not all(os.path.exists(x) for x in get('ConditionPathExists')): return
    env = dict(os.environ)
    for line in get('Environment'):
        for k, v in re.findall(r'"?([A-Z_]+)=([^"\\n]*)"?', line)[:1]: env[k] = v
    for path in get('EnvironmentFile'):
        path = path.lstrip('-')
        if os.path.exists(path):
            for line in open(path):
                if '=' in line:
                    k, v = line.rstrip('\\n').split('=', 1); env[k] = json.loads(v) if v.startswith('"') else v
    command, cwd = get('ExecStart')[0].split(), (get('WorkingDirectory') or ['/'])[0]
    if n == 'ats-link': command = ['runuser', '-u', 'nobody', '--', sys.executable] + command[2:]
    elif n.startswith(('ats-postgres', 'ats-rewind')): command = ['runuser', '-u', 'postgres', '--'] + command
    elif '.' in n:                                                # a worker or a task, with what its unit does when it ends
        after = ''.join(x.removeprefix('+').replace('$$SERVICE_RESULT $$EXIT_CODE $$EXIT_STATUS', '$([ $? = 0 ] && echo success || echo exit-code) exited $c') for x in get('ExecStopPost'))
        command = ['sh', '-c', '%%s >> %%s 2>&1; c=$?; (exit $c); %%s' %% (get('ExecStart')[0], get('StandardOutput')[0].removeprefix('append:'), after.removeprefix("/bin/sh -c '").removesuffix("'") or 'true')]
    elif 'cloudflared' in n: command = ['sleep', '1000000']
    elif n == 'ats-gate': command, cwd = [sys.executable] + command[1:], '/'
    else: command = ['python3', 'server.py']
    log = open(state + '/' + n + '.log', 'ab')
    p = subprocess.Popen(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
    open(pidfile(n), 'w').write('%%d %%s' %% (p.pid, open('/proc/%%d/stat' %% p.pid).read().rsplit(')', 1)[1].split()[19]))
def enabled(n, on):
    path = state + '/enabled_' + n
    if on: open(path, 'w').close()
    elif os.path.exists(path): os.unlink(path)
if verb == 'is-active': print('active' if pid(names[0]) else 'inactive'); sys.exit(0 if pid(names[0]) else 3)
if verb == 'show' and '--property=Id' in ' '.join(sys.argv):
    print('\\n\\n'.join('Id=%%s\\nActiveState=%%s\\nExecMainStatus=0\\nNRestarts=0\\nMemoryCurrent=1048576' %% (n, 'active' if pid(n.removesuffix('.service')) else 'inactive') for n in names)); sys.exit()
if verb == 'show': print('ActiveState=' + ('active' if pid(names[0]) else 'inactive')); sys.exit()
failed = 0
for n in names:
    n = n.removesuffix('.service')
    known = n in ('cloudflared', 'ssh', 'docker') or os.path.exists(units + '/' + n + '.service')
    if verb in ('enable', 'disable') and not known:               # as the real one: a unit that is not there is an error, not nothing to do
        print('Failed to %%s unit: Unit file %%s.service does not exist.' %% (verb, n), file=sys.stderr); failed = 1; continue
    if verb in ('start', 'stop', 'restart') and not known and not pid(n):
        print('Failed to %%s %%s.service: Unit %%s.service not %%s.' %% (verb, n, n, 'loaded' if verb == 'stop' else 'found'), file=sys.stderr); failed = 5; continue
    if verb in ('enable', 'disable') and '.' in n:
        link = units + '/' + n.split('.')[0] + '.service.wants/' + n + '.service'
        if verb == 'enable': os.makedirs(os.path.dirname(link), exist_ok=True); os.path.islink(link) or os.symlink(units + '/' + n + '.service', link)
        elif os.path.islink(link): os.unlink(link)
    elif verb in ('enable', 'disable'): enabled(n, verb == 'enable')
    if verb in ('stop', 'restart') or (verb == 'disable' and now): stop(n)
    if verb in ('start', 'restart') or (verb == 'enable' and now):
        start(n)
        for w in wants(n) if pid(n) else (): start(w)
sys.exit(failed)
'''

DAEMON = '''
import sys, time, importlib.util
sys.path.insert(0, %(root)r)
spec = importlib.util.spec_from_file_location('ats_daemon_app', %(fixture)r)
app = importlib.util.module_from_spec(spec); sys.modules['ats_daemon_app'] = app; spec.loader.exec_module(app)
import threading
import ats_agent, ats_background, ats_balance, ats_cluster, ats_copies, ats_move, ats_previews, ats_remote, ats_rewind
if %(real)r:                                                  # answers a real Monitor, as the daemon does
    ats_remote.OPS_DB, ats_remote.LOG_APP = app.DB_FILE, app
    ats_agent.start(ats_cluster.Store())
def again(seconds, *ticks):
    while True:
        for tick in ticks:
            try: tick(app)
            except Exception as error: print('tick', error, file=sys.stderr, flush=True)
        time.sleep(seconds)
def line(app, kept=[]):                                       # as ats_copies.worker does
    if not kept or not __import__('os').path.exists(kept[0].server_address):
        server = ats_copies.serve(app)
        if server: kept[:] = [server]
threading.Thread(target=again, args=(.3, line), daemon=True).start()
threading.Thread(target=again, args=(.3, ats_background.tick), daemon=True).start()
threading.Thread(target=again, args=(.3, ats_copies.rounds), daemon=True).start()
threading.Thread(target=again, args=(.5, ats_previews.tick), daemon=True).start()
threading.Thread(target=again, args=(.3, ats_copies.tick), daemon=True).start()
threading.Thread(target=again, args=(1, lambda app: ats_rewind.tick(app) if ats_rewind.settings(app)['on'] else None), daemon=True).start()
threading.Thread(target=again, args=(.3, ats_copies.keep_out), daemon=True).start()
def judged():
    while True:
        try: ats_copies.judge(app)
        except Exception as error: print('judge', error, file=sys.stderr, flush=True)
        ats_copies.WAKE.wait(4)
threading.Thread(target=judged, daemon=True).start()
again(.3, ats_move.tick, ats_balance.tick)
'''


def git(cwd, *args):
    return subprocess.run(['git', '-C', str(cwd), '-c', 'user.name=t', '-c', 'user.email=t@example.com', *args], check=True, capture_output=True, text=True).stdout.strip()


CLOUDFLARED = '''#!%s
import json, socket, sys, threading
if sys.argv[1:3] != ['access', 'tcp']: sys.exit()
host, url = sys.argv[sys.argv.index('--hostname') + 1], sys.argv[sys.argv.index('--url') + 1]
def pipe(a, b):
    try:
        while data := a.recv(65536): b.sendall(data)
    except OSError: pass
    for s in (a, b):
        try: s.shutdown(socket.SHUT_RDWR)
        except OSError: pass
server = socket.create_server(('127.0.0.1', int(url.rsplit(':', 1)[1])))
while True:
    one = server.accept()[0]
    try: two = socket.create_connection(('127.0.0.1', json.load(open(%r))[host]), 5)
    except (OSError, KeyError): one.close(); continue
    for pair in ((one, two), (two, one)): threading.Thread(target=pipe, args=pair, daemon=True).start()
'''


class Wire:
    """The network in front of one server's link. It can be cut (refused), or go silent without anybody being told."""
    def __init__(self, case, target):
        self.target, self.state, self.open = target, 'up', []
        self.server = socket.create_server(('127.0.0.1', 0))
        self.port = self.server.getsockname()[1]
        case.addCleanup(self.server.close)
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                one = self.server.accept()[0]
            except OSError:
                return
            if self.state != 'up':
                if self.state == 'cut':
                    one.close()
                else:
                    self.open.append(one)
                continue
            try:
                two = socket.create_connection(('127.0.0.1', self.target), 5)
            except OSError:
                one.close()
                continue
            self.open += [one, two]
            for a, b in ((one, two), (two, one)):
                threading.Thread(target=self.pipe, args=(a, b), daemon=True).start()

    def pipe(self, a, b):
        try:
            while data := a.recv(65536):
                while self.state == 'silent':
                    time.sleep(.1)
                b.sendall(data)
        except OSError:
            pass
        for s in (a, b):
            with __import__('contextlib').suppress(OSError):
                s.shutdown(socket.SHUT_RDWR)

    def set(self, state):
        self.state = state
        if state == 'cut':
            for s in self.open:
                with __import__('contextlib').suppress(OSError):
                    s.shutdown(socket.SHUT_RDWR)
            self.open = []


class Machine:
    """One server: its own ATS folder, storage, PostgreSQL and processes."""
    def __init__(self, world, name, settings=''):
        self.world, self.name = world, name
        env = harness.load_app()
        self.root, self.state = Path(env.root), Path(env.state)
        env.close()                                           # only its files are wanted: every command here is a process of its own
        self.root.mkdir(exist_ok=True)
        os.chmod(self.root, 0o755)
        world.case.addCleanup(self.destroy)
        for folder in ('bin', 'state', 'ats_home', 'storage', 'units', 'rotate', 'lib', 'init.d', 'cloudflared', 'gate', 'gate-state'):
            (self.root / folder).mkdir(exist_ok=True)
        (self.root / 'ats_home/soon.json').write_text('{"on": false}')      # the rules would be this whole machine's: test_soon.py
        self.runtime_dirs()
        for tool, body in harness._FAKES.items():
            if tool not in ('git', 'systemctl', 'node', 'openssl'):
                self.tool(tool, body)
        self.tool('systemctl', SYSTEMCTL % {'python': sys.executable, 'units': str(self.root / 'units')})
        self.tool('cloudflared', CLOUDFLARED % (sys.executable, str(world.links)))
        self.config = self.root / 'config.yml'
        self.config.write_text(yaml.safe_dump({'service_user': 'root', 'service_group': 'root', 'main_domain': 'example.com', 'default_storage': str(self.root / 'storage'),
                                               'cloudflare_config': str(self.root / 'cloudflared.yml'), 'ats_home': str(self.root / 'ats_home')}))
        tunnel = {'home': '1', 'cloud': '2', 'third': '3'}[name] * 8 + '-2222-3333-4444-555555555555'
        (self.root / 'cloudflared.yml').write_text(f'tunnel: {tunnel}\ningress:\n  - service: http_status:404\n')
        ports = world.base + {'home': 0, 'cloud': 40, 'third': 80}[name]
        self.link_port = ports + 8
        world.links.write_text(json.dumps({**json.loads(world.links.read_text()), f'link-{name}': self.link_port}))
        fixture = self.root / 'fixture.py'
        fixture.write_text(f'''import os
os.geteuid = lambda: 0
exec(compile(open({str(ROOT / "app.py")!r}).read(), {str(ROOT / "app.py")!r}, "exec"), globals())
SYSTEMD_DIR = {str(self.root / "units")!r}
LOGROTATE_DIR = {str(self.root / "rotate")!r}
SYSTEM_UNIT_DIRS = ({str(self.root / "lib")!r},)
SYSV_INIT_DIR = {str(self.root / "init.d")!r}
RESTART_SETTLE_SECONDS = .2
import ats_api, ats_background, ats_copies, ats_databases, ats_move
ats_databases.FIRST_PORT = {ports}
ats_copies.FIRST_PORT, ats_copies.LINK_PORT, ats_copies.LINK_USER = {ports + 2}, {self.link_port}, 'nobody'
ats_copies.private_addresses = lambda: ['127.0.0.1']
_run = ats_api.run                                            # every server here has ports of its own, as if it were alone on its machine
ats_api.run = lambda a, op, args: {{'port': next(p for p in range({ports + 10}, {ports + 40}) if not a.db.query('SELECT 1 FROM services WHERE port=?', (p,), fetch_one=True))}} if op == 'ports.suggest' else _run(a, op, args)
ats_databases.GATE_USER = 'nogroup'
import ats_gate
ats_gate.USER, ats_gate.FIRST_PORT = 'root', {ports + 9}
{settings}
{world.settings}
''')
        self.fixture = fixture
        (self.root / 'launch.py').write_text(f'import sys\nsys.path.insert(0, {str(ROOT)!r})\nfrom ats_headless import main\nsys.exit(main({str(fixture)!r}))\n')
        (self.root / 'daemon.py').write_text(DAEMON % {'root': str(ROOT), 'fixture': str(fixture), 'real': bool(world.real)})
        self.env = {**{k: v for k, v in os.environ.items() if not k.startswith(('ATS_', 'FAKE_', 'PG'))},
                    'ATS_GITHUB_CLI': 'off', 'ATS_CONFIG_FILE': str(self.config), 'ATS_HOME': str(self.root / 'ats_home'), 'ATS_CLUSTER_DB': str(self.root / 'cluster.sqlite3'),
                    'FAKE_STATE': str(self.state), 'ATS_RUN_DIR': str(self.state / 'run'), 'PATH': f'{self.root / "bin"}:{os.environ["PATH"]}',
                    'ATS_CLOUDFLARE_API': world.cf.url, 'ATS_TUNNEL_DIR': str(self.root / 'cloudflared'), 'ATS_CLOUDFLARED_BIN': str(self.root / 'bin/cloudflared'),
                    'ATS_DB_SOCKET_DIR': str(self.root / 'socket'), 'ATS_DB_GATE_DIR': str(self.root / 'gate'), 'ATS_DB_STATE': str(self.root / 'gate-state/gateway.json'),
                    'ATS_COPIES_RUN': str(self.root / 'run-copies'), 'ATS_JOBS_RUN': str(self.root / 'run-jobs'), 'ATS_LINK_RUN': str(self.root / 'run-link'), 'ATS_LINK_DIR': str(self.root / 'link'), 'ATS_LINK_LIB': str(self.root / 'link-lib'),
                    'ATS_GATE_DIR': str(self.root / 'private'), 'ATS_GATE_LIB': str(self.root / 'private-lib'),
                    'ATS_AGENT_ALLOW_HTTP': '1', 'GIT_CONFIG_COUNT': '2', 'GIT_CONFIG_KEY_0': f'url.{world.origin}.insteadOf', 'GIT_CONFIG_VALUE_0': REPO,
                    'GIT_CONFIG_KEY_1': 'safe.directory', 'GIT_CONFIG_VALUE_1': '*', 'NO_PROXY': '*', 'no_proxy': '*'}
        store = ats_cluster.Store(self.env['ATS_CLUSTER_DB'])
        self.id = store.configure_outbound(name)['id']
        if world.real:
            import ats_agent
            ats_agent.join(store, world.url, world.real.pop(0), name=name)
            self.env.update(ATS_CLI=f"{sys.executable} {self.root / 'launch.py'}", ATS_MONITOR_JOBS_DIR=str(self.root / 'jobs'), ATS_JOB_SCOPE='0')
        else:
            store.kv_set('monitor', {'url': world.url, 'id': MONITOR, 'name': 'Monitor', 'joined': 1})
        self.jobs, self.daemon = [], None
        self.api('settings.get')                              # the first start makes the records
        subprocess.run(['systemctl', 'enable', '--now', 'cloudflared'], env=self.env, check=True)
        self.boot()

    def tool(self, name, body):
        path = self.root / 'bin' / name
        path.write_text(body)
        path.chmod(0o755)

    # ── power ───────────────────────────────────────────────────────────────
    def boot(self):
        """What systemd does: the enabled units, databases first, then the ATS daemon."""
        self.runtime_dirs()
        names = sorted((p.name[len('enabled_'):] for p in self.state.glob('enabled_*')), key=lambda n: n != 'ats-postgres')
        for name in names:
            subprocess.run(['systemctl', 'start', name], env=self.env, capture_output=True, timeout=60)
            if name == 'ats-postgres':
                for _ in range(5):                            # its unit says Restart=on-failure, so a start that fails is tried again
                    time.sleep(1)
                    if self.running(name):
                        break
                    subprocess.run(['systemctl', 'start', name], env=self.env, capture_output=True, timeout=60)
        with open(self.state / 'daemon.log', 'ab') as log:
            self.daemon = subprocess.Popen([sys.executable, str(self.root / 'daemon.py')], env=self.env, stdout=log, stderr=log, start_new_session=True)
        self.on = True

    def power_off(self):
        """Everything on this server ends in the same moment, with nothing written down."""
        self.on = False
        groups = [int(p.read_text().split()[0]) for p in self.state.glob('pid_*')]
        for process in [p for p in self.jobs + [self.daemon] if p and p.poll() is None]:
            groups.append(process.pid)
        for sig in (signal.SIGSTOP, signal.SIGKILL):          # stopped first, so none sees another one end
            for group in groups:
                for victim in {group, *children(group)}:
                    try:
                        os.kill(victim, sig)
                    except OSError:
                        pass
        for process in self.jobs + [self.daemon]:
            if process:
                process.wait(10)
        for path in self.state.glob('pid_*'):
            path.unlink()
        for path in self.root.glob('storage/ats-postgres/*/postmaster.pid'):
            path.unlink()                                     # a fresh boot has other process numbers; PostgreSQL would see that itself
        import shutil
        for folder in (*self.root.glob('socket*'), self.root / 'run-copies', self.root / 'run-link', self.root / 'run-jobs'):
            shutil.rmtree(folder, ignore_errors=True)         # /run is empty after a boot
        self.jobs = []

    def runtime_dirs(self):
        """What systemd makes for the units that ask for a RuntimeDirectory."""
        import shutil
        for name, user in (('socket', 'postgres'), ('run-link', 'nobody')):
            (self.root / name).mkdir(exist_ok=True)
            shutil.chown(self.root / name, user)

    def destroy(self):
        import shutil
        if self.daemon:
            self.power_off()
        if os.environ.get('KEEP_LOGS'):                       # for whoever looks into a failure
            for path in self.state.glob('*.log'):
                shutil.copy(path, os.path.join(os.environ['KEEP_LOGS'], self.name + '-' + path.name))
        shutil.rmtree(self.root, ignore_errors=True)

    # ── talking to it ─────────────────────────────────────────────────────────
    def start_api(self, op, args=None, output=subprocess.PIPE):
        process = subprocess.Popen([sys.executable, str(self.root / 'launch.py'), '--api', op], env=self.env, stdin=subprocess.PIPE, stdout=output, stderr=subprocess.PIPE if output == subprocess.PIPE else output,
                                   text=True, start_new_session=True)
        process.stdin.write(json.dumps(args or {}))
        process.stdin.close()
        process.stdin = None
        self.jobs.append(process)
        return process

    def result(self, process, timeout=120):
        out, err = process.communicate(timeout=timeout)
        self.log = [json.loads(line) for line in out.splitlines()]
        found = [x for x in self.log if x['t'] == 'result']
        return found[0] if found else {'ok': False, 'code': 'died', 'error': err[-2000:]}

    def api(self, op, args=None, ok=True, timeout=120):
        result = self.result(self.start_api(op, args), timeout)
        if ok is not None and result['ok'] != ok:
            raise AssertionError(f'{self.name}: {op}: {result}\n' + '\n'.join(x.get('m', '') for x in self.log if x['t'] == 'log'))
        return result['data'] if result['ok'] else result

    def move(self, ident):
        return next((m for m in self.api('move.status')['moves'] if m['id'] == ident), None)

    def running(self, unit):
        return subprocess.run(['systemctl', 'is-active', unit], env=self.env, capture_output=True).returncode == 0

    def connectors(self):
        """The ingress of every tunnel this server holds open, unless its secret was changed at Cloudflare."""
        if self.name in self.world.offline:
            return
        if self.on and self.running('cloudflared'):
            config = yaml.safe_load((self.root / 'cloudflared.yml').read_text())
            yield config['tunnel'], config['ingress']
        for unit in self.root.glob('units/cloudflared-ats-*.service'):
            if self.on and self.running(unit.stem):
                config = yaml.safe_load((self.root / 'cloudflared' / ('ats-' + unit.stem.rsplit('-', 1)[1] + '.yml')).read_text())
                secret = json.loads(Path(config['credentials-file']).read_text())['TunnelSecret']
                known = self.world.cf.tunnels.get(config['tunnel'])
                if known and known['secret'] == secret:
                    yield config['tunnel'], config['ingress']


def token(name):
    """Each server has a Cloudflare token of its own."""
    return (name + '-') * 8 + 'token'


def children(pid):
    out = subprocess.run(['pgrep', '-P', str(pid)], capture_output=True, text=True).stdout.split()
    return {x for c in map(int, out) for x in {c, *children(c)}}


def judge_table():
    import sqlite3
    db = sqlite3.connect(':memory:', check_same_thread=False, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.executescript(ats_judge.TABLES)
    return db


def judge_query(db, sql, params):
    return [dict(r) for r in db.execute(sql, [str(p) for p in params])]


_turn = itertools.count()


def claim_ports(case):
    """The first of 120 ports in a row that nothing else uses, below those the kernel hands out. They are this test's until it is over:
    tests run side by side, and a site of the test before may take a moment to let go of its own."""
    for _ in range(160):
        slot = (os.getpid() * 7 + next(_turn)) % 160
        lock = None
        try:
            lock = open(os.path.join(tempfile.gettempdir(), f'ats-test-ports-{slot}'), 'a')
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            base = 12000 + slot * 120
            for port in range(base, base + 120):
                with socket.socket() as s:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)          # one that only lingers after closing is free
                    s.bind(('127.0.0.1', port))
        except OSError:
            if lock: lock.close()
            continue
        case.addCleanup(lock.close)
        return base
    raise RuntimeError('No free range of ports for this test')


class World:
    """Cloudflare, GitHub, the Monitor and the visitors."""
    def __init__(self, case, settings='', monitor=None):
        """`monitor`: (address, join codes) of a real one, in place of the few lines below that play it."""
        self.case, self.settings, self.machines = case, settings, {}
        folder = tempfile.mkdtemp(prefix='ats-world-')
        case.addCleanup(lambda: __import__('shutil').rmtree(folder, ignore_errors=True))
        os.chmod(folder, 0o755)
        self.origin = Path(folder) / 'origin'
        self.origin.mkdir()
        git(self.origin, 'init', '-q', '-b', 'main')
        self.push(1)
        self.cf = fake_cloudflare.FakeCloudflare(zones=('example.com',))
        case.addCleanup(self.cf.close)
        self.base = claim_ports(case)
        self.cf.connected = lambda ident: [{'id': m.name} for m in self.machines.values() for tunnel, _ in m.connectors() if tunnel == ident]
        self.links = Path(folder) / 'links.json'              # {hostname: port}, for the cloudflared that leads to another server
        self.links.write_text('{}')
        self.offline = set()                                  # servers whose own line to the internet is out
        self.record, self.wires = {}, {}                      # what the Monitor knows of who is primary; the network in front of each link
        self.down, self.asked = set(), []                     # names of servers the Monitor cannot reach now
        self.hook, self.real = None, None
        self.away, self.judged, self.judging, self.table = False, [], threading.Lock(), judge_table()
        if monitor:
            self.url, self.real = monitor[0], list(monitor[1]) + ['']
            return
        world = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                reply = world.pass_on(self.headers, body)
                if reply is None:
                    self.close_connection = True              # cut off: no answer at all
                    self.connection.shutdown(socket.SHUT_RDWR)
                    return
                raw = json.dumps(dict(reply, monitor_id=MONITOR)).encode()
                self.send_response(200)
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
        self.http = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.http.daemon_threads = True
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.url = f'http://127.0.0.1:{self.http.server_port}'
        case.addCleanup(self.http.server_close)
        case.addCleanup(self.http.shutdown)

    def line(self, name, up):
        """This server's line to the internet: visitors, the Monitor and the other server all go through it."""
        (self.offline.discard if up else self.offline.add)(name)
        (self.down.discard if up else self.down.add)(name)
        (self.cf.out.discard if up else self.cf.out.add)(token(name))
        for wire in self.wires.values():                      # what it asks and what it is asked
            wire.set('up' if up else 'silent')

    def machine(self, name, **kw):
        self.machines[name] = Machine(self, name, **kw)
        self.cf.add_token(token(name), self.cf.accounts)
        self.machines[name].api('cloudflare.accounts.add', {'token': token(name)})
        return self.machines[name]

    def branch(self, name, version, files=(), new=True, amend=False):
        """A commit on another branch of the repository; the live one stays checked out."""
        git(self.origin, 'checkout', '-q', *(['-b'] if new else []), name)
        try:
            self.push(version, files)
            if amend:                                             # one commit in place of two: the branch was rewritten
                git(self.origin, 'reset', '-q', '--soft', 'main')
                git(self.origin, 'commit', '-q', '-m', f'v{version} again')
            return git(self.origin, 'rev-parse', 'HEAD')
        finally:
            git(self.origin, 'checkout', '-q', 'main')

    def push(self, version, files=()):
        for name, text in dict(files).items():
            (self.origin / name).write_text(text)
        (self.origin / 'package.json').write_text('{}')
        (self.origin / 'server.py').write_text(SERVER.replace('VERSION = 1', f'VERSION = {version}'))
        git(self.origin, 'add', '-A')
        git(self.origin, 'commit', '-q', '-m', f'v{version}')
        return git(self.origin, 'rev-parse', 'HEAD')

    def pass_on(self, headers, body):
        """What the Monitor does with /agent/v1/move."""
        caller = next(m for m in self.machines.values() if m.id == headers['X-ATS-Server'])
        if self.away:                                         # the Monitor itself is off
            return None
        if body['what'] == 'copy.judge':
            return None if caller.name in self.down or not caller.on else {'ok': True, 'result': {'ok': True, 'data': self.judge(caller, body['id'], body['args'])}}
        if body['what'] == 'copy.who':
            return None if caller.name in self.down or not caller.on else {'ok': True, 'result': {'ok': True, 'data': self.record.get(body['id']) or {}}}
        other = self.moves[body['id']][0 if self.moves[body['id']][1] is caller else 1]
        self.asked.append(body['what'])
        if self.hook:
            self.hook(body['what'], body['args'], 'before')
        if caller.name in self.down or not caller.on:
            return None
        if other.name in self.down or not other.on:
            return {'ok': True, 'result': {'unreachable': True}}
        args = dict(body['args'], id=body['id'], **{'from': caller.id})
        if body['what'] == 'work':
            other.start_api('move.work', args, output=subprocess.DEVNULL)
            result = {'ok': True, 'data': {}}
        else:
            result = other.api('move.ask' if body['what'] in ('release', 'resume', 'done') else 'move.read', dict(args, what=body['what']), ok=None)
            result = result if isinstance(result, dict) and result.get('ok') is False else {'ok': True, 'data': result}
        if self.hook:
            self.hook(body['what'], body['args'], 'after')
        if caller.name in self.down or not caller.on:
            return None                                       # the answer was lost on the way back
        return {'ok': True, 'result': result}

    def judge(self, caller, ident, args):
        """What the Monitor answers: the same rules as the record at Cloudflare (ats_judge.py), on a table of its own."""
        with self.judging:
            answer = ats_judge.record(None, {'id': ident, 'backup': {}}, caller.id, args, ask=lambda sql, *params: judge_query(self.table, sql, params), later=2)
        self.judged.append((caller.name, args['do'], answer))
        return dict(answer or {'granted': False}, judge=True)

    def switches_by_itself(self, ident, primary, secondary, table=None):
        judge_query(table or self.table, "INSERT INTO sets(id, primary_id, secondary_id, epoch, auto, in_step, says) VALUES(?, ?, ?, '1', '1', '0', '0')", (ident, primary.id, secondary.id))

    moves = {}

    # ── a visitor ─────────────────────────────────────────────────────────────
    def serving(self, domain='demo.example.com'):
        """[(server, port)] Cloudflare would send a visitor to, going by the DNS record."""
        record = self.cf.named(domain)
        found = []
        for m in self.machines.values():
            for tunnel, ingress in m.connectors():
                if record and record[0]['content'].startswith(tunnel):
                    found += [(m, int(r['service'].rsplit(':', 1)[1])) for r in ingress if r.get('hostname') == domain]
        return found

    def doing(self):
        """For a test that failed: what each server was doing at that moment."""
        out = []
        for m in self.machines.values():
            units = sorted(p.stem for p in m.root.glob('units/*.service'))
            log = (m.state / 'daemon.log').read_text(errors='replace').splitlines()[-15:] if (m.state / 'daemon.log').exists() else []
            held = [p.read_text()[:1500] for p in m.root.glob('ats_home/balance*.json')]
            out.append(f"{m.name}: {'on' if m.on else 'off'}, running {[u for u in units if m.on and m.running(u)]} of {units}\n  " + '\n  '.join(held + log))
        return '\n' + '\n'.join(out)

    def visit(self, method='GET', path='/state', domain='demo.example.com', timeout=5):
        served = self.serving(domain)
        if not served:
            return 530, None
        connection = http.client.HTTPConnection('127.0.0.1', served[0][1], timeout=timeout)
        try:
            connection.request(method, path)
            answer = connection.getresponse()
            return answer.status, json.loads(answer.read() or b'null')
        except (OSError, http.client.HTTPException):          # also a site that ends in the middle of its answer
            return 502, None
        finally:
            connection.close()


class Writer(threading.Thread):
    """A visitor who saves something again and again, and remembers what was answered with "saved"."""
    def __init__(self, world, first=1, pause=.05):
        super().__init__(daemon=True)
        self.world, self.n, self.pause = world, first, pause
        self.saved, self.gaps, self.two, self.bad, self.longest = [], [], 0, None, 0
        self.refused = set()                                                     # what came back instead: 530 is no tunnel, 502 a site that is down
        self.halt = threading.Event()
        self.start()

    def run(self):
        while not self.halt.is_set():
            served = self.world.serving()
            self.two += len(served) > 1
            began = time.monotonic()
            status, value = self.world.visit('POST', f'/{self.n}', timeout=30)
            now = time.monotonic()
            self.longest = max(self.longest, now - began)
            if status == 200:
                self.saved.append(self.n)
                if self.bad:
                    self.gaps.append(now - self.bad)
                    self.bad = None
            else:
                self.bad = self.bad or now
                self.refused.add(status)
            self.n += 1
            time.sleep(self.pause)

    def end(self):
        self.halt.set()
        self.join(20)
        return self


class Hammer:
    """Several connections that write to the site's PostgreSQL database as fast as it confirms, and remember every confirmed write."""
    def __init__(self, server, name='demo', connections=6):
        import ats_pgwire as pg
        self.url, self.saved, self.halt = server.api('services.get', {'name': name})['env']['DATABASE_URL'], [[] for _ in range(connections)], threading.Event()
        self.pg = pg
        with self.connect(self.url) as c:
            c.run('CREATE TABLE IF NOT EXISTS hammer(who int, n int)')
        self.threads = [threading.Thread(target=self.run, args=(i,), daemon=True) for i in range(connections)]
        for thread in self.threads:
            thread.start()

    def connect(self, url):
        import urllib.parse
        u = urllib.parse.urlsplit(url)
        return self.pg.Connection(u.hostname, u.port, u.username, u.path[1:], password=u.password, timeout=300)

    def run(self, who):
        try:
            with self.connect(self.url) as c:
                n = 0
                while not self.halt.is_set():
                    n += 1
                    c.run(f'INSERT INTO hammer VALUES ({who}, {n})')
                    self.saved[who].append(n)
        except Exception:                                     # the server is gone: what was confirmed until here is what counts
            pass

    def lost(self, server, name='demo'):
        """How many confirmed writes a server does not have."""
        self.halt.set()
        for thread in self.threads:
            thread.join(30)
        with self.connect(server.api('services.get', {'name': name})['env']['DATABASE_URL']) as c:
            here = {(int(a), int(b)) for a, b in c.query('SELECT who::text, n::text FROM hammer').rows}
        return sum((who, n) not in here for who, saved in enumerate(self.saved) for n in saved)

    @property
    def count(self):
        return sum(map(len, self.saved))


def missing():
    return 'turned off with ATS_WHOLE_SERVERS=off' if os.environ.get('ATS_WHOLE_SERVERS') == 'off' else database_env.missing()


class WorldCase(unittest.TestCase):
    settings = ''

    def setUp(self):
        if missing():
            self.skipTest(missing())
        self.world = World(self, self.settings)

    def until(self, check, seconds=30, what='it'):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            value = check()
            if value:
                return value
            time.sleep(.2)
        self.fail(f'{what} did not happen in {seconds} seconds{self.world.doing()}')
