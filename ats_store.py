"""The app store: known apps, installed with one tap as ordinary Docker Compose services. See docs/app-store.md.

Each app has a folder in store/: app.json says what it is and what it asks for, and 1.yaml, 2.yaml, ... are its Compose files, one for each
time ATS changed how it is set up. An installed app is a service like any other, whose repository is "ats-app:NAME": git gets it from a
repository that is made from those files for the one command that needs it. It has a commit for each file, always the same ones, so an app
updates, rolls back and moves to another server the way a service from GitHub does.

Two things differ from a repository somebody gives:
  - what the Compose file is told about its service (${ATS_APP_URL}, ${ATS_APP_HOST}, ${ATS_APP_TZ}), so that it follows a new address
  - a folder of the server an administrator chose, such as the one with films. The app can read it and nothing more.
Everything else ats_compose.py refuses is refused here too.
"""
import contextlib
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import time

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'store')
PREFIX = 'ats-app:'
URL = re.compile(r'ats-app:([a-z0-9][a-z0-9-]{0,40})')
OPS = {'store.list', 'store.install', 'store.update', 'store.folders'}
STAMP = 1767225600                         # the time of every commit: the same files make the same commits on every server
KINDS = ('Films and music', 'Private and safe', 'Notes and reading', 'Tools', 'For your server')
# Folders of the system and of other programs. An app reads what it is given and may show it to everybody.
CLOSED = ('/bin', '/boot', '/dev', '/etc', '/lib', '/lib32', '/lib64', '/proc', '/root', '/run', '/sbin', '/snap', '/sys', '/tmp', '/usr', '/var')


# ── the apps ────────────────────────────────────────────────────────────────
def apps():
    """{name: what app.json says}, in the order they are shown."""
    found = {}
    for ident in sorted(os.listdir(HERE)):
        with contextlib.suppress(OSError, ValueError):
            with open(os.path.join(HERE, ident, 'app.json')) as stream:
                found[ident] = json.load(stream)
    return dict(sorted(found.items(), key=lambda x: (KINDS.index(x[1]['kind']), x[1]['name'].casefold())))


def versions(ident):
    """Its Compose files, oldest first."""
    folder = os.path.join(HERE, ident)
    return [os.path.join(folder, f'{n}.yaml') for n in range(1, 1 + sum(bool(re.fullmatch(r'\d+\.yaml', x)) for x in os.listdir(folder)))]


def which(url):
    """The app an address of ours names, or None. Raises for one that this ATS does not have."""
    found = URL.fullmatch(url or '')
    if not found:
        return None
    if not os.path.isfile(os.path.join(HERE, found[1], 'app.json')):
        raise ValueError(f'The app store of this ATS has no {found[1]}. Update ATS on this server first')
    return found[1]


def about(s):
    with contextlib.suppress(ValueError):
        ident = which((s or {}).get('repo_url'))
        return apps().get(ident) if ident else None


# ── its repository ──────────────────────────────────────────────────────────
@contextlib.contextmanager
def repository(a, ident):
    """A bare repository with one commit for each of the app's files, for as long as one git command needs it."""
    folder = tempfile.mkdtemp(prefix='ats-app-')
    try:
        lines, name = [], apps()[ident]['name']
        for n, path in enumerate(versions(ident), 1):
            with open(path, 'rb') as stream:
                text = stream.read()
            say = f'{name}, set-up {n}'.encode()
            lines += [b'commit refs/heads/main', b'mark :%d' % n, b'committer ATS <ats@localhost> %d +0000' % (STAMP + n), b'data %d' % len(say), say] + ([b'from :%d' % (n - 1)] if n > 1 else []) + \
                     [b'M 100644 inline compose.yaml', b'data %d' % len(text), text]
        env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
        for argv, given in ((['git', 'init', '--quiet', '--bare', '--initial-branch=main', folder], None), (['git', '-c', 'safe.directory=*', '-C', folder, 'fast-import', '--quiet'], b'\n'.join(lines) + b'\n')):
            done = subprocess.run(argv, input=given, capture_output=True, timeout=60, env=env)
            if done.returncode:
                raise a.ServiceOpError(f'The files of {name} could not be prepared: ' + done.stderr.decode(errors='replace').strip()[-300:])
        subprocess.run(['chown', '-R', f'{a.SERVICE_USER}:{a.SERVICE_GROUP}', folder], check=True, capture_output=True, timeout=60)      # git only reads from a repository of its own user
        os.chmod(folder, 0o755)
        yield folder
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def git(a, ident, run, argv):
    """Run a git command that means the app's address, with the repository made for it in its place."""
    with repository(a, ident) as folder:
        return run(argv[:1] + ['-c', f'url.{folder}.insteadOf={PREFIX}{ident}', '-c', 'protocol.file.allow=always'] + argv[1:])


# ── what its Compose file is told ───────────────────────────────────────────
def timezone():
    with contextlib.suppress(OSError):
        with open('/etc/timezone') as stream:
            if re.fullmatch(r'[A-Za-z0-9_+/-]{1,64}', name := stream.read().strip()):
                return name
    found = os.path.realpath('/etc/localtime').partition('/zoneinfo/')[2]
    return found if re.fullmatch(r'[A-Za-z0-9_+/-]{1,64}', found) else 'UTC'


def folders(s):
    """{key: folder of the server} an administrator gave this app."""
    try:
        value = json.loads(s.get('store') or '{}')
        return {str(k): str(v) for k, v in (value.get('folders') or {}).items()}
    except (ValueError, AttributeError):
        return {}


def variables(a, s):
    """For the Compose file of an app from the store, besides the service's own variables. Nothing for any other service."""
    app = about(s)
    if not app:
        return {}
    given = folders(s)
    for f in app.get('folders') or ():
        if f['key'] not in given:
            raise a.ServiceOpError(f"{app['name']} needs a folder: {f['label']}", 'validation')
        allowed(a, given[f['key']])
    return {'ATS_APP_URL': 'https://' + s['domain'], 'ATS_APP_HOST': s['domain'], 'ATS_APP_TZ': timezone(), **{f['key']: given[f['key']] for f in app.get('folders') or ()}}


def outside(a, s):
    """{folder of the server: where the app sees it}: what its Compose file may use although it lies outside the app, for reading."""
    app = about(s)
    given = folders(s) if app else {}
    return {os.path.realpath(given[f['key']]): f['inside'] for f in (app or {}).get('folders') or () if f['key'] in given}


def allowed(a, path):
    """A folder an app may be given. Raises with the reason."""
    import ats_api
    import ats_manage_runtime as runtime
    if not isinstance(path, str) or not re.fullmatch(r'/[^\x00-\x1f\x7f$:"\'\\]{1,300}', path) or '..' in path.split('/'):
        raise a.ServiceOpError('Give the whole path of a folder on the server, such as /mnt/media', 'validation')
    real = os.path.realpath(path)
    parts = real.strip('/').split('/')
    mine = [os.path.realpath(x) for x in (a.ATS_HOME, runtime.safe_path(ats_api.settings(a)['storage_root']), *{runtime.base(dict(r)) for r in a.db.query('SELECT storage_path FROM services', fetch_all=True) or ()})]
    inside = lambda x, y: x == y or x.startswith(y.rstrip('/') + '/')
    if any(inside(real, x) or inside(x, real) for x in (*CLOSED, *mine)) or any(p.startswith('.') for p in parts) or parts[0] == 'home' and len(parts) < 3:
        raise a.ServiceOpError(f'{path} belongs to the system, to ATS or to somebody as a whole. Give a folder that holds only what the app may read, such as /mnt/media or /home/you/Music', 'validation')
    if not os.path.isdir(real):
        raise a.ServiceOpError(f'There is no folder {path} on this server. Make it first, or connect the disk it is on', 'validation')
    return path


def prepared(a, s, value):
    """The text in a service's `store` column, from what was asked for or what another server sent."""
    app = about(s)
    if not app or not app.get('folders'):
        return None
    try:
        value = json.loads(value) if isinstance(value, str) else value or {}
        given = {str(k): v for k, v in (value.get('folders') or {}).items()}
    except (ValueError, AttributeError):
        raise ValueError('The folders of the app could not be read') from None
    wanted = {f['key'] for f in app['folders']}
    if set(given) - wanted:
        raise ValueError(f"{app['name']} has no folder named {', '.join(sorted(set(given) - wanted))[:100]}")
    for f in app['folders']:
        if not given.get(f['key']):
            raise ValueError(f"{app['name']} needs a folder: {f['label']}")
        allowed(a, given[f['key']])
    return json.dumps({'folders': given}, sort_keys=True)


# ── installing and looking after ────────────────────────────────────────────
def listing(a, args=None):
    """The apps, which of them run here, and what stands in the way."""
    import platform
    import ats_compose
    machine = {'x86_64': 'amd64', 'aarch64': 'arm64', 'armv7l': 'armv7', 'armv6l': 'armv6'}.get(platform.machine(), platform.machine())
    here = {}
    for row in a.db.query('SELECT name, domain, repo_url, store, private FROM services ORDER BY name', fetch_all=True) or ():
        found = URL.fullmatch(row['repo_url'] or '')
        if found:
            import ats_gate
            here.setdefault(found[1], []).append({'name': row['name'], 'domain': row['domain'], 'private': bool(ats_gate.known(dict(row))), 'folders': folders(dict(row))})
    problem = install = None
    try:
        ats_compose.plugin(a)
    except a.ServiceOpError as error:
        problem, install = str(error), 'docker-compose' if shutil.which('docker') else 'docker'
    shown = []
    for ident, app in apps().items():
        shown.append({'id': ident, **{k: app.get(k) for k in ('name', 'kind', 'what', 'site', 'memory', 'download', 'first', 'then', 'apps')}, 'folders': app.get('folders') or [], 'open': app.get('open') or [],
                      'fits': machine in app['arch'], 'installed': here.get(ident, [])})
    return {'apps': shown, 'problem': problem, 'install': install}


def install(a, args):
    """Deploy an app. What it needs to know about itself is filled in here, so the one who installs it gives a name, an address and little else."""
    import ats_manage_runtime as runtime
    if set(args) - {'app', 'name', 'domain', 'tunnel', 'folders', 'private'}:
        raise ValueError('Unknown field')
    ident = which(PREFIX + str(args.get('app') or ''))
    app = apps()[ident] if ident else None
    if not app:
        raise ValueError('The app store has no such app')
    entry = next(x for x in listing(a)['apps'] if x['id'] == ident)
    if not entry['fits']:
        raise a.ServiceOpError(f"{app['name']} is not made for this kind of processor", 'unsupported')
    private = args.get('private')
    if isinstance(private, dict) and 'open' not in private:
        private = dict(private, open=app.get('open') or [])
    env = dict(app.get('env') or {}, **{k: '-'.join(secrets.token_hex(3) for _ in range(4)) for k in app.get('secrets') or ()})
    wanted = {'name': args.get('name'), 'domain': args.get('domain'), 'repo_url': PREFIX + ident, 'branch': 'main', 'runtime': 'compose', 'max_memory_mb': app['memory'], 'cpu_quota': app['cpu'], 'env': env, 'auto_update': False,
              'store': {'folders': args.get('folders') or {}}}
    if args.get('tunnel'):
        wanted['tunnel'] = args['tunnel']
    if private:
        wanted['private'] = private
    made = runtime.deploy(a, wanted)
    return dict({k: made[k] for k in ('name', 'url', 'port')}, app=ident, title=app['name'], then=app.get('then') or [], apps=app.get('apps') or '', private=bool(private),
                login={'name': env[app['login'][0]], 'variable': app['login'][1]} if app.get('login') else None)          # the password is among the service's variables, and not in the record of this job


def _mine(a, name):
    import ats_manage_runtime as runtime
    s = runtime.row(a, name)
    if not about(s):
        raise a.ServiceOpError(f'{name} is not from the app store', 'validation')
    return s


def update(a, args):
    """The newest version of the app, after a backup: an app changes its own data when it is updated, and only a backup takes that back."""
    import ats_api
    import ats_manage_runtime as runtime
    if set(args) - {'name'}:
        raise ValueError('Unknown field')
    s = _mine(a, a.validate_service_name(args.get('name', '')))
    backup = {}
    if any(files for _, _, files in os.walk(runtime.paths(a, s)[1])):          # an app that keeps nothing has nothing to save
        backup = runtime.step(a, 'backup', lambda: ats_api.run(a, 'backups.create', {'name': s['name']}))
    import ats_compose
    before = ats_compose.exact(a, s)
    done = runtime.update(a, s['name'], s, log=getattr(a, 'api_log', None), reinstall=True)
    after = ats_compose.exact(a, runtime.row(a, s['name']))
    return dict(done, name=s['name'], backup=backup.get('filename'), newer=bool(before and after and before != after))


def set_folders(a, args):
    import ats_manage_runtime as runtime
    if set(args) - {'name', 'folders'}:
        raise ValueError('Unknown field')
    name = a.validate_service_name(args.get('name', ''))
    with a.service_lock(name):
        s = _mine(a, name)
        text = prepared(a, s, {'folders': args.get('folders')})
        if text != s.get('store'):
            runtime.sql(a, 'UPDATE services SET store=?, updated_at=CURRENT_TIMESTAMP WHERE name=?', (text, name))
            try:
                if a.check_systemd_active(name):
                    a._systemctl_and_verify('restart', name)
            except Exception:
                runtime.sql(a, 'UPDATE services SET store=? WHERE name=?', (s.get('store'), name))
                with contextlib.suppress(Exception):
                    a._systemctl_and_verify('restart', name)
                raise
            a.audit_log('APP_FOLDERS', name, {})
    return {'name': name, 'folders': folders(runtime.row(a, name))}


def run(a, op, args):
    try:
        return {'store.list': listing, 'store.install': install, 'store.update': update, 'store.folders': set_folders}[op](a, args)
    except ValueError as error:
        raise a.ServiceOpError(str(error), 'validation') from None
