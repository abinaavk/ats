"""What kinds of apps ATS can run besides Flask and `npm start`: a Node app that has to be built first (Next.js, Nuxt, SvelteKit),
a site that builds to plain files (Vite, Astro, Create React App) or is plain files already, and Python apps that speak ASGI
(FastAPI, Starlette, Quart, Django's asgi.py). See docs/app-types.md.

Five settings of a service say it. All are empty for a service from before they existed, and then nothing about it changes:

  app_server      'asgi': gunicorn runs the app with uvicorn's worker
  build_command   what turns the code into something that can run, such as "npm run build"
  start_command   Node: what starts it, when that is not "npm start"
  static_dir      runtime static: the folder with the files, inside the repository
  node            the major version of a Node.js that ATS installed for the services that need a newer one than the server has

A new version is built beside the running one (Staged): visitors keep the old one until the new one is complete, and a build that
fails has changed nothing. Commands are never given to a shell. They run as the service user, like everything else of the app.
"""
import hashlib
import json
import os
import platform
import re
import secrets
import shlex
import shutil
import subprocess
import tarfile
import tempfile

import ats_gate
import ats_manage_runtime as runtime
import ats_static

FIELDS = ('app_server', 'build_command', 'start_command', 'static_dir', 'compose_file', 'compose_service', 'node')
CARRIED = FIELDS[:6]                           # what goes along to another server, which chooses its own Node.js
FEATURES = {'static': 'is a static site', 'build': 'is built by ATS', 'asgi': 'runs as an ASGI app', 'jobs': 'has background workers or scheduled tasks', 'compose': 'is a Docker Compose app', 'still': 'is a Docker Compose app with a live copy',
            'private': 'asks visitors to sign in',
            'store': 'is from the app store'}      # what an older ATS on another server does not know
RUNTIMES = ('python', 'node', 'static', 'docker', 'compose')
CONTAINERS = ('docker', 'compose')
BUILT = ('node', 'static')                     # these are built beside the running version; a Python app has its virtualenv in its folder
RECORD = '.ats.build.json'                     # in the code folder: what the last build made, so that it is not taken for the app's own data
HIDE = ('node_modules', 'venv', 'logs')
SYSTEM_PATH = '/usr/local/bin:/usr/bin:/bin'
NODE_MAJOR = 24                                # the long-term version ATS installs, and the one for 32-bit ARM, which has no builds of later ones
NODE_MAJOR_ARMV7 = 22
NODE_SITE = 'https://nodejs.org/dist'
ASGI_WORKER = 'uvicorn_worker.UvicornWorker'
SHELL = {'&&', '||', '|', ';', '&', '>', '>>', '<', '2>&1'}


# ── the settings ───────────────────────────────────────────────────────────
def command(value, what='The command'):
    """A command line as a list of words. Refuses what only a shell would understand, instead of handing it to the program."""
    if not isinstance(value, str) or len(value) > 500 or re.search(r'[\x00-\x1f\x7f]', value):
        raise ValueError(f'{what} must be one line of at most 500 characters')
    try:
        lexer = shlex.shlex(value, posix=True, punctuation_chars='&|;<>')
        lexer.whitespace_split, lexer.commenters = True, ''
        words = list(lexer)
    except ValueError:
        raise ValueError(f'{what} has a quote that is not closed') from None
    if not words:
        raise ValueError(f'{what} is empty')
    if SHELL & set(words) or any(set(w) <= set('&|;<>') for w in words):
        raise ValueError(f"{what} runs without a shell, so it cannot use &&, | or >. Put the steps in a script in the repository, or in package.json, and name that.")
    if re.match(r'[A-Za-z_][A-Za-z0-9_]*=', words[0]):
        raise ValueError(f'{what} cannot set variables in front of the program. Add them to the environment variables of the service.')
    if words[0].startswith('-') or words[0] in ('sudo', 'su', 'cd'):
        raise ValueError(f'{what} must start with the program to run (it already runs in the folder of the app)')
    return words


def folder(value):
    if not isinstance(value, str) or len(value) > 200 or not re.fullmatch(r'[A-Za-z0-9_. /@-]+', value.strip()):
        raise ValueError('The folder with the built files must be a folder inside the repository, such as dist')
    parts = [p for p in value.strip().split('/') if p not in ('', '.')]
    if value.strip().startswith('/') or '..' in parts or any(p.startswith('.') and p not in ('.output', '.vitepress') for p in parts):
        raise ValueError('The folder with the built files must be a folder inside the repository, such as dist')
    return '/'.join(parts) or '.'


def validate(s):
    """Check and tidy the five settings of `s` (a service, or one that is about to be made)."""
    kind = s['runtime']
    for key in FIELDS:
        s[key] = s.get(key) or None
    if s['app_server'] not in (None, 'wsgi', 'asgi'):
        raise ValueError('app_server must be wsgi or asgi')
    if s['app_server'] and kind != 'python':
        raise ValueError('ASGI only applies to Python services')
    for key, label in (('build_command', 'The build command'), ('start_command', 'The start command')):
        if s[key]:
            s[key] = s[key].strip()
            command(s[key], label)
    if s['build_command'] and kind in CONTAINERS:
        raise ValueError('A Docker service is built by its Dockerfile, so it has no build command')
    if s['start_command'] and kind != 'node':
        raise ValueError('A start command only applies to Node services')
    if kind == 'static':
        s['static_dir'] = folder(s['static_dir'] or ('dist' if s['build_command'] else '.'))
    elif s['static_dir']:
        raise ValueError('Only a static site has a folder of files to serve')
    if s['node'] is not None and (kind not in BUILT or not re.fullmatch(r'\d{2}', str(s['node']))):
        raise ValueError('node must be the major version of a Node.js that ATS installed')
    if s['app_server'] == 'wsgi':
        s['app_server'] = None                 # the default
    import ats_compose
    return ats_compose.validate(s)


def settle(a, s, directory, given):
    """What a new service did not say about itself, read from its code (`given`: the settings the person did choose)."""
    import ats_inspect
    found = ats_inspect.inspect_tree(directory)
    if s['runtime'] == 'auto':
        if not found['runtime']:
            raise a.ServiceOpError('ATS could not tell what kind of app this is: it has no package.json, requirements.txt, Dockerfile, Compose file or index.html at the top. Choose the runtime yourself.')
        s['runtime'] = found['runtime']
        runtime.log(a, f"It looks like {'a Docker Compose app' if s['runtime'] == 'compose' else found.get('framework') or 'a ' + s['runtime'] + ' app'}")
    if s['runtime'] == 'compose' and 'container_port' not in given:
        s['container_port'] = None                             # read from the Compose file each time
    app = found.get('app') or {}
    if app.get('runtime') == s['runtime']:
        for key in ('build_command', 'start_command', 'static_dir', 'app_server'):
            if key not in given and app.get(key):
                s[key] = app[key]
                runtime.log(a, {'build_command': 'Build command: ', 'start_command': 'Start command: ', 'static_dir': 'Folder with the built files: ', 'app_server': 'Server: '}[key] + app[key])
    if s['runtime'] == 'python' and not s.get('entrypoint') and 'entrypoint' not in given and found.get('entrypoint') and s.get('app_server'):
        s['entrypoint'] = None if found['entrypoint'] == 'app:app' else found['entrypoint']
        runtime.log(a, 'Entry point: ' + found['entrypoint'])
    if s.get('app_server') and 'workers' not in given:
        s['workers'] = app.get('workers') or 2
    return validate(s)


# ── the unit ───────────────────────────────────────────────────────────────
def quoted(words):
    """Words of a command for ExecStart: systemd must not read variables, specifiers or quotes in them."""
    return ' '.join('"' + w.replace('\\', '\\\\').replace('"', '\\"').replace('%', '%%').replace('$', '$$') + '"' if re.search(r'[^A-Za-z0-9_./:=@,+-]', w) or not w else w for w in words)


def node_bin(s):
    """The folder with node and npm for this service, or None for the server's own."""
    return os.path.join(node_root(), str(s['node']), 'bin') if s.get('node') else None


def search_path(s, directory):
    """PATH of what runs for a service."""
    if s['runtime'] == 'python':
        return f'{directory}/venv/bin:/usr/local/bin:/usr/bin'
    own = node_bin(s)
    return (own + ':' if own else '') + f'{directory}/node_modules/.bin:{SYSTEM_PATH}'


def exec_start(s, directory, logs):
    """(ExecStart, PATH) of a Node or static service that uses one of the new settings, or None for the way it always was."""
    if s['runtime'] == 'static':
        root = directory if s['static_dir'] in (None, '.') else os.path.join(directory, s['static_dir'])
        words = ['/usr/bin/python3', '-sEB', os.path.join(static_lib(), 'ats_static.py'), '--port', str(s['port']), '--root', root, '--log', logs + '/access.log']
        words += (['--hide', ','.join(HIDE)] if root == directory else []) + (['--app'] if s.get('build_command') else [])
        return quoted(words), SYSTEM_PATH
    if not s.get('start_command') and not s.get('node'):
        return None
    words = command(s['start_command']) if s.get('start_command') else ['npm', 'start']
    return '/usr/bin/env ' + quoted(words), search_path(s, directory)     # env looks for the program in the PATH of the unit, which systemd itself does not


def static_lib():
    return os.environ.get('ATS_STATIC_LIB') or '/usr/local/lib/ats/static'


def install_static(a):
    """Put the web server of static sites where the service user can read it. True when it is new or changed."""
    with open(ats_static.__file__) as stream:
        text = stream.read()
    target = os.path.join(static_lib(), 'ats_static.py')
    try:
        with open(target) as stream:
            if stream.read() == text:
                return False
    except OSError:
        pass
    _shared(static_lib())
    runtime.atomic(target, text, 0o644)
    return True


def _shared(path):
    """A folder of root's that everyone can read, whatever the umask is."""
    missing = []
    while not os.path.isdir(path):
        missing.append(path)
        path = os.path.dirname(path)
    for each in reversed(missing):
        os.mkdir(each)
        os.chmod(each, 0o755)


def adopt(a, old, new):
    """Record the settings of `new` and write its unit when that differs. Returns the unit there was, for unadopt(), or None.
    A unit someone edited by hand keeps everything but the lines of these settings; when it has no such line, nothing changes."""
    name = old['name']
    if all((old.get(k) or None) == (new.get(k) or None) for k in _kept(new)):
        return None
    path, previous = a._unit_path(name), None
    try:
        with open(path) as stream:
            current = stream.read()
    except OSError:
        current = None
    wanted = runtime.unit(a, new)
    if current is not None and not runtime.ats_written(a, old, current):
        wanted = runtime.edit_unit(a, old, new, current, [k for k in FIELDS if old.get(k) != new.get(k)])
        if isinstance(wanted, list):
            raise a.ServiceOpError(f"The systemd unit of {name} was changed by hand, so ATS cannot change how it is started. Change {path} yourself, or delete it and "
                                   'redeploy the service to get a new one.', 'conflict')
    if current != wanted:
        if current is not None:
            runtime.backup_unit(a, name, current)
        runtime.atomic(path, wanted, 0o644)
        a.run_root(['systemctl', 'daemon-reload'])
        previous = current
    _store(a, name, new)
    return previous


def unadopt(a, old, previous):
    _store(a, old['name'], old)
    if previous is not None:
        runtime.atomic(a._unit_path(old['name']), previous, 0o644)
        a.run_root(['systemctl', 'daemon-reload'])


def _kept(s):
    return FIELDS + (('container_port',) if s['runtime'] == 'compose' else ())


def _store(a, name, s):
    runtime.sql(a, 'UPDATE services SET ' + ','.join(k + '=?' for k in _kept(s)) + ',updated_at=CURRENT_TIMESTAMP WHERE name=?', tuple(s.get(k) or None for k in _kept(s)) + (name,))


# ── which Node.js ──────────────────────────────────────────────────────────
def node_root():
    return os.environ.get('ATS_NODE_ROOT') or '/usr/local/lib/ats/node'


def _version(text):
    found = re.match(r'v?(\d+)(?:\.(\d+))?(?:\.(\d+))?', text.strip())
    return tuple(int(x or 0) for x in found.groups()) if found else None


def satisfies(version, wanted):
    """Does a Node version fit an "engines" range of npm? What cannot be read counts as fitting: this only helps, it must not get in the way."""
    have = _version(version)
    if not have or not isinstance(wanted, str):
        return True

    def fits(part):
        part = re.sub(r'\s+-\s+', ' - ', part.strip())
        dash = re.fullmatch(r'(\S+) - (\S+)', part)
        if dash:
            part = f'>={dash.group(1)} <={dash.group(2)}'
        part = re.sub(r'(>=|<=|>|<|=|\^|~)\s+', r'\1', part)
        for word in part.split():
            found = re.fullmatch(r'(>=|<=|>|<|=|\^|~)?v?(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(?:-[\w.]+)?', word)
            if not found:
                return True
            sign, *numbers = found.groups()
            given = [int(n) for n in numbers if n and n.isdigit()]
            if not given:
                continue
            low = tuple(given + [0] * (3 - len(given)))
            fixed = 1 if sign == '^' and low[0] else min(2, len(given)) if sign in ('^', '~') else len(given)
            high = tuple(list(low[:fixed - 1]) + [low[fixed - 1] + 1] + [0] * (3 - fixed))
            if not {'>=': have >= low, '>': have >= high if len(given) < 3 else have > low, '<': have < low, '<=': have < high,
                    None: low <= have < high, '=': low <= have < high, '^': low <= have < high, '~': low <= have < high}[sign]:
                return False
        return True
    return any(fits(part) for part in wanted.split('||'))


def _json(path):
    try:
        with open(path, encoding='utf-8') as stream:
            value = json.load(stream)
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


FRAMEWORKS = ('next', 'vite', 'astro', 'nuxt', '@sveltejs/kit', '@angular/cli', '@react-router/dev', '@remix-run/dev', '@nestjs/core', 'gatsby', '@docusaurus/core')


def engines(directory):
    """[(what, range)]: which Node.js the app and its framework ask for, from package.json, the lock file and what is installed."""
    package = _json(os.path.join(directory, 'package.json'))
    out = [('this app', (package.get('engines') or {}).get('node'))] if isinstance(package.get('engines'), dict) else []
    locked = _json(os.path.join(directory, 'package-lock.json')).get('packages')
    for name in FRAMEWORKS:
        entry = locked.get('node_modules/' + name) if isinstance(locked, dict) else None
        entry = entry if isinstance(entry, dict) else _json(os.path.join(directory, 'node_modules', name, 'package.json'))
        if isinstance(entry.get('engines'), dict):
            out.append((f"{name} {entry.get('version', '')}".strip(), entry['engines'].get('node')))
    return [(what, wanted) for what, wanted in out if isinstance(wanted, str)]


def system_node():
    program = shutil.which('node', path=SYSTEM_PATH)                             # the one the app would get, whatever ATS itself was started with
    if not program:
        return None
    try:
        done = subprocess.run([program, '--version'], capture_output=True, text=True, timeout=20)
        return done.stdout.strip() if done.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def installed_nodes():
    """{major: version} of the Node.js versions ATS installed."""
    try:
        return {leaf: open(os.path.join(node_root(), leaf, 'version')).read().strip() for leaf in sorted(os.listdir(node_root())) if re.fullmatch(r'\d{2}', leaf) and os.path.isfile(os.path.join(node_root(), leaf, 'version'))}
    except OSError:
        return {}


def lacking(directory):
    """What to tell someone whose server has no Node.js that fits this app, or None."""
    asked, system = engines(directory), system_node()
    fits = lambda version: version and all(satisfies(version, wanted) for _, wanted in asked)
    if fits(system) or any(fits(version) for version in installed_nodes().values()):
        return None
    what, wanted = next(((x, w) for x, w in asked if system and not satisfies(system, w)), ('this app', None))
    return ((f"{what[0].upper() + what[1:]} needs Node.js {wanted}, and this server has {system}. " if system and wanted else 'Node.js is not installed on this server. ') +
            'Install Node.js for newer apps with the button in the Monitor (in the deploy dialog and in the Configuration of a service). The services that run now keep the one they have.')


def choose_node(a, s, directory):
    """Which Node.js runs this service: the server's own when it is new enough, else one ATS installed. Sets s['node']; True when it changed."""
    before, asked, system, own = s.get('node'), engines(directory), system_node(), installed_nodes()
    fits = lambda version: version and all(satisfies(version, wanted) for _, wanted in asked)
    if fits(system):
        s['node'] = None
    else:
        s['node'] = next((major for major, version in sorted(own.items(), reverse=True) if fits(version)), None)
        if not s['node']:
            raise a.ServiceOpError(lacking(directory) or 'Node.js is not installed on this server', 'conflict')
    if (before or None) != s['node']:
        runtime.log(a, f"Using Node.js {own[s['node']]}, which ATS installed" if s['node'] else f"Using this server's Node.js {system}")
        return True
    return False


def node_major():
    return NODE_MAJOR_ARMV7 if platform.machine().startswith('armv7') else NODE_MAJOR


def install_node(a, say=lambda text: None):
    """Node.js from nodejs.org, checked against its list of checksums, in a folder of ATS's own. The server's Node.js stays as it is."""
    import urllib.error
    import urllib.request
    major = node_major()
    machine = {'x86_64': 'x64', 'aarch64': 'arm64', 'armv7l': 'armv7l'}.get(platform.machine())
    if not machine:
        raise a.ServiceOpError(f'nodejs.org has no Node.js for this kind of processor ({platform.machine()})', 'unsupported')
    base = f'{NODE_SITE}/latest-v{major}.x'

    def fetch(name, limit, out=None):
        try:
            with urllib.request.urlopen(urllib.request.Request(f'{base}/{name}', headers={'User-Agent': 'ats'}), timeout=60) as answer:
                if out is None:
                    return answer.read(limit)
                digest, size = hashlib.sha256(), 0
                while block := answer.read(1024 * 1024):
                    size += len(block)
                    if size > limit:
                        raise a.ServiceOpError('nodejs.org sent more than a Node.js can be')
                    digest.update(block)
                    out.write(block)
                return digest.hexdigest()
        except (urllib.error.URLError, OSError) as error:
            raise a.ServiceOpError(f"nodejs.org could not be reached ({getattr(error, 'reason', error)})") from None
    listed = fetch('SHASUMS256.txt', 65536).decode('ascii', 'replace')
    found = re.search(rf'^([0-9a-f]{{64}})  (node-(v{major}\.\d+\.\d+)-linux-{machine}\.tar\.xz)$', listed, re.M)
    if not found:
        raise a.ServiceOpError(f'nodejs.org lists no Node.js {major} for {machine}')
    checksum, name, version = found.groups()
    target = os.path.join(node_root(), str(major))
    if installed_nodes().get(str(major)) == version:
        return {'version': version, 'already': True}
    _shared(node_root())
    say(f'Downloading Node.js {version} from nodejs.org')
    with tempfile.TemporaryDirectory(prefix='.node-', dir=node_root()) as scratch:
        archive = os.path.join(scratch, name)
        with open(archive, 'wb') as out:
            if fetch(name, 200 * 1024 * 1024, out) != checksum:
                raise a.ServiceOpError('The Node.js that arrived does not match its checksum, so it was not used')
        with tarfile.open(archive) as tar:
            tar.extractall(scratch, filter='tar')
        fresh = os.path.join(scratch, name.removesuffix('.tar.xz'))
        for root, folders, files in os.walk(fresh):
            for leaf in folders + files:
                os.lchown(os.path.join(root, leaf), 0, 0)
        os.lchown(fresh, 0, 0)
        os.chmod(fresh, 0o755)
        with open(os.path.join(fresh, 'version'), 'w') as out:
            out.write(version + '\n')
        os.chmod(os.path.join(fresh, 'version'), 0o644)
        if os.path.isdir(target):
            os.rename(target, os.path.join(scratch, 'old'))
        os.rename(fresh, target)
    return {'version': version, 'already': False}


# ── installing and building ────────────────────────────────────────────────
def with_env(a, s, directory, words, nice=False):
    """`words` with the environment of the service: from its file, so that no value shows in a log or a list of processes."""
    script = 'ATS_DATABASE_DIR="$2"; export ATS_DATABASE_DIR; set -a; [ ! -f ./.ats.env ] || . ./.ats.env; set +a; PATH="$1"; export PATH; shift 2; exec "$@"'
    return ['sh', '-c', script, 'ats', search_path(s, directory), runtime.paths(a, s)[1]] + (['nice', '-n', '10'] if nice else []) + words


def _node(a, s, directory):
    """Install what a Node app or a static site with a build needs."""
    if not os.path.isfile(os.path.join(directory, 'package.json')):
        raise ValueError(('A static site with a build command' if s['runtime'] == 'static' else 'Node runtime') + ' requires package.json')
    choose_node(a, s, directory)
    present = lambda *names: any(os.path.isfile(os.path.join(directory, name)) for name in names)
    program = lambda name: shutil.which(name, path=search_path(s, directory))
    everything = bool(s.get('build_command'))                 # build tools are development dependencies
    if everything and present('pnpm-lock.yaml') and program('pnpm'):
        argv = ['pnpm', 'install', '--frozen-lockfile']
    elif everything and present('yarn.lock') and not present('package-lock.json') and program('yarn'):
        argv = ['yarn', 'install', '--frozen-lockfile']
    else:
        if everything and present('pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'bun.lockb') and not present('package-lock.json'):
            runtime.log(a, 'This app was locked with another package manager that this server does not have. npm is used and picks the versions itself.', 'warn')
        argv = ['npm', 'ci' if present('package-lock.json') else 'install', '--include=dev' if everything else '--omit=dev', '--no-audit', '--no-fund']
    install = lambda: runtime.user(a, with_env(a, s, directory, argv), directory, timeout=1800, stream=True)
    install()
    if choose_node(a, s, directory):                          # without a lock file, only now is it known which framework version came
        install()


def _python(a, s, directory):
    python = os.path.join(directory, 'venv', 'bin', 'python')
    if s.get('app_server') == 'asgi':
        runtime.user(a, [python, '-m', 'pip', 'install', 'uvicorn', 'uvicorn-worker', 'websockets'], directory, stream=True)


def features(s):
    """Which of FEATURES a service needs."""
    return {x for x, used in (('static', s['runtime'] == 'static'), ('build', s.get('build_command') or s.get('start_command')), ('asgi', s.get('app_server') == 'asgi'), ('compose', s['runtime'] == 'compose'), ('private', ats_gate.known(s)), ('store', str(s.get('repo_url')).startswith('ats-app:'))) if used}


def new_style(s):
    return any(s.get(key) for key in FIELDS) or s['runtime'] == 'static'


def prepare(a, s, directory):
    """Everything between the code and an app that can start, in `directory`. The runtime calls it for a service with one of the new settings."""
    if s['runtime'] in BUILT:
        if s['runtime'] == 'node' or s.get('build_command'):
            _node(a, s, directory)
        if s['runtime'] == 'static':
            install_static(a)
    elif s['runtime'] == 'python':
        _python(a, s, directory)
    if s.get('build_command'):
        before = _untracked(a, directory)
        runtime.step(a, 'compile', lambda: runtime.user(a, with_env(a, s, directory, command(s['build_command']), nice=True), directory, timeout=3600, stream=True))
        made = sorted(set(_untracked(a, directory)) - set(before))
        if s['runtime'] in BUILT:
            made = sorted(set(made) | set(made_before(directory)))
            _write(a, os.path.join(directory, RECORD), json.dumps({'made': [m for m in made if os.path.lexists(os.path.join(directory, m))]}))
    if s['runtime'] == 'static':
        root = os.path.join(directory, s['static_dir'])
        if not os.path.isfile(os.path.join(root, 'index.html')):
            there = [x for x in ('dist', 'build', 'out', 'public', 'www', '_site') if os.path.isfile(os.path.join(directory, x, 'index.html'))]
            raise a.ServiceOpError(f"There is no index.html in {'the repository' if s['static_dir'] == '.' else s['static_dir'] + '/ after the build'}, so there is nothing to serve." +
                                   (f" There is one in {there[0]}/: choose that as the folder with the built files." if there else ''))


def _write(a, path, text):
    runtime.atomic(path, text)
    shutil.chown(path, user=a.SERVICE_USER, group=a.SERVICE_GROUP)


def _untracked(a, directory):
    """What is in the folder and not in the repository, files in new folders not one by one."""
    if not os.path.isdir(os.path.join(directory, '.git')):
        return []
    listed = runtime.user(a, ['git', 'ls-files', '-z', '--others', '--directory', '--no-empty-directory'], directory, timeout=60).split('\0')
    return [os.path.normpath(x) for x in listed if x and x.split('/')[0] not in runtime.REBUILT | {RECORD}]


def made_before(directory):
    """What the last build made in a code folder (dist, .next, ...): it is made again from the code, so it is neither data nor worth copying."""
    made = _json(os.path.join(directory, RECORD)).get('made')
    return [m for m in made if isinstance(m, str) and m and not m.startswith('/') and '..' not in m.split('/')] if isinstance(made, list) else []


def is_built(path, made):
    return any(path == m or path.startswith(m + '/') for m in made)


# ── a new version beside the running one ───────────────────────────────────
def staged(s):
    return bool(s['runtime'] in BUILT and s.get('build_command'))


def settings_files(a, old, new):
    """Take the environment files along, also ones made by hand, which a build reads (.env.production and the like)."""
    for leaf in os.listdir(old) if os.path.isdir(old) else ():
        source, target = os.path.join(old, leaf), os.path.join(new, leaf)
        if leaf.startswith(('.env', '.ats.env', '.ats.docker.env')) and os.path.isfile(source) and not os.path.islink(source) and not os.path.lexists(target):
            shutil.copy2(source, target)
            shutil.chown(target, user=a.SERVICE_USER, group=a.SERVICE_GROUP)


class Staged:
    """A new version, installed and built in a folder of its own while the old one serves. swap() puts what was made into the service's
    folder, whose code git has moved to the same commit by then; undo() puts the old things back; clean() removes what is left."""

    def __init__(self, a, s, directory, commit):
        self.a, self.s, self.directory, self.commit = a, s, directory, commit
        self.was_node = s.get('node')
        self.beside = os.path.join(os.path.dirname(directory), f".{s['name']}.build-{secrets.token_hex(4)}")
        self.old, self.moved, self.recorded = self.beside + '-old', [], None

    def build(self):
        a = self.a
        for leaf in os.listdir(os.path.dirname(self.directory)):                 # of an update that lost its power
            if leaf.startswith(f".{self.s['name']}.build-"):
                shutil.rmtree(os.path.join(os.path.dirname(self.directory), leaf), ignore_errors=True)
        try:
            os.mkdir(self.beside, 0o750)                                         # by root: the folder above is not the service user's
            shutil.chown(self.beside, user=a.SERVICE_USER, group=a.SERVICE_GROUP)
            runtime.user(a, ['git', 'clone', '--quiet', '--no-checkout', self.directory, '.'], self.beside)
            runtime.user(a, ['git', 'fetch', '--quiet', 'origin', self.commit], self.beside) if not self._has() else None
            runtime.user(a, ['git', 'checkout', '--quiet', '--detach', self.commit], self.beside)
            settings_files(a, self.directory, self.beside)
            prepare(a, self.s, self.beside)
        except BaseException:
            self.clean()
            raise
        return self

    def _has(self):
        try:
            runtime.user(self.a, ['git', 'cat-file', '-e', self.commit + '^{commit}'], self.beside, timeout=30)
            return True
        except self.a.ServiceOpError:
            return False

    def swap(self):
        os.mkdir(self.old, 0o700)                                                # beside it too, so that everything here is a rename
        fresh, last = made_before(self.beside), made_before(self.directory)
        self.recorded = _read(os.path.join(self.directory, RECORD))
        for relative in sorted(set(fresh + last + ['node_modules'])):
            here, new, kept = (os.path.join(base, relative) for base in (self.directory, self.beside, self.old))
            if os.path.lexists(here) and (os.path.lexists(new) or relative in last):
                os.makedirs(os.path.dirname(kept), exist_ok=True)
                os.rename(here, kept)
                self.moved.append((here, kept))
            if os.path.lexists(new):
                os.makedirs(os.path.dirname(here), exist_ok=True)
                os.rename(new, here)
                self.moved.append((None, here))
        _write(self.a, os.path.join(self.directory, RECORD), json.dumps({'made': fresh}))

    def undo(self):
        for before, now in reversed(self.moved):
            if before is None:
                shutil.rmtree(now) if os.path.isdir(now) and not os.path.islink(now) else os.path.lexists(now) and os.unlink(now)
            else:
                os.rename(now, before)
        if self.moved:
            _write(self.a, os.path.join(self.directory, RECORD), self.recorded or '{}')
        self.moved = []
        self.s['node'] = self.was_node

    def clean(self):
        for path in (self.beside, self.old):
            shutil.rmtree(path, ignore_errors=True)


def _read(path):
    try:
        with open(path) as stream:
            return stream.read()
    except OSError:
        return None
