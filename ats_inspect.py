"""Look at a repository before it is deployed: which runtime it needs, which port it listens on, and what database it uses.

The deploy dialog calls `repo.inspect` with the repository and branch. ATS clones it shallowly, as the service user (so the
same git and gh credentials apply as for the real deploy), into a temporary folder, reads a bounded number of small text files,
and deletes the clone. Nothing in the repository is run.

What it reports, each with the file and line it came from so the person can check it:
  runtime        docker (a Dockerfile), node (package.json), python (requirements.txt, pyproject.toml, Pipfile, app.py) or
                 static (a framework that builds to plain files, or an index.html)
  framework, app the framework, and how ATS would build and start it: build_command, start_command, static_dir, app_server, workers
  ports          ports the code or its config names: Dockerfile EXPOSE, app.run(port=...), uvicorn/gunicorn binds,
                 PORT= in .env examples, listen(3000)
  container_port for docker: the port to map (the first EXPOSE)
  database       the engine (sqlite, postgres, mysql, mongodb, redis) and whether it looks local (a file on this server) or
                 remote (a URL pointing elsewhere), plus the variable it is read from when there is one

For Python and Node services ATS chooses the port itself (gunicorn --bind and PORT); a port the code names is a hint, and a
fixed one that is not read from PORT is reported so the person knows the app may ignore ATS's choice.
"""
import os
import re
import shutil
import tempfile

SKIP_DIRS = {'.git', 'node_modules', 'venv', '.venv', 'env', '__pycache__', 'dist', 'build', '.next', 'vendor', 'target', 'site-packages'}
TEXT_EXT = {'.py', '.js', '.mjs', '.cjs', '.ts', '.json', '.toml', '.cfg', '.ini', '.yml', '.yaml', '.env', '.example', '.sample',
            '.txt', '.conf', '.sh', ''}
MAX_FILES = 400
MAX_BYTES = 256 * 1024
MAX_DEPTH = 4

PORT_PATTERNS = [
    ('dockerfile', re.compile(r'^\s*EXPOSE\s+(\d{2,5})', re.I | re.M)),
    ('flask', re.compile(r'\.run\([^)\n]*\bport\s*=\s*(\d{2,5})')),
    ('uvicorn', re.compile(r'uvicorn[^\n]*?(?:--port[ =]|port\s*=\s*)(\d{2,5})')),
    ('gunicorn', re.compile(r'(?:--bind|-b|bind\s*=)\s*["\']?(?:[\w.\-]*|\[[:\w]*\]):(\d{2,5})')),
    ('env', re.compile(r'^[ \t]*(?:export[ \t]+)?PORT\s*=\s*["\']?(\d{2,5})', re.M)),
    ('node', re.compile(r'\.listen\(\s*(\d{2,5})')),
    ('node', re.compile(r'process\.env\.PORT\s*(?:\|\||\?\?)\s*(\d{2,5})')),
    ('python', re.compile(r'os\.(?:environ\.get|getenv)\(\s*["\']PORT["\']\s*,\s*["\']?(\d{2,5})')),
]
READS_PORT = re.compile(r'process\.env\.PORT|os\.(?:environ(?:\.get)?|getenv)\(?\s*\[?["\']PORT["\']')

DB_URL = re.compile(r'\b(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|sqlite)(?:\+\w+)?://([^\s"\'`]*)', re.I)
DB_ENV = re.compile(r'^[ \t]*(?:export[ \t]+)?([A-Z0-9_]*(?:DATABASE|DB|MONGO|REDIS|POSTGRES|MYSQL)[A-Z0-9_]*)\s*=\s*["\']?([^\s"\'#]*)', re.M)
SQLITE_CODE = re.compile(r'sqlite3\.connect\(\s*["\']?([^"\')\s]*)|["\']([\w./-]+\.(?:db|sqlite3?|sqlite))["\']|better-sqlite3|sequelize[^\n]*sqlite', re.I)
ENGINES = {'postgres': 'postgres', 'postgresql': 'postgres', 'mysql': 'mysql', 'mariadb': 'mysql', 'mongodb': 'mongodb',
           'mongodb+srv': 'mongodb', 'redis': 'redis', 'rediss': 'redis', 'sqlite': 'sqlite'}
LOCAL_HOSTS = ('localhost', '127.0.0.1', '::1', '[::1]', '0.0.0.0', '')


APP_OBJECT = re.compile(r'^(\w+)\s*(?::[^=\n]+)?=\s*(?:\w+\.)?(Flask|get_wsgi_application|Bottle|FastAPI|Starlette|Quart|get_asgi_application)\(', re.M)
APP_FACTORY = re.compile(r'^def\s+(create_app|make_app|app_factory)\(\s*(?:\)|[^)\n]*=[^)\n]*\))', re.M)          # callable without arguments
PROCFILE_APP = re.compile(r'\b(gunicorn|uvicorn|hypercorn)\b[^\n]*?\s([A-Za-z_][\w.]*:[A-Za-z_]\w*(?:\(\))?)')
ASGI = {'FastAPI', 'Starlette', 'Quart', 'get_asgi_application'}
APP_FILES = ['app.py', 'wsgi.py', 'main.py', 'server.py', 'run.py', 'application.py', 'index.py']


def _entrypoints(rel, text):
    """[(rank, module:object, source, asgi)] a Python file offers to gunicorn; the lowest rank is the best guess."""
    name = os.path.basename(rel)
    if name == 'Procfile':
        return [(0, m.group(2), f'{rel}:{_line(text, m.start())}', m.group(1) != 'gunicorn' or 'uvicorn' in m.group(0)) for m in PROCFILE_APP.finditer(text)]
    parts = rel[:-3].split(os.sep) if rel.endswith('.py') else []
    if not parts or len(parts) > 3 or not all(p.isidentifier() for p in parts) or name.startswith(('test_', 'conftest')) or 'tests' in parts:
        return []
    module = '.'.join(parts[:-1] if parts[-1] == '__init__' and len(parts) > 1 else parts)
    rank = 10 * len(parts) + (APP_FILES.index(name) if name in APP_FILES else 8)
    # Django makes both wsgi.py and asgi.py: the first is the one a site without WebSockets wants.
    found = [(rank + (0 if m.group(1) in ('app', 'application') else 1) + (2 if m.group(2) == 'get_asgi_application' else 0), f'{module}:{m.group(1)}', f'{rel}:{_line(text, m.start())}', m.group(2) in ASGI)
             for m in APP_OBJECT.finditer(text)]
    return found or [(rank + 5, f'{module}:{m.group(1)}()', f'{rel}:{_line(text, m.start())}', bool(re.search(r'\b(?:FastAPI|Starlette|Quart)\(', text))) for m in APP_FACTORY.finditer(text)]


def _files(root):
    count = 0
    root = os.path.realpath(root)
    for directory, dirs, files in os.walk(root):
        depth = directory[len(root):].count(os.sep)
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith('.') and depth < MAX_DEPTH)
        for name in sorted(files):
            path = os.path.join(directory, name)
            ext = os.path.splitext(name)[1].lower()
            if name not in ('Dockerfile', 'Procfile', '.env', '.env.example', '.env.sample', 'docker-compose.yml', 'compose.yaml') \
                    and ext not in TEXT_EXT:
                continue
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            try:
                if os.path.getsize(path) > MAX_BYTES:
                    continue
                with open(path, 'r', encoding='utf-8', errors='replace') as f:
                    text = f.read()
            except OSError:
                continue
            count += 1
            yield os.path.relpath(path, root), text
            if count >= MAX_FILES:
                return


# ── frameworks ────────────────────────────────────────────────────────────
DEV_SERVER = re.compile(r'^\s*(?:npx\s+)?(?:vite(?:\s+(?:dev|serve|preview)\b.*)?|react-scripts\s+start|vue-cli-service\s+serve|astro\s+(?:dev|start|preview)|next\s+dev|nuxt\s+(?:dev|preview)|ng\s+serve|gatsby\s+(?:develop|serve)|'
                        r'webpack(?:-dev-server|\s+serve)|docusaurus\s+(?:start|serve)|vitepress\s+(?:dev|serve)|parcel|remix\s+dev|react-router\s+dev|eleventy\s+--serve|nodemon|serve)\b')
WEBSOCKETS = re.compile(r'@\w+\.websocket\(|\bWebSocket(?:Route)?\b|\bwebsocket_route\b|python-socketio|import socketio')


def _read(root, *names):
    """The text of the first of these files there is, or ''."""
    for name in names:
        path = os.path.join(root, name)
        try:
            if os.path.isfile(path) and not os.path.islink(path) and os.path.getsize(path) <= MAX_BYTES:
                with open(path, encoding='utf-8', errors='replace') as f:
                    return f.read()
        except OSError:
            pass
    return ''


def _configs(name):
    return [f'{name}.config.{ext}' for ext in ('js', 'mjs', 'ts', 'cjs', 'mts')]


def node_app(root):
    """What a package.json is: {framework, runtime: node|static, build_command, start_command, static_dir, note}. Nothing in it is run."""
    import json
    try:
        package = json.loads(_read(root, 'package.json') or '{}')
    except ValueError:
        return None
    if not isinstance(package, dict):
        return None
    wanted = {}
    for key in ('devDependencies', 'dependencies'):
        if isinstance(package.get(key), dict):
            wanted.update(package[key])
    scripts = {k: v for k, v in (package.get('scripts') or {}).items() if isinstance(v, str)} if isinstance(package.get('scripts'), dict) else {}
    start = scripts.get('start', '')
    own_start = bool(start) and not DEV_SERVER.match(start)

    def build(command):
        return 'npm run build' if scripts.get('build') else command

    def static(framework, command, folder, note=None):
        return dict(framework=framework, runtime='static', build_command=build(command), start_command=None, static_dir=folder, note=note)

    def node(framework, command, start_command, note=None):
        return dict(framework=framework, runtime='node', build_command=build(command), start_command=start_command, static_dir=None, note=note)

    def out_dir(default, *files):
        found = re.search(r'\boutDir\s*:\s*["\'](?:\./)?([\w./-]+)["\']', _read(root, *files))
        return found.group(1).rstrip('/') if found and '..' not in found.group(1) else default

    if 'next' in wanted:
        config = _read(root, *_configs('next'))
        if re.search(r'\boutput\s*:\s*["\']export["\']', config):
            return static('Next.js (static export)', 'next build', 'out')
        plain = not own_start or re.search(r'\bnext\s+start\b', start)
        return node('Next.js', 'next build', 'next start -H 127.0.0.1' if plain else None)
    if 'nuxt' in wanted:
        if re.search(r'nuxt\s+generate', scripts.get('build', '')):
            return static('Nuxt (static)', 'nuxt generate', '.output/public')
        return node('Nuxt', 'nuxt build', 'node .output/server/index.mjs')
    if '@sveltejs/kit' in wanted:
        if '@sveltejs/adapter-static' in wanted:
            return static('SvelteKit (static)', 'vite build', 'build')
        return node('SvelteKit', 'vite build', 'node build', None if '@sveltejs/adapter-node' in wanted else
                    'SvelteKit needs @sveltejs/adapter-node to run on a server of your own (or adapter-static for plain files). This repository has neither, so the start will fail.')
    if '@react-router/dev' in wanted or '@remix-run/dev' in wanted:
        name = 'React Router' if '@react-router/dev' in wanted else 'Remix'
        if re.search(r'\bssr\s*:\s*false', _read(root, *_configs('react-router'), *_configs('vite'))):
            return static(name + ' (static)', 'react-router build', 'build/client')
        return node(name, 'react-router build' if name == 'React Router' else 'remix vite:build', None if own_start else ('react-router-serve' if name == 'React Router' else 'remix-serve') + ' ./build/server/index.js')
    if 'astro' in wanted:
        if '@astrojs/node' in wanted:
            return node('Astro', 'astro build', None if own_start else 'node ./dist/server/entry.mjs')
        return static('Astro', 'astro build', out_dir('dist', *_configs('astro')))
    if '@angular/cli' in wanted or '@angular/build' in wanted:
        try:
            projects = json.loads(_read(root, 'angular.json') or '{}').get('projects') or {}
        except (ValueError, AttributeError):
            projects = {}
        name = next(iter(projects), package.get('name') or 'app')
        if '@angular/ssr' in wanted:
            return node('Angular', 'ng build', f'node dist/{name}/server/server.mjs')
        return static('Angular', 'ng build', f'dist/{name}/browser')
    if '@docusaurus/core' in wanted:
        return static('Docusaurus', 'docusaurus build', 'build')
    if 'gatsby' in wanted:
        return static('Gatsby', 'gatsby build', 'public')
    if 'react-scripts' in wanted and not own_start:
        return static('Create React App', 'react-scripts build', 'build')
    if '@vue/cli-service' in wanted and not own_start:
        return static('Vue CLI', 'vue-cli-service build', 'dist')
    if '@11ty/eleventy' in wanted and not own_start:
        return static('Eleventy', 'eleventy', '_site')
    if '@nestjs/core' in wanted:
        return node('NestJS', 'nest build', 'node dist/main')
    if 'vite' in wanted and not own_start:
        root_of = re.search(r'^\s*root\s*:\s*["\'](?:\./)?([\w./-]+)["\']', _read(root, *_configs('vite')), re.M)
        folder = out_dir('dist', *_configs('vite'))
        return static('Vite', 'vite build', (root_of.group(1).strip('/') + '/' + folder) if root_of and root_of.group(1).strip('./') and '..' not in root_of.group(1) else folder)
    if own_start or package.get('main') or os.path.isfile(os.path.join(root, 'server.js')):
        main = package.get('main')
        fallback = 'node server.js' if os.path.isfile(os.path.join(root, 'server.js')) else f'node {main}' if isinstance(main, str) and re.fullmatch(r'[\w./-]+', main) and not main.startswith('-') else None
        return dict(framework=None, runtime='node', build_command='npm run build' if scripts.get('build') else None,
                    start_command=None if own_start or (start and not fallback) else fallback, static_dir=None, note=None)
    return None


def static_folder(root, names):
    """The folder of a site that is plain files already, or None."""
    return next((folder for folder in ('.', 'public', 'www', 'site', 'dist', 'docs') if (folder == '.' or folder in names) and os.path.isfile(os.path.join(root, folder, 'index.html'))), None)


def _line(text, index):
    return text.count('\n', 0, index) + 1


def _host_of(rest):
    """The host part of the rest of a database URL (user:pass@host:port/db), without credentials."""
    host = rest.split('/', 1)[0].rsplit('@', 1)[-1]
    if host.startswith('['):
        return host.split(']', 1)[0] + ']'
    return host.split(':', 1)[0].lower()


def inspect_tree(root):
    root = os.path.realpath(root)
    names = set()
    for entry in os.listdir(root):
        names.add(entry)
    app = node_app(root) if 'package.json' in names else None
    runtime = ('docker' if 'Dockerfile' in names else app['runtime'] if app else 'node' if 'package.json' in names else
               'python' if names & {'requirements.txt', 'pyproject.toml', 'Pipfile', 'app.py', 'wsgi.py', 'main.py', 'manage.py', 'setup.py'} else None)
    if 'package.json' in names and not app and 'Dockerfile' not in names and names & {'requirements.txt', 'pyproject.toml', 'Pipfile'}:
        runtime = 'python'                                   # its package.json only holds tools, such as a CSS build
    plain = static_folder(root, names) if runtime is None else None
    if plain:
        runtime, app = 'static', dict(framework='Plain HTML', runtime='static', build_command=None, start_command=None, static_dir=plain, note=None)
    import ats_compose
    compose = ats_compose.look(root)
    # A Compose file that only starts a database for development does not make the app a Compose app: it has to hold the website.
    if compose and compose['web'] and ('Dockerfile' not in names or len(compose['services']) > 1) and next(x for x in compose['services'] if x['name'] == compose['web'])['ports']:
        runtime = 'compose'
    ports, databases, reads_port, entries, sockets = [], [], False, [], False
    for rel, text in _files(root):
        entries += _entrypoints(rel, text)
        sockets = sockets or bool(rel.endswith(('.py', '.txt')) and WEBSOCKETS.search(text))
        if READS_PORT.search(text):
            reads_port = True
        for kind, pattern in PORT_PATTERNS:
            if kind == 'dockerfile' and os.path.basename(rel) != 'Dockerfile':
                continue
            if kind == 'env' and not os.path.basename(rel).startswith(('.env', 'env')) and os.path.basename(rel) != 'Procfile':
                continue
            for m in pattern.finditer(text):
                port = int(m.group(1))
                if 1 <= port <= 65535 and not any(p['port'] == port and p['kind'] == kind for p in ports):
                    ports.append({'port': port, 'kind': kind, 'source': f'{rel}:{_line(text, m.start())}'})
        for m in DB_URL.finditer(text):
            scheme = m.group(1).lower()
            engine = ENGINES.get(scheme, scheme)
            if engine == 'sqlite':
                databases.append({'engine': 'sqlite', 'local': True, 'source': f'{rel}:{_line(text, m.start())}'})
                continue
            host = _host_of(m.group(2))
            if '${' in host or host.startswith(('$', '{', '<')):
                local = None
            else:
                local = host in LOCAL_HOSTS
            databases.append({'engine': engine, 'local': local, 'host': host if local is False else None,
                              'source': f'{rel}:{_line(text, m.start())}'})
        if os.path.basename(rel).startswith(('.env', 'env.', 'config')):
            for m in DB_ENV.finditer(text):
                value = m.group(2)
                if not DB_URL.match(value):
                    continue
                for d in databases:
                    if d['source'] == f'{rel}:{_line(text, m.start(1))}':
                        d['variable'] = m.group(1)
        for m in SQLITE_CODE.finditer(text):
            if rel.endswith(('.json', '.lock', '.txt')) and 'better-sqlite3' not in m.group(0):
                continue
            if not any(d['engine'] == 'sqlite' and d['source'].split(':')[0] == rel for d in databases):
                file = m.group(1) or m.group(2)
                databases.append({'engine': 'sqlite', 'local': True, 'file': file or None, 'source': f'{rel}:{_line(text, m.start())}'})
    # One line per engine: the first piece of evidence, with whether every sighting agrees on local/remote.
    summary = {}
    for d in databases:
        cur = summary.setdefault(d['engine'], dict(d))
        if cur is not d and cur.get('local') != d.get('local'):
            if cur.get('local') is None:
                cur.update({k: d.get(k) for k in ('local', 'host')})
            elif d.get('local') is not None:
                cur['mixed'] = True
        if d.get('variable') and not cur.get('variable'):
            cur['variable'] = d['variable']
    dbs = [] if runtime == 'compose' else list(summary.values())[:5]
    container = next((p['port'] for p in ports if p['kind'] == 'dockerfile'), None)
    fixed = [p for p in ports if p['kind'] in ('flask', 'node', 'uvicorn') and not reads_port]
    entries = sorted(entries) if runtime == 'python' else []
    own_config = 'worker_class' in _read(root, 'gunicorn.conf.py')           # it chooses its own way to run
    if runtime == 'python':
        asgi = bool(entries and entries[0][3] and not own_config)
        # One worker when the app holds WebSockets: with two, people who are connected to different ones do not see each other.
        app = dict(framework='ASGI app (FastAPI, Starlette, Quart)' if asgi else None, runtime='python', build_command=None, app_server='asgi' if asgi else None,
                   workers=(1 if sockets else 2) if asgi else None, note=None)
    if runtime in ('docker', 'compose'):
        app = None
    return {
        'runtime': runtime,
        'framework': app['framework'] if app else 'Docker Compose app' if runtime == 'compose' else None,
        'compose': compose,
        'app': app,
        'entrypoint': entries[0][1] if entries else None,
        'entrypoint_source': entries[0][2] if entries else None,
        'entrypoint_warning': 'No Flask, Django, FastAPI or other app object was found. ATS starts app:app (the object app in app.py) unless you name another.'
                              if runtime == 'python' and not entries else None,
        'ports': ports[:10],
        'container_port': container,
        'reads_port': reads_port,
        'fixed_port_warning': (f"The code listens on port {fixed[0]['port']} ({fixed[0]['source']}) and does not read PORT. "
                               "ATS starts Python apps with gunicorn on the port it chooses, so app.run() is not used; "
                               "a Node app should read process.env.PORT.") if fixed and runtime in ('python', 'node') and not (app or {}).get('app_server') else None,
        'databases': dbs,
        'database_mode': ('remote' if dbs and all(d.get('local') is False for d in dbs) else
                          'local' if any(d.get('local') for d in dbs) else None),
    }


def advice(s_storage, name, result):
    """Words for the deploy dialog: where a local database should live, or why a remote one is not backed up."""
    folder = os.path.join(s_storage, 'database', name) if s_storage and name else None
    lines = []
    if result.get('runtime') == 'compose':
        lines.append(f"Its volumes and data folders are kept in {folder or 'the database folder of the service'}, and ATS backs them up.")
    elif result.get('database_mode') == 'local' and folder:
        lines.append(f'Keep the database files in {folder} (the app sees it as ATS_DATABASE_DIR). It is the folder ATS backs '
                     'up and the only one besides the app folder the service may write to.')
    elif result.get('database_mode') == 'remote':
        lines.append('The database is on another host, so ATS will not back it up. Back it up where it runs.')
    if result.get('entrypoint_warning'):
        lines.append(result['entrypoint_warning'])
    if (result.get('app') or {}).get('note'):
        lines.append(result['app']['note'])
    if result.get('fixed_port_warning'):
        lines.append(result['fixed_port_warning'])
    return lines


def inspect_repo(a, repo_url, branch='main', name=None, storage=None, clone=None):
    """Clone shallowly as the service user, inspect, delete. `clone(argv, cwd)` is the runtime's git helper."""
    repo_url = a.validate_git_url(repo_url)
    branch = a.validate_branch(branch or 'main')
    parent = tempfile.mkdtemp(prefix='ats-inspect-')
    try:
        os.chmod(parent, 0o755)
        try:
            shutil.chown(parent, user=a.SERVICE_USER, group=a.SERVICE_GROUP)
        except (LookupError, PermissionError, OSError):
            pass
        target = os.path.join(parent, 'repo')
        clone(['git', 'clone', '--quiet', '--depth', '1', '--branch', branch, '--single-branch', '--', repo_url, target], parent)
        result = inspect_tree(target)
        result['advice'] = advice(storage, name, result)
        if (result['app'] or {}).get('runtime') == 'node' or (result['app'] or {}).get('build_command'):
            import ats_apps
            lacking = ats_apps.lacking(target)
            if lacking:
                result['node_missing'] = True
                result['advice'].append(lacking)
        if name and storage:
            result['database_dir'] = os.path.join(storage, 'database', name)
        return result
    finally:
        shutil.rmtree(parent, ignore_errors=True)
