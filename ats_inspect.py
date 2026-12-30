"""Look at a repository before it is deployed: which runtime it needs, which port it listens on, and what database it uses.

The deploy dialog calls `repo.inspect` with the repository and branch. ATS clones it shallowly, as the service user (so the
same git and gh credentials apply as for the real deploy), into a temporary folder, reads a bounded number of small text files,
and deletes the clone. Nothing in the repository is run.

What it reports, each with the file and line it came from so the person can check it:
  runtime        docker (a Dockerfile), node (package.json) or python (requirements.txt, pyproject.toml, Pipfile, app.py)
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
PROCFILE_APP = re.compile(r'\bgunicorn\b[^\n]*?\s([A-Za-z_][\w.]*:[A-Za-z_]\w*(?:\(\))?)')
ASGI = {'FastAPI', 'Starlette', 'Quart', 'get_asgi_application'}
APP_FILES = ['app.py', 'wsgi.py', 'main.py', 'server.py', 'run.py', 'application.py', 'index.py']


def _entrypoints(rel, text):
    """[(rank, module:object, source, asgi)] a Python file offers to gunicorn; the lowest rank is the best guess."""
    name = os.path.basename(rel)
    if name == 'Procfile':
        return [(0, m.group(1), f'{rel}:{_line(text, m.start())}', False) for m in PROCFILE_APP.finditer(text)]
    parts = rel[:-3].split(os.sep) if rel.endswith('.py') else []
    if not parts or len(parts) > 3 or not all(p.isidentifier() for p in parts) or name.startswith(('test_', 'conftest')) or 'tests' in parts:
        return []
    module = '.'.join(parts[:-1] if parts[-1] == '__init__' and len(parts) > 1 else parts)
    rank = 10 * len(parts) + (APP_FILES.index(name) if name in APP_FILES else 8)
    found = [(rank + (0 if m.group(1) in ('app', 'application') else 1), f'{module}:{m.group(1)}', f'{rel}:{_line(text, m.start())}', m.group(2) in ASGI)
             for m in APP_OBJECT.finditer(text)]
    return found or [(rank + 5, f'{module}:{m.group(1)}()', f'{rel}:{_line(text, m.start())}', False) for m in APP_FACTORY.finditer(text)]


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
    runtime = ('docker' if 'Dockerfile' in names else 'node' if 'package.json' in names else
               'python' if names & {'requirements.txt', 'pyproject.toml', 'Pipfile', 'app.py', 'wsgi.py', 'setup.py'} else None)
    ports, databases, reads_port, entries = [], [], False, []
    for rel, text in _files(root):
        entries += _entrypoints(rel, text)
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
    dbs = list(summary.values())[:5]
    container = next((p['port'] for p in ports if p['kind'] == 'dockerfile'), None)
    fixed = [p for p in ports if p['kind'] in ('flask', 'node', 'uvicorn') and not reads_port]
    entries = sorted(entries) if runtime == 'python' else []
    own_config = 'gunicorn.conf.py' in names
    return {
        'runtime': runtime,
        'entrypoint': entries[0][1] if entries else None,
        'entrypoint_source': entries[0][2] if entries else None,
        'entrypoint_warning': (f"{entries[0][1]} is an ASGI app (FastAPI, Starlette, Quart). ATS starts Python apps with gunicorn's normal workers, which "
                               "cannot run it: add uvicorn to requirements.txt and a gunicorn.conf.py with worker_class = 'uvicorn.workers.UvicornWorker'.")
                              if entries and entries[0][3] and not own_config else
                              'No Flask, Django or other WSGI app object was found. ATS starts app:app (the object app in app.py) unless you name another.'
                              if runtime == 'python' and not entries else None,
        'ports': ports[:10],
        'container_port': container,
        'reads_port': reads_port,
        'fixed_port_warning': (f"The code listens on port {fixed[0]['port']} ({fixed[0]['source']}) and does not read PORT. "
                               "ATS starts Python apps with gunicorn on the port it chooses, so app.run() is not used; "
                               "a Node app should read process.env.PORT.") if fixed and runtime != 'docker' else None,
        'databases': dbs,
        'database_mode': ('remote' if dbs and all(d.get('local') is False for d in dbs) else
                          'local' if any(d.get('local') for d in dbs) else None),
    }


def advice(s_storage, name, result):
    """Words for the deploy dialog: where a local database should live, or why a remote one is not backed up."""
    folder = os.path.join(s_storage, 'database', name) if s_storage and name else None
    lines = []
    if result.get('database_mode') == 'local' and folder:
        lines.append(f'Keep the database files in {folder} (the app sees it as ATS_DATABASE_DIR). It is the folder ATS backs '
                     'up and the only one besides the app folder the service may write to.')
    elif result.get('database_mode') == 'remote':
        lines.append('The database is on another host, so ATS will not back it up. Back it up where it runs.')
    if result.get('entrypoint_warning'):
        lines.append(result['entrypoint_warning'])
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
        if name and storage:
            result['database_dir'] = os.path.join(storage, 'database', name)
        return result
    finally:
        shutil.rmtree(parent, ignore_errors=True)
