"""Databases ATS makes and looks after, the way it does sites: create one, link it to services, open it to the outside, back it up,
bring it back, delete it. See docs/databases.md.

The engine is PostgreSQL from the distribution's packages, but its own instance: own data folder, port, socket and systemd unit
(ats-postgres). A PostgreSQL that was already on the server is never touched.

Who may do what (every database, here called d):
  d            holds the right to connect to the database d and nothing else. pg_hba.conf only lets a user into the database it
               shares this membership with, so a second rule stands behind the grants.
  d_own        owns everything in the database; nobody can sign in as it.
  d_rw, d_ro   what the read and write secret and the read-only secret sign in as (d_ro has no password until one is made).
  d_l<hex>     one per linked service, each with its own password, so one can be taken away without touching the others.
  d_adm        dumps and restores, with a password that exists only while one runs. Never the superuser: a dump is written by
               whoever holds a secret, and restoring runs what it contains.
  ats_admin    the superuser: only root on this server, over the Unix socket, never with a password.

Secrets are shown once. ATS keeps a SHA-256 of the web secrets (for ats_dbgate), PostgreSQL a SCRAM verifier. A linked service's
password is in that service's environment file, where the app needs it, and nowhere else.
"""
import contextlib
import fcntl
import glob
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time

import ats_manage_runtime as runtime
import ats_pgwire as pg
import ats_turn

NAME_RE = re.compile(r'[a-z][a-z0-9_-]{0,39}')
ID_RE = re.compile(r'[0-9a-f]{8}')
PG_RE = re.compile(r'[a-z][a-z0-9_]{0,39}_[0-9a-f]{4}')
VARIABLE_RE = re.compile(r'[A-Za-z_][A-Za-z0-9_]{0,63}')
OTHER_RE = re.compile(r'[^\x00-\x1f\x7f<>"]{1,64}')
POSTGRES, GATEWAY = 'ats-postgres', 'ats-db-gateway'
OS_USER, GATE_USER = 'postgres', 'ats-db'
FIRST_PORT, FIRST_GATE_PORT = 5433, 5480
LIMITS = {'seconds': (1, 60, 10), 'rows': (1, 10000, 1000)}
KEEP_NIGHTLY, KEEP_BEFORE_RESTORE, KEEP_SCHEDULED = 7, 3, 3
OPS = {'databases.' + x for x in ('list', 'setup', 'engine', 'create', 'rename', 'secret', 'limits', 'host', 'public', 'link', 'unlink', 'used_by',
                                  'backups', 'backup', 'backup.read', 'backup.delete', 'backup.test', 'backup.fetch', 'restore', 'revive', 'delete', 'where', 'where.set', 'rewind', 'rewind.set')}


ON = threading.local()             # .engine: the PostgreSQL that this thread means, when it is not the ordinary one


class DatabaseError(Exception):
    def __init__(self, message, code='validation'):
        super().__init__(message)
        self.code = code


# ── where things live ─────────────────────────────────────────────────────
def socket_dir():
    return (getattr(ON, 'engine', None) or {}).get('socket') or main_socket_dir()


def main_socket_dir():
    return os.environ.get('ATS_DB_SOCKET_DIR') or '/run/ats-postgres'


def gate_dir():
    return os.environ.get('ATS_DB_GATE_DIR') or '/usr/local/lib/ats-db'


def state_path():
    return os.environ.get('ATS_DB_STATE') or '/var/lib/ats-db/gateway.json'


def bindir(version=None):
    """The folder with PostgreSQL's server programs: a given major version's, or the newest here. None when there is none."""
    found = {}
    for path in glob.glob('/usr/lib/postgresql/*/bin/postgres') + [shutil.which('postgres', path='/usr/bin:/usr/local/bin:/usr/pgsql/bin') or '']:
        if not path or not os.path.isfile(os.path.join(os.path.dirname(path), 'initdb')):
            continue
        try:
            text = subprocess.run([path, '--version'], capture_output=True, text=True, timeout=10).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        match = re.search(r'\(PostgreSQL\) (\d+)', text)
        if match:
            found.setdefault(int(match.group(1)), os.path.dirname(path))
    if version is not None:
        return found.get(int(version))
    return found[max(found)] if found else None


def engine(a, cfg=None):
    """What config.yml says about the instance; {} before setup. Within on(), the port and folder are those of a set's own instance."""
    return dict(_main(a, cfg), **(getattr(ON, 'engine', None) or {}))


def _main(a, cfg=None):
    value = (a._ats_load_config_file() if cfg is None else cfg).get('databases')
    return dict(value) if isinstance(value, dict) else {}


@contextlib.contextmanager
def on(e):
    """Everything in this block talks to this instance (None: the ordinary one). A set of copies has one of its own (ats_copies.py)."""
    before = getattr(ON, 'engine', None)
    ON.engine = e
    try:
        yield
    finally:
        ON.engine = before


def at(a, d):
    """on() for the instance this database is in."""
    import ats_copies
    return on(ats_copies.engine_of(a, d['id']))


def _save_engine(a, **changes):
    cfg = a._ats_load_config_file()
    value = dict(_main(a, cfg), **changes)
    cfg['databases'] = {k: v for k, v in value.items() if v is not None}
    a._ats_save_config_file(cfg)
    return cfg['databases']


def _ready(a):
    e = engine(a)
    if not e.get('port'):
        raise DatabaseError('Databases are not set up on this server yet. Open Databases in the Monitor and press Set up databases '
                            '(or option B in the ATS menu).', 'conflict')
    return e


def _log(a, message, level='info'):
    getattr(a, 'api_log', lambda *x: None)(message, level)


@contextlib.contextmanager
def _lock(a, wait=60):
    """One change to databases at a time, whichever process makes it."""
    with open(os.path.join(a.ATS_HOME, 'databases.lock'), 'a') as lock:
        os.chmod(lock.name, 0o600)
        deadline = time.monotonic() + max(wait, ats_turn.patience())
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise a.ServiceBusyError('Another change to the databases is still running') from None
                time.sleep(0.2)
        yield


# ── records ───────────────────────────────────────────────────────────────
@contextlib.contextmanager
def records(a):
    import ats_operations
    with ats_operations.connection(a) as c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS managed_databases (id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, pg TEXT UNIQUE NOT NULL,
          public INTEGER NOT NULL DEFAULT 0, seconds INTEGER NOT NULL, rows INTEGER NOT NULL, used_by TEXT NOT NULL DEFAULT '[]', created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS managed_secrets (id INTEGER PRIMARY KEY, database_id TEXT NOT NULL, role TEXT UNIQUE NOT NULL,
          access TEXT NOT NULL, sha256 TEXT, hint TEXT, service TEXT, variable TEXT, web INTEGER NOT NULL DEFAULT 0, created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS managed_backups (id INTEGER PRIMARY KEY, database_id TEXT, name TEXT NOT NULL, pg TEXT NOT NULL,
          filename TEXT NOT NULL, location TEXT NOT NULL, path TEXT, size INTEGER, sha256 TEXT, reason TEXT NOT NULL, created REAL NOT NULL,
          UNIQUE(filename, location));
        ''')
        yield c


def _rows(a, sql, values=()):
    with records(a) as c:
        return [dict(r) for r in c.execute(sql, values)]


def find(a, value):
    if isinstance(value, str) and (ID_RE.fullmatch(value) or NAME_RE.fullmatch(value)):
        for row in _rows(a, 'SELECT * FROM managed_databases WHERE id=? OR name=? ORDER BY name=? DESC', (value, value, value)):
            return row
    raise DatabaseError('There is no such database on this server', 'notfound')


def _name(value):
    value = value.strip().lower() if isinstance(value, str) else ''
    if not NAME_RE.fullmatch(value):
        raise DatabaseError('A database name is 1 to 40 lowercase letters, digits, dashes or underscores, and starts with a letter')
    return value


def secrets_of(a, d):
    return _rows(a, 'SELECT * FROM managed_secrets WHERE database_id=? ORDER BY id', (d['id'],))


def links_of(a, service):
    return _rows(a, 'SELECT s.*, d.name AS database, d.pg FROM managed_secrets s JOIN managed_databases d ON d.id=s.database_id WHERE s.service=? ORDER BY s.id', (service,))


# ── talking to PostgreSQL ───────────────────────────────────────────────────
def admin(a, database='postgres', timeout=30):
    e = _ready(a)
    try:
        return pg.Connection(socket_dir(), e['port'], 'ats_admin', database, timeout=timeout, name='ats')
    except pg.PgUnavailable:
        raise DatabaseError('PostgreSQL is not running. Start it on the Databases page; its log: journalctl -u ' + POSTGRES, 'failed') from None


def _run(connection, *statements):
    for statement in statements:
        connection.run(statement)


def _roles(d):
    return {'connect': d['pg'], 'own': d['pg'] + '_own', 'rw': d['pg'] + '_rw', 'ro': d['pg'] + '_ro', 'adm': d['pg'] + '_adm', 'see': d['pg'] + '_see'}


def _login_role(c, d, role, access, password):
    """A user that can sign in to this database only. What a writer makes belongs to the owner role, so every writer can use it."""
    q, r = pg.name, _roles(d)
    groups = q(r['connect']) + (', ' + q(r['own']) if access == 'write' else '')
    c.run(f"CREATE ROLE {q(role)} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION CONNECTION LIMIT 40 IN ROLE {groups} "
          f"PASSWORD {pg.literal(pg.scram_verifier(password)) if password else 'NULL'}")
    c.run(f"ALTER ROLE {q(role)} SET temp_file_limit = '1GB'")
    if access == 'write':
        c.run(f"ALTER ROLE {q(role)} SET role = {pg.literal(r['own'])}")
    else:
        c.run(f"ALTER ROLE {q(role)} SET default_transaction_read_only = on")


def _readers(a, d):
    return [_roles(d)['ro']] + [s['role'] for s in secrets_of(a, d) if s['access'] == 'read' and s['role'] != _roles(d)['ro']]


def _let_read(a, connection, d, role):
    """`connection` is in the database itself: this role reads everything there now and everything made later, in any schema."""
    q, own = pg.name, pg.name(_roles(d)['own'])
    _run(connection, f'ALTER DEFAULT PRIVILEGES FOR ROLE {own} GRANT USAGE ON SCHEMAS TO {q(role)}',
         f'ALTER DEFAULT PRIVILEGES FOR ROLE {own} GRANT SELECT ON TABLES TO {q(role)}',
         f'ALTER DEFAULT PRIVILEGES FOR ROLE {own} GRANT SELECT ON SEQUENCES TO {q(role)}')
    for schema in connection.query("SELECT nspname FROM pg_namespace WHERE nspname NOT LIKE 'pg\\_%' AND nspname <> 'information_schema'").rows:
        quoted = '"' + schema[0].replace('"', '""') + '"'
        _run(connection, f'GRANT USAGE ON SCHEMA {quoted} TO {q(role)}', f'GRANT SELECT ON ALL TABLES IN SCHEMA {quoted} TO {q(role)}',
             f'GRANT SELECT ON ALL SEQUENCES IN SCHEMA {quoted} TO {q(role)}')


def _make_empty(a, c, d, database):
    """CREATE DATABASE with only this database's own roles allowed in."""
    q, r = pg.name, _roles(d)
    _run(c, f'CREATE DATABASE {q(database)} TEMPLATE template0 OWNER ats_admin', f'REVOKE ALL ON DATABASE {q(database)} FROM PUBLIC',
         f"GRANT CONNECT ON DATABASE {q(database)} TO {q(r['connect'])}", f"GRANT CREATE, TEMPORARY ON DATABASE {q(database)} TO {q(r['own'])}")
    with admin(a, database) as inside:
        _run(inside, f"ALTER SCHEMA public OWNER TO {q(r['own'])}", 'REVOKE ALL ON SCHEMA public FROM PUBLIC')
        for role in _readers(a, d):
            _let_read(a, inside, d, role)


def _end_sessions(c, column, value):
    c.query(f'SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE {column} = $1::name AND pid <> pg_backend_pid()', [value])


def _drop(a, d):
    """Remove the database and its roles. Safe to repeat."""
    q, roles = pg.name, list(_roles(d).values()) + [s['role'] for s in secrets_of(a, d)]
    with admin(a, timeout=120) as c:
        for suffix in ('', '_new', '_old'):
            if c.query('SELECT 1 FROM pg_database WHERE datname=$1', [d['pg'] + suffix]).rows:
                c.run(f"ALTER DATABASE {q(d['pg'] + suffix)} ALLOW_CONNECTIONS false")
                _end_sessions(c, 'datname', d['pg'] + suffix)
                c.run(f"DROP DATABASE {q(d['pg'] + suffix)}")
        for role in dict.fromkeys(reversed(roles)):
            c.run(f'DROP ROLE IF EXISTS {q(role)}')


# ── setting the instance up ─────────────────────────────────────────────────
def _free_port(a, first):
    used = {s['port'] for s in a.db.query('SELECT port FROM services', fetch_all=True) or []}
    import socket
    for port in range(first, first + 200):
        with socket.socket() as probe:
            try:
                probe.bind(('127.0.0.1', port))
            except OSError:
                continue
        if port not in used and port not in engine(a).values():
            return port
    raise DatabaseError('No free port was found for the databases', 'failed')


def _config_text(e):
    memory = os.sysconf('SC_PAGE_SIZE') * os.sysconf('SC_PHYS_PAGES') // 1024 ** 2
    return f"""# Written by ATS. Add your own settings to ats-local.conf in this folder instead; it is read after this file.
listen_addresses = '127.0.0.1'          # this server only: from outside, databases are reached through the HTTPS gateway
port = {e['port']}
unix_socket_directories = '{e.get('socket') or main_socket_dir()}'
max_connections = 100
shared_buffers = {max(32, min(512, memory // (32 if e.get('unit') else 16)))}MB
effective_cache_size = {max(128, memory // 3)}MB
password_encryption = 'scram-sha-256'
idle_in_transaction_session_timeout = '10min'
wal_level = replica                     # a copy on a second server can be added later without a restart of the design
max_wal_size = 512MB
max_slot_wal_keep_size = 2GB             # a receiver of the changes that is gone (ats_rewind.py) never fills the disk
logging_collector = off                 # systemd's journal keeps the log
log_min_error_statement = panic         # never the SQL of a failed statement: it can hold people's data
log_parameter_max_length_on_error = 0
cluster_name = 'ats'
include_if_exists = 'ats-copy.conf'     # only in the instance of a set of copies
include_if_exists = 'ats-local.conf'
"""


HBA = """# Written by ATS. samerole: a user only gets into the database it is a member for.
local all ats_admin peer map=ats
local all +ats_maintenance scram-sha-256
local samerole all scram-sha-256
local replication ats_copy scram-sha-256
local replication ats_archive peer map=ats
host  all ats_admin all reject
host  samerole all 127.0.0.1/32 scram-sha-256
host  samerole all ::1/128 scram-sha-256
"""


IDENT = f'ats root ats_admin\nats {OS_USER} ats_admin\nats {OS_USER} ats_archive\n'      # ats_archive: receives the changes for ats_rewind.py, as PostgreSQL's own user


def _postgres_unit(a, e):
    linked = sorted({s['service'] for s in _rows(a, 'SELECT DISTINCT service FROM managed_secrets WHERE service IS NOT NULL')})
    before = 'Before=' + ' '.join(x + '.service' for x in linked) + '\n' if linked else ''      # apps that use it start after it
    own = 'Description=PostgreSQL for a set of copies managed by ATS\nConditionPathExists=' + e['permit'] if e.get('unit') else 'Description=PostgreSQL for databases managed by ATS'
    return f"""[Unit]
{own}
After=network.target local-fs.target
RequiresMountsFor={e['data']}
{before}
[Service]
Type=notify
User={OS_USER}
Group={OS_USER}
RuntimeDirectory={os.path.basename(e.get('socket') or 'ats-postgres')}
RuntimeDirectoryMode=0755
ExecStart={e['bin']}/postgres -D {e['data']}
ExecReload=/bin/kill -HUP $MAINPID
KillMode=mixed
KillSignal=SIGINT
TimeoutStartSec=300
TimeoutStopSec=120
Restart=on-failure
RestartSec=5
OOMScoreAdjust=-500
Environment=PG_OOM_ADJUST_FILE=/proc/self/oom_score_adj
Environment=PG_OOM_ADJUST_VALUE=0
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=full
ProtectKernelTunables=true
ProtectControlGroups=true
UMask=0077

[Install]
WantedBy=multi-user.target
"""


def _gateway_unit(e):
    return f"""[Unit]
Description=HTTPS gateway to databases managed by ATS
After=network.target {POSTGRES}.service

[Service]
Type=simple
User={GATE_USER}
Group={GATE_USER}
ExecStart=/usr/bin/python3 -sEB {gate_dir()}/ats_dbgate.py {e['gate_port']} {state_path()}
Restart=always
RestartSec=3
MemoryMax=512M
TasksMax=128
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
IPAddressDeny=any
IPAddressAllow=localhost
RestrictNamespaces=true
RestrictSUIDSGID=true
LockPersonality=true
CapabilityBoundingSet=
SystemCallFilter=@system-service

[Install]
WantedBy=multi-user.target
"""


def _write_unit(a, name, text):
    path = a._unit_path(name)
    try:
        with open(path) as stream:
            if stream.read() == text:
                return False
    except OSError:
        pass
    runtime.atomic(path, text, 0o644)
    a.run_root(['systemctl', 'daemon-reload'])
    return True


def _as_postgres(argv, timeout=300):
    result = subprocess.run(['runuser', '-u', OS_USER, '--'] + argv, capture_output=True, text=True, timeout=timeout, cwd='/', stdin=subprocess.DEVNULL,
                            env={'PATH': runtime.SAFE_PATH if hasattr(runtime, 'SAFE_PATH') else '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
    if result.returncode:
        raise DatabaseError((result.stderr or result.stdout or 'failed').strip()[-400:], 'failed')
    return result.stdout


def _wait(a, seconds=60):
    deadline = time.monotonic() + seconds
    while True:
        try:
            with admin(a, timeout=5) as c:
                return c.query('SHOW server_version').rows[0][0]
        except (DatabaseError, pg.PgError, pg.PgTimeout) as error:
            if time.monotonic() >= deadline:
                raise DatabaseError(f'PostgreSQL did not start ({str(error)[:160]}). Its log: journalctl -u {POSTGRES}', 'failed') from None
            time.sleep(0.5)


def initdb(e):
    """An empty instance with ATS's settings, not started."""
    data = e['data']
    os.makedirs(os.path.dirname(data), mode=0o755, exist_ok=True)
    os.mkdir(data, 0o700)
    shutil.chown(data, user=OS_USER, group=OS_USER)
    try:
        _as_postgres(['test', '-w', data])
    except DatabaseError:
        raise DatabaseError(f'The user {OS_USER} cannot reach {data}: a folder above it is closed to other users. Choose another folder '
                            '(for example /opt or /srv).', 'conflict') from None
    _as_postgres([e['bin'] + '/initdb', '-D', data, '-U', 'ats_admin', '--auth-local=peer', '--auth-host=scram-sha-256',
                  '--encoding=UTF8', '--locale=C.UTF-8', '--data-checksums'])
    write_config(e)
    with open(os.path.join(data, 'postgresql.conf'), 'a') as stream:
        stream.write("\ninclude 'ats.conf'\n")


def write_config(e, more=None):
    """ATS's files in an instance's folder."""
    for leaf, text in {'ats.conf': _config_text(e), 'pg_hba.conf': HBA, 'pg_ident.conf': IDENT, **(more or {})}.items():
        path = os.path.join(e['data'], leaf)
        runtime.atomic(path, text)
        shutil.chown(path, user=OS_USER, group=OS_USER)


def setup(a, args):
    """Install PostgreSQL if it is missing, then make ATS's own instance and start it."""
    import ats_api
    if engine(a).get('port'):
        raise DatabaseError('Databases are already set up on this server', 'conflict')
    storage = runtime.safe_path(a.validate_storage(args.get('storage') or ats_api.settings(a)['storage_root']))
    if not bindir():
        runtime.install_dependency(a, {'name': 'postgresql'})
    programs = bindir()
    if not programs:
        raise DatabaseError("PostgreSQL's server programs were not found after the install", 'failed')
    with _lock(a):
        version = re.search(r'\(PostgreSQL\) (\d+)', subprocess.run([programs + '/postgres', '--version'], capture_output=True, text=True).stdout).group(1)
        folder = os.path.join(storage, 'ats-postgres')
        data = os.path.join(folder, version)
        if os.path.lexists(data):
            raise DatabaseError(f'{data} already exists. It may hold databases from before, so ATS will not touch it. Move it away or choose another folder.', 'conflict')
        made_folder = not os.path.isdir(folder)
        e = {'port': _free_port(a, FIRST_PORT), 'gate_port': _free_port(a, FIRST_GATE_PORT), 'data': data, 'bin': programs, 'version': int(version)}
        try:
            runtime.step(a, 'files', lambda: initdb(e), 'Creating the data folder')
            _write_unit(a, POSTGRES, _postgres_unit(a, e))
            _save_engine(a, **e)

            def start():
                a.run_root(['systemctl', 'enable', '--now', POSTGRES], timeout=320)
                _wait(a)
                with admin(a) as c:
                    _run(c, 'REVOKE CONNECT ON DATABASE postgres, template1 FROM PUBLIC', 'CREATE ROLE ats_maintenance NOLOGIN')
            runtime.step(a, 'start', start, 'Starting PostgreSQL')
        except BaseException:
            for command in (['systemctl', 'disable', '--now', POSTGRES],):
                with contextlib.suppress(Exception):
                    a.run_root(command, timeout=130)
            with contextlib.suppress(OSError):
                os.unlink(a._unit_path(POSTGRES))
            with contextlib.suppress(Exception):
                a.run_root(['systemctl', 'daemon-reload'])
            shutil.rmtree(data, ignore_errors=True)             # made a moment ago, holds nothing
            if made_folder:
                with contextlib.suppress(OSError):
                    os.rmdir(folder)
            cfg = a._ats_load_config_file()
            if cfg.pop('databases', None) is not None:
                a._ats_save_config_file(cfg)
            raise
    a.audit_log('DATABASES_SETUP', 'SYSTEM', {'version': version, 'data': data})
    return listing(a)


def engine_action(a, args):
    if args.get('action') not in ('start', 'restart'):
        raise DatabaseError('action must be start or restart')
    _ready(a)
    a.run_root(['systemctl', args['action'], POSTGRES], timeout=320)
    version = _wait(a)
    if _rows(a, 'SELECT 1 FROM managed_databases WHERE public=1'):
        a.run_root(['systemctl', 'restart', GATEWAY])
    a.audit_log('DATABASES_ENGINE', 'SYSTEM', {'action': args['action']})
    return {'running': True, 'version': version}


# ── the HTTPS gateway ─────────────────────────────────────────────────────
def write_state(a):
    """What the gateway may open: only databases with outside access on, and hashes, never secrets."""
    e, opened = _main(a), {}
    import ats_copies
    import ats_move
    for d in _rows(a, 'SELECT * FROM managed_databases WHERE public=1'):
        if ats_move.asleep(a, d['name'], 'databases'):          # moved to another server: this copy answers nobody
            continue
        web = [{'role': s['role'], 'access': s['access'], 'sha256': s['sha256']} for s in secrets_of(a, d) if s['web'] and s['sha256']]
        opened[d['name']] = {'id': d['id'], 'pg': d['pg'], 'seconds': d['seconds'], 'rows': d['rows'], 'secrets': web}
        own = ats_copies.engine_of(a, d['id'])
        if own:
            opened[d['name']].update(port=own['port'], socket=own['socket'])
    path = state_path()
    if not opened and not os.path.exists(path):
        return
    os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix='.gateway-', dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump({'host': e.get('host'), 'socket': main_socket_dir(), 'port': e.get('port'), 'disk': os.path.dirname(e.get('data') or '/'), 'databases': opened}, stream)
        with contextlib.suppress(LookupError):                # before the gateway was ever installed there is no such group
            shutil.chown(temporary, user='root', group=GATE_USER)
        os.chmod(temporary, 0o640)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def install_gateway(a):
    """A root-owned copy outside the ATS checkout: the gateway's user cannot read a home folder, and whoever can write the
    checkout must not be able to change what faces the internet. Returns whether anything changed."""
    import pwd
    try:
        pwd.getpwnam(GATE_USER)
    except KeyError:
        a.run_root(['useradd', '--system', '--user-group', '--no-create-home', '--home-dir', '/nonexistent', '--shell', '/usr/sbin/nologin', GATE_USER])
    os.makedirs(gate_dir(), mode=0o755, exist_ok=True)
    changed = False
    for leaf in ('ats_dbgate.py', 'ats_pgwire.py'):
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), leaf)) as stream:
            text = stream.read()
        target = os.path.join(gate_dir(), leaf)
        try:
            with open(target) as stream:
                same = stream.read() == text
        except OSError:
            same = False
        if not same:
            runtime.atomic(target, text, 0o644)
            changed = True
    return _write_unit(a, GATEWAY, _gateway_unit(engine(a))) or changed


def _tunnel(a, ident):
    import ats_tunnels
    try:
        return ats_tunnels.manager(a, ident)
    except ats_tunnels.TunnelError as error:
        raise DatabaseError(str(error), 'conflict') from None


def _route(a, host, tunnel):
    """Send the host to the gateway, with the same code that routes sites. Returns a note when the DNS record is the person's to make."""
    import ats_tunnels
    e, cf = engine(a), _tunnel(a, tunnel)
    try:
        cf.ensure_hostname_free(host, e['gate_port'])
        ats_tunnels.ensure_hostname_free(a, host, (cf.tunnel or {}).get('id'))
    except ValueError as error:
        raise DatabaseError(str(error), 'conflict') from None
    if cf.add_route(host, e['gate_port']) in (None, 'unmanaged'):
        return f"ATS could not make the DNS record for {host} (no Cloudflare token for its domain). Point it at this tunnel in Cloudflare yourself."
    return None


def _unroute(a, host, tunnel):
    try:
        return _tunnel(a, tunnel).remove_route(host)
    except Exception as error:
        return f"The route for {host} was not removed ({(str(error).splitlines() or [''])[0][:160]}). Nothing answers behind it."


def set_host(a, args):
    e = _ready(a)
    host = a._check_domain_format(args.get('domain') or '')
    owner = a.domain_in_use(host)
    if owner:
        raise DatabaseError(f'{host} is already the address of the service {owner}. Databases need an address of their own.', 'conflict')
    import ats_tunnels
    try:
        tunnel = ats_tunnels.get(a, args.get('tunnel') or None)['id']
    except ats_tunnels.TunnelError as error:
        raise DatabaseError(str(error), 'conflict') from None
    before, notes = (e.get('host'), e.get('tunnel')), []
    if before == (host, tunnel):
        return listing(a)
    is_open = bool(_rows(a, 'SELECT 1 FROM managed_databases WHERE public=1'))
    with runtime.global_lock(a):
        if is_open:
            if host != before[0]:
                notes.append(_route(a, host, tunnel))
            else:                                       # same name, other tunnel: out of the old one first, or the name counts as taken
                notes += [_unroute(a, *before), _route(a, host, tunnel)]
        elif _taken(a, host):
            raise DatabaseError(f'{host} is already routed by a tunnel on this server. Choose another address, or remove that route first.', 'conflict')
        _save_engine(a, host=host, tunnel=tunnel)
        write_state(a)
        if is_open and host != before[0]:
            notes.append(_unroute(a, *before))
    a.audit_log('DATABASES_HOST', 'SYSTEM', {'host': host, 'tunnel': tunnel, 'previous': before[0]})
    return dict(listing(a), warnings=[n for n in notes if n])


def _taken(a, host):
    import ats_tunnels
    return bool(ats_tunnels.routed_by(a, host))


def set_public(a, args):
    """Outside access for one database. Off closes it at once; the last one off also takes the address off the tunnel."""
    d, on = find(a, args.get('name')), args.get('on')
    if not isinstance(on, bool):
        raise DatabaseError('on must be true or false')
    e, notes = _ready(a), []
    if on and not e.get('host'):
        raise DatabaseError('Choose the address for databases first, for example database.' + a.MAIN_DOMAIN, 'conflict')
    others = _rows(a, 'SELECT 1 FROM managed_databases WHERE public=1 AND id<>?', (d['id'],))
    if not on:
        with records(a) as c:
            c.execute('UPDATE managed_databases SET public=0 WHERE id=?', (d['id'],))
        write_state(a)
        if not others and d['public']:
            with runtime.global_lock(a):
                notes.append(_unroute(a, e['host'], e.get('tunnel')))
            with contextlib.suppress(Exception):
                a.run_root(['systemctl', 'disable', '--now', GATEWAY])
    elif not d['public']:
        install_gateway(a)
        with records(a) as c:
            c.execute('UPDATE managed_databases SET public=1 WHERE id=?', (d['id'],))
        try:
            write_state(a)
            a.run_root(['systemctl', 'enable', GATEWAY])
            a.run_root(['systemctl', 'restart', GATEWAY] if not others else ['systemctl', 'start', GATEWAY])
            _check_gateway(e)
            if not others:
                with runtime.global_lock(a):
                    notes.append(_route(a, e['host'], e.get('tunnel')))
        except BaseException:
            with records(a) as c:
                c.execute('UPDATE managed_databases SET public=0 WHERE id=?', (d['id'],))
            write_state(a)
            if not others:
                with contextlib.suppress(Exception):
                    a.run_root(['systemctl', 'disable', '--now', GATEWAY])
            raise
    a.audit_log('DATABASE_OUTSIDE_ACCESS', d['name'], {'on': on})
    return dict(view(a, find(a, d['id'])), warnings=[n for n in notes if n])


def _check_gateway(e, seconds=15):
    import http.client
    deadline = time.monotonic() + seconds
    while True:
        connection = http.client.HTTPConnection('127.0.0.1', e['gate_port'], timeout=3)
        try:
            connection.request('GET', '/', headers={'Host': 'localhost'})
            if connection.getresponse().getheader('Server', '').startswith('ats-db'):
                return
            raise DatabaseError(f"Port {e['gate_port']} is used by something else", 'conflict')
        except (OSError, http.client.HTTPException):
            if time.monotonic() >= deadline:
                raise DatabaseError(f'The database gateway did not start. Its log: journalctl -u {GATEWAY}', 'failed') from None
            time.sleep(0.3)
        finally:
            connection.close()


# ── databases ─────────────────────────────────────────────────────────────
def _new_secret(access):
    return ('atsrw_' if access == 'write' else 'atsro_') + secrets.token_urlsafe(32)


def _remember(c, d, role, access, secret=None, **more):
    row = dict({'database_id': d['id'], 'role': role, 'access': access, 'created': time.time(), 'service': None, 'variable': None, 'web': 0}, **more)
    row['sha256'] = hashlib.sha256(secret.encode()).hexdigest() if secret and row['web'] else None
    row['hint'] = secret[-4:] if secret else None
    c.execute('INSERT INTO managed_secrets(%s) VALUES (%s)' % (','.join(row), ','.join('?' * len(row))), tuple(row.values()))


def _create(a, name):
    """(record, read and write secret) of a new, empty database."""
    if _rows(a, 'SELECT 1 FROM managed_databases WHERE name=?', (name,)):
        raise DatabaseError(f'There is already a database named {name}', 'conflict')
    d = {'id': secrets.token_hex(4), 'name': name, 'pg': name.replace('-', '_') + '_' + secrets.token_hex(2), 'public': 0,
         'seconds': LIMITS['seconds'][2], 'rows': LIMITS['rows'][2], 'created': time.time()}
    q, r, secret = pg.name, _roles(d), _new_secret('write')
    with admin(a, timeout=60) as c:
        if c.query('SELECT 1 FROM pg_database WHERE datname=$1 UNION ALL SELECT 1 FROM pg_roles WHERE rolname=$1', [d['pg']]).rows:
            raise DatabaseError('Try again', 'busy')                 # the random ending was taken
        try:
            _run(c, f"CREATE ROLE {q(r['connect'])} NOLOGIN", f"CREATE ROLE {q(r['own'])} NOLOGIN")
            _login_role(c, d, r['rw'], 'write', secret)
            _login_role(c, d, r['ro'], 'read', None)
            _login_role(c, d, r['adm'], 'write', None)
            c.run(f"GRANT ats_maintenance TO {q(r['adm'])}")
            _make_empty(a, c, d, d['pg'])
            with records(a) as store:
                store.execute('INSERT INTO managed_databases(id,name,pg,public,seconds,rows,created) VALUES (?,?,?,?,?,?,?)',
                              tuple(d[k] for k in ('id', 'name', 'pg', 'public', 'seconds', 'rows', 'created')))
                _remember(store, d, r['rw'], 'write', secret, web=1)
        except BaseException:
            with contextlib.suppress(Exception):
                _drop(a, d)
            raise
    return find(a, d['id']), secret


def _shown_once(a, d, role, secret):
    """The new secret and how to use it. The only time ATS can say it."""
    e = engine(a)
    return {'secret': secret, 'url': f"postgresql://{role}:{secret}@127.0.0.1:{e['port']}/{d['pg']}",
            'web': f"https://{e['host']}/{d['name']}" if e.get('host') else None}


def create(a, args):
    d, secret = _create(a, _name(args.get('name')))
    a.audit_log('DATABASE_CREATED', d['name'], {'id': d['id']})
    return dict(view(a, d), shown_once=_shown_once(a, d, _roles(d)['rw'], secret))


def rename(a, args):
    d, name = find(a, args.get('name')), _name(args.get('new_name'))
    if name == d['name']:
        return view(a, d)
    if _rows(a, 'SELECT 1 FROM managed_databases WHERE name=?', (name,)):
        raise DatabaseError(f'There is already a database named {name}', 'conflict')
    stuck = [s['service'] for s in secrets_of(a, d) if s['service'] and s['web']]
    if stuck:
        raise DatabaseError(f"{', '.join(stuck)} uses the web address, which has the name in it. Unlink it first, then link it again after the rename.", 'conflict')
    with records(a) as c:
        c.execute('UPDATE managed_databases SET name=? WHERE id=?', (name, d['id']))
    write_state(a)
    linked = [s['service'] for s in secrets_of(a, d) if s['service']]
    if linked:                                               # "where each service keeps its data" names the database too
        import ats_datamap
        ats_datamap.sync(a, linked)
    a.audit_log('DATABASE_RENAMED', name, {'id': d['id'], 'previous': d['name']})
    return view(a, find(a, d['id']))


def change_secret(a, args):
    """Make a new secret (the old one stops working at once), or take the read-only one away."""
    d, access, action = find(a, args.get('name')), args.get('access'), args.get('action')
    if access not in ('write', 'read') or action not in ('reset', 'remove') or (access == 'write' and action == 'remove'):
        raise DatabaseError('Choose access (write or read) and action (reset, or remove for the read-only secret)')
    role = _roles(d)['rw' if access == 'write' else 'ro']
    secret = _new_secret(access) if action == 'reset' else None
    with admin(a) as c:
        c.run(f"ALTER ROLE {pg.name(role)} PASSWORD {pg.literal(pg.scram_verifier(secret)) if secret else 'NULL'}")
        with records(a) as store:
            store.execute('DELETE FROM managed_secrets WHERE role=?', (role,))
            if secret:
                _remember(store, d, role, access, secret, web=1)
        write_state(a)
        _end_sessions(c, 'usename', role)                 # whoever is connected with the old secret is out too
    a.audit_log('DATABASE_SECRET', d['name'], {'access': access, 'action': action})
    out = view(a, d)
    if secret:
        out['shown_once'] = _shown_once(a, d, role, secret)
    return out


def set_limits(a, args):
    d, values = find(a, args.get('name')), {}
    for key, (low, high, _) in LIMITS.items():
        value = args.get(key, d[key])
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise DatabaseError(f'{key} must be between {low} and {high}')
        values[key] = value
    with records(a) as c:
        c.execute('UPDATE managed_databases SET seconds=?, rows=? WHERE id=?', (values['seconds'], values['rows'], d['id']))
    write_state(a)
    a.audit_log('DATABASE_LIMITS', d['name'], values)
    return view(a, find(a, d['id']))


# ── services that use a database ────────────────────────────────────────────
def _set_env(a, service, change):
    """Change some of a service's variables through the normal configuration path: it restarts, and a failed start undoes it."""
    import ats_api
    env = ats_api.read_env(a, runtime.row(a, service))
    for key, value in change.items():
        env.pop(key, None)
        if value is not None:
            env[key] = value
    runtime.configure(a, {'name': service, 'env': env})


def _env_names(link):
    return [link['variable']] + ([link['variable'] + '_SECRET'] if link['web'] else [])


def grant(a, d, service, access, variable, web):
    """A user of its own for a service: (the user, the variables that lead it in). The service need not exist yet."""
    role, secret = f"{d['pg']}_l{secrets.token_hex(3)}", _new_secret(access)
    with admin(a) as c:
        _login_role(c, d, role, access, secret)
        if access == 'read':
            with admin(a, d['pg']) as inside:
                _let_read(a, inside, d, role)
    with records(a) as store:
        _remember(store, d, role, access, secret, service=service, variable=variable, web=int(web))
    shown, names = _shown_once(a, d, role, secret), _env_names({'variable': variable, 'web': web})
    return role, {names[0]: shown['web'], names[1]: secret} if web else {variable: shown['url']}


def link(a, args):
    """Give a service its own way into the database, in its environment, and restart it."""
    import ats_api
    import ats_datamap
    d, s = find(a, args.get('name')), runtime.row(a, args.get('service', ''))
    access, variable = args.get('access', 'write'), args.get('variable') or 'DATABASE_URL'
    if access not in ('write', 'read'):
        raise DatabaseError('access must be write or read')
    if not isinstance(variable, str) or not VARIABLE_RE.fullmatch(variable) or variable in ('PORT', 'PATH', 'HOME'):
        raise DatabaseError('Choose another variable name, for example DATABASE_URL')
    mine = links_of(a, s['name'])
    if any(x['database_id'] == d['id'] for x in mine):
        raise DatabaseError(f"{s['name']} is already linked to {d['name']}", 'conflict')
    e, web = engine(a), s['runtime'] in ('docker', 'compose')
    if web and not d['public']:
        raise DatabaseError(f"{s['name']} runs in Docker, and a container cannot reach a database that listens on this server only. Turn on outside access "
                            f"for {d['name']} first; the link then gives it the web address and a secret of its own.", 'conflict')
    names = _env_names({'variable': variable, 'web': web})
    taken = sorted(set(ats_api.read_env(a, s)) & set(names))
    if taken and args.get('replace') is not True:
        raise DatabaseError(f"{s['name']} already has {', '.join(taken)}. Linking would replace it, so the app would stop using the database it uses now. "
                            'Say so with replace, or choose another variable name.', 'conflict')
    role, values = grant(a, d, s['name'], access, variable, web)
    try:
        write_state(a)
        _set_env(a, s['name'], values)
    except BaseException:
        _forget_link(a, d, role)
        raise
    _write_unit(a, POSTGRES, _postgres_unit(a, e))
    ats_datamap.sync(a, [s['name']])
    a.audit_log('DATABASE_LINKED', d['name'], {'service': s['name'], 'access': access, 'variable': variable})
    return view(a, d)


def _forget_link(a, d, role):
    q = pg.name
    with admin(a) as c:
        c.run(f'ALTER ROLE {q(role)} NOLOGIN PASSWORD NULL')
        _end_sessions(c, 'usename', role)
        with admin(a, d['pg'], timeout=60) as inside:
            _run(inside, f"REASSIGN OWNED BY {q(role)} TO {q(_roles(d)['own'])}", f'DROP OWNED BY {q(role)}')
        c.run(f'REVOKE CONNECT ON DATABASE {q(d["pg"])} FROM {q(role)}')
        c.run(f'DROP ROLE {q(role)}')
    with records(a) as store:
        store.execute('DELETE FROM managed_secrets WHERE role=?', (role,))
    write_state(a)


def unlink(a, args):
    """Take a service's access away: its variables first, so the app is not left retrying, then its user."""
    import ats_api
    import ats_datamap
    d, service = find(a, args.get('name')), args.get('service')
    found = next((s for s in secrets_of(a, d) if s['service'] and s['service'] == service), None)
    if not found:
        raise DatabaseError('That service is not linked to this database', 'notfound')
    if a.db.query('SELECT 1 FROM services WHERE name=?', (service,), fetch_one=True):
        env = ats_api.read_env(a, runtime.row(a, service))
        if found['role'] in env.get(found['variable'], '') or found['web']:       # only what the link put there, never a value set since
            _set_env(a, service, {k: None for k in _env_names(found)})
    _forget_link(a, d, found['role'])
    _write_unit(a, POSTGRES, _postgres_unit(a, engine(a)))
    ats_datamap.sync(a, [service])
    a.audit_log('DATABASE_UNLINKED', d['name'], {'service': service})
    return view(a, d)


def service_deleted(a, service):
    """A deleted service's users must not stay behind. Never stops the delete."""
    for found in links_of(a, service):
        try:
            gone = {'id': found['database_id'], 'pg': found['pg'], 'name': found['database']}
            with _lock(a), at(a, gone):
                _forget_link(a, gone, found['role'])
        except Exception as error:
            _log(a, f"The access {service} had to the database {found['database']} was not removed ({str(error)[:160]}). Unlink it on the Databases page.", 'warn')


def set_used_by(a, args):
    """Services on other servers that use this database, as the person says: ATS cannot see them from here."""
    d, others = find(a, args.get('name')), args.get('others')
    if not isinstance(others, list) or len(others) > 50:
        raise DatabaseError('others must be a list of {"server", "service"}')
    clean = []
    for x in others:
        pair = {k: (x.get(k) or '').strip() if isinstance(x, dict) and isinstance(x.get(k), str) else '' for k in ('server', 'service')}
        if not all(OTHER_RE.fullmatch(v) for v in pair.values()):
            raise DatabaseError('Give the server and the service for each, 1 to 64 characters')
        if pair not in clean:
            clean.append(pair)
    with records(a) as c:
        c.execute('UPDATE managed_databases SET used_by=? WHERE id=?', (json.dumps(clean), d['id']))
    a.audit_log('DATABASE_USED_BY', d['name'], {'others': len(clean)})
    return view(a, find(a, d['id']))


# ── backups ───────────────────────────────────────────────────────────────
@contextlib.contextmanager
def _maintenance(a, d):
    """Environment for pg_dump and pg_restore as this database's own maintenance user. Its password lives as long as the block."""
    role, password = _roles(d)['adm'], secrets.token_urlsafe(32)
    with tempfile.TemporaryDirectory(prefix='ats-db-') as scratch:
        secret_file = os.path.join(scratch, 'pgpass')
        with os.fdopen(os.open(secret_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as stream:
            stream.write(f'*:*:*:{role}:{password}\n')
        with admin(a) as c:
            c.run(f"ALTER ROLE {pg.name(role)} PASSWORD {pg.literal(pg.scram_verifier(password))}")
        try:
            yield {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'PGPASSFILE': secret_file, 'PGHOST': socket_dir(), 'PGPORT': str(engine(a)['port']), 'PGUSER': role,
                   'PGCONNECT_TIMEOUT': '15'}
        finally:
            with admin(a) as c:
                c.run(f'ALTER ROLE {pg.name(role)} PASSWORD NULL')


def _tool(a, name, argv, env, timeout=6 * 3600):
    program = os.path.join(engine(a)['bin'], name)
    try:
        result = subprocess.run([program] + argv, env=env, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL, cwd='/')
    except subprocess.TimeoutExpired:
        raise DatabaseError(f'{name} took too long', 'failed') from None
    except OSError as error:
        raise DatabaseError(f'{name} could not be started: {error.strerror}', 'failed') from None
    if result.returncode:
        lines = [x for x in (result.stderr or '').splitlines() if x.strip()]
        raise DatabaseError(f'{name} failed: ' + ' '.join(lines[:3])[:400], 'failed')
    return result.stdout


def _own_everything(a, d, database=None):
    """Whatever a user made outside its owner role goes to the owner role, or a dump would stop at it."""
    q, own = pg.name, _roles(d)['own']
    writers = [_roles(d)['rw']] + [s['role'] for s in secrets_of(a, d) if s['service'] and s['access'] == 'write']
    with admin(a, database or d['pg'], timeout=60) as inside:
        for role in dict.fromkeys(writers):
            inside.run(f'REASSIGN OWNED BY {q(role)} TO {q(own)}')


def backup_folder(a, d):
    return os.path.join(a.BACKUP_DIR, 'databases', d['pg'])


def size_of(a, d):
    with admin(a) as c:
        rows = c.query('SELECT pg_database_size(oid) FROM pg_database WHERE datname=$1', [d['pg']]).rows
    return rows[0][0] if rows else None


def dump(a, d, reason='manual'):
    """One consistent backup of one database while it stays in use. Returns its record."""
    folder = backup_folder(a, d)
    for path in (os.path.dirname(folder), folder):
        os.makedirs(path, mode=0o700, exist_ok=True)
    free, size = a._free_bytes(folder), size_of(a, d)
    if size is None:
        raise DatabaseError(f"The database {d['name']} is missing from PostgreSQL. Restore it from a backup.", 'failed')
    if free is not None and size > free:
        raise DatabaseError(f"There may not be room for a backup of {d['name']}: it holds {size // 1024 ** 2} MB and {free // 1024 ** 2} MB is free", 'failed')
    filename = f"{d['name']}_{time.strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(2)}.dump"
    path = os.path.join(folder, filename)
    try:
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        _own_everything(a, d)
        with _maintenance(a, d) as env:
            _tool(a, 'pg_dump', ['--format=custom', '--file=' + path, d['pg']], env)
        _tool(a, 'pg_restore', ['--list', path], {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}, timeout=600)      # readable from end to end
        row = {'database_id': d['id'], 'name': d['name'], 'pg': d['pg'], 'filename': filename, 'location': 'local', 'path': path, 'size': os.path.getsize(path),
               'sha256': a.calculate_file_hash(path), 'reason': reason, 'created': time.time()}
        with records(a) as c:
            row['id'] = c.execute('INSERT INTO managed_backups(%s) VALUES (%s)' % (','.join(row), ','.join('?' * len(row))), tuple(row.values())).lastrowid
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(path)
        raise
    a.audit_log('DATABASE_BACKUP', d['name'], {'filename': filename, 'reason': reason, 'size': row['size']})
    return row


def _drive_folder(a, d=None):
    return a.GDRIVE_FOLDER + '/databases' + ('/' + d['pg'] if d else '')


def upload(a, d, row):
    """An encrypted copy on Google Drive, with the key and remote the service backups use."""
    with tempfile.TemporaryDirectory(prefix='.ats-drive-', dir=backup_folder(a, d)) as scratch:
        sealed = os.path.join(scratch, row['filename'] + '.enc')
        if not a._encrypt_file(row['path'], sealed):
            raise DatabaseError('Encryption failed; nothing was uploaded', 'failed')
        result = subprocess.run(['rclone', 'copy', sealed, _drive_folder(a, d), '--bwlimit', a.RCLONE_BWLIMIT], capture_output=True, text=True, timeout=6 * 3600, stdin=subprocess.DEVNULL)
        if result.returncode:
            raise DatabaseError('Drive upload failed: ' + result.stderr.strip()[-300:], 'failed')
        copy = {'database_id': d['id'], 'name': d['name'], 'pg': d['pg'], 'filename': os.path.basename(sealed), 'location': 'gdrive', 'size': os.path.getsize(sealed),
                'sha256': a.calculate_file_hash(sealed), 'reason': row['reason'], 'created': time.time()}
    with records(a) as c:
        c.execute('INSERT OR REPLACE INTO managed_backups(%s) VALUES (%s)' % (','.join(copy), ','.join('?' * len(copy))), tuple(copy.values()))
    return copy


def _remove_backup(a, row):
    if row['location'] == 'local':
        folder = os.path.realpath(os.path.join(a.BACKUP_DIR, 'databases'))
        if os.path.realpath(row['path']).startswith(folder + '/') and not os.path.islink(row['path']):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(row['path'])
    else:
        result = subprocess.run(['rclone', 'deletefile', _drive_folder(a, row) + '/' + row['filename']], capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
        if result.returncode and 'not found' not in result.stderr:
            raise DatabaseError('Drive deletion failed: ' + result.stderr.strip()[-300:], 'failed')
    with records(a) as c:
        c.execute('DELETE FROM managed_backups WHERE id=?', (row['id'],))


def _retain(a, d, reason, location, keep):
    for row in _rows(a, 'SELECT * FROM managed_backups WHERE database_id=? AND reason=? AND location=? ORDER BY created DESC, id DESC LIMIT -1 OFFSET ?',
                     (d['id'], reason, location, keep)):
        _remove_backup(a, row)


def nightly(a):
    """At midnight, after the services: every database here, then an encrypted copy to Drive when there is one. One that fails is
    reported and does not stop the others. Only backups this made are ever removed; ones made by hand or before a delete stay."""
    import ats_operations
    if not engine(a).get('port'):
        return {'made': 0, 'failed': []}
    import ats_move
    drive, made, failed = not a.drive_problem(), 0, []
    ats_operations.init(a)
    import ats_previews
    throwaway = {x for r in ats_previews.copies(a).values() for x in json.loads(r['databases'])}
    for d in _rows(a, 'SELECT * FROM managed_databases ORDER BY name'):
        if d['id'] in throwaway:                                # a test copy's: its data is the live site's
            continue
        if ats_move.asleep(a, d['name'], 'databases'):          # moved to another server, which makes the backups now
            continue
        try:
            with _lock(a, wait=600), at(a, d):
                row = dump(a, d, 'nightly')
                made += 1
                _retain(a, d, 'nightly', 'local', KEEP_NIGHTLY)
                if drive:
                    upload(a, d, row)
                    _retain(a, d, 'nightly', 'gdrive', KEEP_NIGHTLY)
            ats_operations.alert(a, 'database:' + d['id'] + ':backup', d['name'], 'backup', '', False)
        except Exception as error:
            failed.append(d['name'])
            a.logger.error(f"[database {d['name']}] Nightly backup failed: {error}")
            ats_operations.alert(a, 'database:' + d['id'] + ':backup', d['name'], 'backup', f"The nightly backup of the database {d['name']} failed: {str(error)[:300]}", True)
    return {'made': made, 'failed': failed}


def backup(a, args):
    d, drive, scheduled = find(a, args.get('name')), args.get('gdrive', False), args.get('scheduled', False)
    if not isinstance(drive, bool) or not isinstance(scheduled, bool):
        raise DatabaseError('gdrive and scheduled must be true or false')
    if drive and a.drive_problem():
        raise DatabaseError('Google Drive is not set up here: ' + a.drive_problem(), 'conflict')
    row = runtime.step(a, 'backup', lambda: dump(a, d, 'scheduled' if scheduled else 'manual'))
    if scheduled:                                          # the Monitor's plan keeps its copies elsewhere; here they must not pile up
        _retain(a, d, 'scheduled', 'local', KEEP_SCHEDULED)
    out = {'id': row['id'], 'filename': row['filename'], 'size_bytes': row['size'], 'location': 'local'}
    if drive:
        copy = runtime.step(a, 'upload', lambda: upload(a, d, row))
        out.update(location='local and Google Drive', uploaded=copy['filename'])
    return out


def _public_backup(row, names):
    return dict({k: row[k] for k in ('id', 'name', 'filename', 'location', 'size', 'reason', 'created', 'database_id')}, exists=row['database_id'] in names)


def backups(a, args):
    """All backups, or one database's. Those of deleted databases stay listed: they can be brought back."""
    if args.get('drive') is True:
        _read_drive(a)
    names = {d['id'] for d in _rows(a, 'SELECT id FROM managed_databases')}
    rows = _rows(a, 'SELECT * FROM managed_backups ORDER BY created DESC, id DESC')
    if args.get('name'):
        d = find(a, args['name'])
        rows = [r for r in rows if r['database_id'] == d['id']]
    return {'backups': [_public_backup(r, names) for r in rows]}


def _read_drive(a):
    """List what is on Drive but not recorded here: a server set up again after its disk died finds its backups this way."""
    problem = a.drive_problem()
    if problem:
        raise DatabaseError('Google Drive is not set up here: ' + problem, 'conflict')
    result = subprocess.run(['rclone', 'lsjson', '--recursive', '--files-only', _drive_folder(a)], capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
    if result.returncode:
        return
    import datetime
    with records(a) as c:
        for item in json.loads(result.stdout or '[]'):
            folder, _, leaf = str(item.get('Path', '')).partition('/')
            match = re.fullmatch(r'([a-z][a-z0-9_-]{0,39})_\d{8}_\d{6}_[0-9a-f]{4}\.dump\.enc', leaf)
            if not match or not PG_RE.fullmatch(folder):
                continue
            try:
                created = datetime.datetime.fromisoformat(re.sub(r'\.\d+', '', str(item.get('ModTime'))).replace('Z', '+00:00')).timestamp()
            except ValueError:
                created = time.time()
            c.execute("INSERT OR IGNORE INTO managed_backups(database_id,name,pg,filename,location,size,reason,created) VALUES ((SELECT id FROM managed_databases WHERE pg=?),?,?,?,'gdrive',?,'found on Drive',?)",
                      (folder, match.group(1), folder, leaf, int(item.get('Size') or 0), created))


def _backup_row(a, ident):
    if isinstance(ident, bool) or not isinstance(ident, int):
        raise DatabaseError('Choose a backup')
    rows = _rows(a, 'SELECT * FROM managed_backups WHERE id=?', (ident,))
    if not rows:
        raise DatabaseError('That backup no longer exists', 'notfound')
    return rows[0]


def backup_delete(a, args):
    row = _backup_row(a, args.get('id'))
    _remove_backup(a, row)
    a.audit_log('DATABASE_BACKUP_DELETED', row['name'], {'filename': row['filename'], 'location': row['location']})
    return {'deleted': True}


def backup_read(a, args):
    """One part of a local backup, for the Monitor's own off-server copies (same shape as ats_api.backup_read)."""
    import base64
    import ats_api
    row, index = _backup_row(a, args.get('id')), args.get('index', 0)
    if row['location'] != 'local' or not os.path.isfile(row['path']) or os.path.islink(row['path']):
        raise DatabaseError('That backup is not on this server', 'notfound')
    size = os.path.getsize(row['path'])
    parts = max(1, -(-size // ats_api.PART_BYTES))
    if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index < parts:
        raise DatabaseError('index is outside the backup')
    with open(row['path'], 'rb') as stream:
        stream.seek(index * ats_api.PART_BYTES)
        chunk = stream.read(ats_api.PART_BYTES)
    return {'filename': row['filename'], 'size': size, 'parts': parts, 'index': index, 'sha256': row['sha256'] if index == 0 else None, 'data': base64.b64encode(chunk).decode()}


@contextlib.contextmanager
def _archive(a, row):
    """The path of a checked, decrypted backup."""
    if row['location'] == 'local':
        if not os.path.isfile(row['path']) or os.path.islink(row['path']):
            raise DatabaseError('The backup file is gone from this server', 'notfound')
        if row['sha256'] and a.calculate_file_hash(row['path']) != row['sha256']:
            raise DatabaseError('The backup file was changed or damaged since it was made, so it was not used', 'failed')
        yield row['path']
        return
    base = os.path.join(a.BACKUP_DIR, 'databases')
    os.makedirs(base, mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.ats-restore-', dir=base) as scratch:
        result = subprocess.run(['rclone', 'copy', _drive_folder(a, row) + '/' + row['filename'], scratch, '--bwlimit', a.RCLONE_BWLIMIT], capture_output=True, text=True, timeout=6 * 3600, stdin=subprocess.DEVNULL)
        sealed, opened = os.path.join(scratch, row['filename']), os.path.join(scratch, 'backup.dump')
        if result.returncode or not os.path.isfile(sealed):
            raise DatabaseError('Drive download failed: ' + result.stderr.strip()[-300:], 'unreachable')
        if row['sha256'] and a.calculate_file_hash(sealed) != row['sha256']:
            raise DatabaseError('The copy on Drive does not match the one that was uploaded, so it was not used', 'failed')
        if not a._decrypt_file(sealed, opened):
            raise DatabaseError('The copy on Drive could not be decrypted. It needs the backup key of the server that made it (.backup_key in ATS\'s folder).', 'failed')
        yield opened


def _load(a, d, database, archive):
    """Read a dump into an empty database with the owner's rights only, all of it or none."""
    with _maintenance(a, d) as env:
        _tool(a, 'pg_restore', ['--no-owner', '--no-privileges', '--exit-on-error', '--single-transaction', '--dbname=' + database, archive], env)


def _replace(a, d, archive):
    """Rebuild a database from a dump beside the live one and swap it in at the end."""
    q, fresh, old = pg.name, d['pg'] + '_new', d['pg'] + '_old'
    with admin(a, timeout=6 * 3600) as c:
        names = [r[0] for r in c.query('SELECT datname::text FROM pg_database WHERE datname IN ($1,$2,$3)', [d['pg'], fresh, old]).rows]
        if d['pg'] not in names and old in names:                         # cut short between the two renames
            c.run(f"ALTER DATABASE {q(old)} RENAME TO {q(d['pg'])}")
            names.remove(old)
        for leftover in (fresh, old):                                     # from a restore that was cut short
            if leftover in names:
                c.run(f'DROP DATABASE {q(leftover)}')
        try:
            _make_empty(a, c, d, fresh)
            runtime.step(a, 'restore', lambda: _load(a, d, fresh, archive))

            def swap():
                c.run(f"ALTER DATABASE {q(d['pg'])} ALLOW_CONNECTIONS false")
                try:
                    for _ in range(50):
                        _end_sessions(c, 'datname', d['pg'])
                        _end_sessions(c, 'datname', fresh)
                        if not c.query('SELECT 1 FROM pg_stat_activity WHERE datname IN ($1,$2)', [d['pg'], fresh]).rows:
                            break
                        time.sleep(0.1)
                    c.run(f"BEGIN; ALTER DATABASE {q(d['pg'])} RENAME TO {q(old)}; ALTER DATABASE {q(fresh)} RENAME TO {q(d['pg'])}; COMMIT")
                except BaseException:
                    with contextlib.suppress(pg.PgError):
                        c.run('ROLLBACK')
                    c.run(f"ALTER DATABASE {q(d['pg'])} ALLOW_CONNECTIONS true")
                    raise
                c.run(f'DROP DATABASE {q(old)}')
            runtime.step(a, 'swap', swap, 'Putting the restored data in its place')
        except BaseException:
            with contextlib.suppress(Exception):
                with admin(a, timeout=60) as cleaner:
                    cleaner.run(f'DROP DATABASE IF EXISTS {q(fresh)}')
            raise


def described(a, given):
    """({user: access}, what is here already) for a database another server described, or an error when this ATS would not make it."""
    d, held = given['record'], given['secrets']
    if not ID_RE.fullmatch(d['id']) or not NAME_RE.fullmatch(d['name']) or not re.fullmatch(r'[a-z][a-z0-9_]{1,60}', d['pg']):
        raise DatabaseError('The other server described a database this ATS cannot make')
    r = _roles(d)
    logins = {r['rw']: 'write', r['ro']: 'read', r['adm']: 'write'}
    for s in held:
        if s['access'] not in ('write', 'read') or not (s['role'] in logins or re.fullmatch(re.escape(d['pg']) + r'_l[0-9a-f]{6}', s['role'])):
            raise DatabaseError('The other server described a database user this ATS cannot make')
        logins[s['role']] = s['access']
    same = _rows(a, 'SELECT * FROM managed_databases WHERE id=? OR name=? OR pg=?', (d['id'], d['name'], d['pg']))
    if any(x['id'] != d['id'] or x['pg'] != d['pg'] for x in same):
        raise DatabaseError(f"This server already has a database named {d['name']}", 'conflict')
    return logins, same


def keep_records(a, d, held, logins):
    """ATS's own records of a database as the other server described them. Returns the users it no longer has."""
    with records(a) as store:
        store.execute('INSERT INTO managed_databases(id,name,pg,public,seconds,rows,created,used_by) VALUES (?,?,?,0,?,?,?,?) '
                      'ON CONFLICT(id) DO UPDATE SET seconds=excluded.seconds, rows=excluded.rows, name=excluded.name, used_by=excluded.used_by',
                      tuple(d[k] for k in ('id', 'name', 'pg', 'seconds', 'rows', 'created', 'used_by')))
        gone = [x['role'] for x in store.execute('SELECT role FROM managed_secrets WHERE database_id=?', (d['id'],)) if x['role'] not in logins]
        store.execute('DELETE FROM managed_secrets WHERE database_id=?', (d['id'],))
        for s in held:
            row = {k: s[k] for k in ('database_id', 'role', 'access', 'sha256', 'hint', 'service', 'variable', 'web', 'created')}
            store.execute('INSERT INTO managed_secrets(%s) VALUES (%s)' % (','.join(row), ','.join('?' * len(row))), tuple(row.values()))
    return gone


def arrive(a, given, archive):
    """A database that moves here from another server (ats_move.py): the same names, users and secrets, so everything that has its
    secret goes on working, and the dump's content in place of whatever was here before. The caller holds _lock."""
    d, held, q, r = given['record'], given['secrets'], pg.name, _roles(given['record'])
    logins, same = described(a, given)
    known = bool(same)
    if not known:
        _drop(a, d)                                       # users left by an attempt that was cut short; ATS has no record of them
    with admin(a, timeout=60) as c:
        there = {x[0] for x in c.query('SELECT rolname::text FROM pg_roles').rows}
        for role in (r['connect'], r['own']):
            if role not in there:
                c.run(f'CREATE ROLE {q(role)} NOLOGIN')
        for role, access in logins.items():
            if role not in there:
                _login_role(c, d, role, access, None)
        c.run(f"GRANT ats_maintenance TO {q(r['adm'])}")
    gone = keep_records(a, d, held, logins)
    d = find(a, d['id'])
    with admin(a, timeout=60) as c:
        if not c.query('SELECT 1 FROM pg_database WHERE datname IN ($1,$2)', [d['pg'], d['pg'] + '_old']).rows:
            _make_empty(a, c, d, d['pg'])
    _replace(a, d, archive)
    with admin(a, timeout=60) as c:
        for role in logins:
            verifier = given['verifiers'].get(role) or ''
            if role == r['adm'] or not verifier.startswith('SCRAM-SHA-256$'):
                verifier = ''
            c.run(f"ALTER ROLE {q(role)} LOGIN PASSWORD {pg.literal(verifier) if verifier else 'NULL'}")
        for role in gone:                                  # unlinked on the other server since this copy was made
            c.run(f'DROP OWNED BY {q(role)}')
            c.run(f'DROP ROLE IF EXISTS {q(role)}')
    write_state(a)
    a.audit_log('DATABASE_ARRIVED', d['name'], {'id': d['id']})
    return d


def restore(a, args):
    """Put a database back to a backup. It is rebuilt beside the live one and swapped in at the end, so a backup that does not load
    changes nothing; the state from just before is backed up first."""
    d, row = find(a, args.get('name')), _backup_row(a, args.get('backup_id'))
    if args.get('confirm') != d['name']:
        raise DatabaseError('Type the database name to confirm the restore')
    if row['database_id'] != d['id']:
        raise DatabaseError('That backup is of another database. Bring it back as a new database instead.')
    with _archive(a, row) as archive:
        before = runtime.step(a, 'backup', lambda: dump(a, d, 'before restore'))
        _replace(a, d, archive)
    _retain(a, d, 'before restore', 'local', KEEP_BEFORE_RESTORE)
    a.audit_log('DATABASE_RESTORED', d['name'], {'filename': row['filename'], 'before': before['filename']})
    return {'name': d['name'], 'restored': row['filename'], 'before': before['filename']}


def revive(a, args):
    """A backup as a new database with new secrets: one that was deleted, a copy to look at, or one brought over from another
    server as a file."""
    name, path = _name(args.get('name')), args.get('file')
    if path is not None:
        path = runtime.safe_path(path)
        try:
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as stream:
                if stream.read(5) != b'PGDMP':
                    raise DatabaseError('That file is not a database backup made by ATS or pg_dump --format=custom')
        except OSError as error:
            raise DatabaseError(f'{path} cannot be read: {error.strerror}') from None
        source, label = contextlib.nullcontext(path), os.path.basename(path)
    else:
        row = _backup_row(a, args.get('backup_id'))
        source, label = _archive(a, row), row['filename']
    with source as archive:
        d, _ = _create(a, name)            # nobody sees this first secret: the job's result is kept in a file, so one is made afterwards
        try:
            runtime.step(a, 'restore', lambda: _load(a, d, d['pg'], archive))
        except BaseException:
            _forget(a, d)
            raise
    a.audit_log('DATABASE_REVIVED', name, {'filename': label})
    return {'name': name, 'id': d['id'], 'from': label}


def _forget(a, d):
    _drop(a, d)
    with records(a) as c:
        c.execute('DELETE FROM managed_secrets WHERE database_id=?', (d['id'],))
        c.execute('DELETE FROM managed_databases WHERE id=?', (d['id'],))
    write_state(a)


def delete(a, args):
    """Refused while anything uses the database or it is open to the outside, and always after a last backup that is never tidied away."""
    d = find(a, args.get('name'))
    if args.get('confirm') != d['name']:
        raise DatabaseError('Type the database name to confirm the delete')
    using = [s['service'] for s in secrets_of(a, d) if s['service']] + [f"{x['service']} on {x['server']}" for x in json.loads(d['used_by'])]
    if using:
        raise DatabaseError(f"{', '.join(using)} still use{'s' if len(using) == 1 else ''} {d['name']}. Unlink {'it' if len(using) == 1 else 'them'} first.", 'conflict')
    if d['public']:
        raise DatabaseError(f"{d['name']} is open to the outside. Turn outside access off first.", 'conflict')
    last = runtime.step(a, 'backup', lambda: dump(a, d, 'before delete'))
    runtime.step(a, 'remove', lambda: _forget(a, d))
    a.audit_log('DATABASE_DELETED', d['name'], {'id': d['id'], 'last_backup': last['filename']})
    return {'deleted': d['name'], 'last_backup': {'id': last['id'], 'filename': last['filename'], 'size': last['size']}}


# ── views ─────────────────────────────────────────────────────────────────
def view(a, d, sizes=None, last=None):
    e, held = engine(a), secrets_of(a, d)
    own = {s['role']: s for s in held if not s['service']}
    shown = lambda s: {'hint': s['hint'], 'created': s['created']} if s else None
    r = _roles(d)
    if last is None:
        last = {x['database_id']: x['at'] for x in _rows(a, 'SELECT database_id, MAX(created) AS at FROM managed_backups GROUP BY database_id')}
    return {'id': d['id'], 'name': d['name'], 'pg': d['pg'], 'created': d['created'], 'public': bool(d['public']),
            'web': f"https://{e['host']}/{d['name']}" if e.get('host') else None, 'limits': {'seconds': d['seconds'], 'rows': d['rows']},
            'secrets': {'write': shown(own.get(r['rw'])), 'read': shown(own.get(r['ro']))},
            'services': [{'name': s['service'], 'access': s['access'], 'variable': s['variable'], 'web': bool(s['web'])} for s in held if s['service']],
            'used_by': json.loads(d['used_by']), 'size': (sizes or {}).get(d['pg']), 'last_backup': last.get(d['id'])}


def listing(a, args=None):
    """Everything the Databases page shows. Works, and says so, while PostgreSQL is stopped or not set up."""
    import ats_datamap
    import ats_rewind
    e = engine(a)
    state = {'ready': bool(e.get('port')), 'running': False, 'version': None, 'error': None, 'installed': bool(bindir()), 'can_install': bool(runtime.package_manager()),
             'port': e.get('port'), 'data': e.get('data'), 'host': e.get('host'), 'tunnel': e.get('tunnel'), 'suggested_host': 'database.' + a.MAIN_DOMAIN,
             'gateway': False, 'drive': not a.drive_problem(), 'rewind': ats_rewind.status(a)}
    sizes = {}
    if state['ready']:
        try:
            with admin(a, timeout=5) as c:
                state['version'] = c.query('SHOW server_version').rows[0][0].split()[0]
                sizes = dict(c.query("SELECT datname::text, pg_database_size(oid) FROM pg_database WHERE datname LIKE '%\\_____'").rows)
                state['running'] = True
        except (DatabaseError, pg.PgError, pg.PgTimeout, pg.PgUnavailable) as error:
            state['error'] = str(error)[:300]
            if not bindir(e.get('version')):
                state['error'] = f"The databases were made with PostgreSQL {e.get('version')}, which is no longer installed here. Install that version again; the data is untouched."
        import ats_copies
        for own in ats_copies.engines(a):
            with contextlib.suppress(DatabaseError, pg.PgError, pg.PgTimeout, pg.PgUnavailable), on(own), admin(a, timeout=5) as c:
                sizes.update(c.query("SELECT datname::text, pg_database_size(oid) FROM pg_database WHERE datname LIKE '%\\_____'").rows)
        state['gateway'] = bool(_rows(a, 'SELECT 1 FROM managed_databases WHERE public=1')) and bool(a.check_systemd_active(GATEWAY))
    return {'engine': state, 'databases': [dict(view(a, d, sizes), rewind=ats_rewind.windows_of(a, d) if state['rewind']['on'] else []) for d in _rows(a, 'SELECT * FROM managed_databases ORDER BY name')],
            'services': ats_datamap.overview(a, refresh=bool((args or {}).get('refresh')))}


# ── upkeep ────────────────────────────────────────────────────────────────
def upkeep(a):
    """Run by the daemon when it starts and every ten minutes: keep each service's record of where its data is, keep the gateway's
    copy the same as this ATS version, and report a PostgreSQL that is down."""
    import ats_datamap
    import ats_operations
    ats_datamap.sync(a)
    e = engine(a)
    if not e.get('port'):
        return
    ats_operations.init(a)
    try:
        with admin(a, timeout=10) as c:
            c.query('SELECT 1')
        down = ''
    except (DatabaseError, pg.PgError, pg.PgTimeout) as error:
        down = str(error)[:300]
    ats_operations.alert(a, 'databases:engine', 'SYSTEM', 'database', 'Databases: ' + down, bool(down))
    if _rows(a, 'SELECT 1 FROM managed_databases WHERE public=1'):
        with _lock(a, wait=5):
            if install_gateway(a):
                write_state(a)
                a.run_root(['systemctl', 'restart', GATEWAY])


async def worker(a):
    import asyncio
    import ats_rewind

    async def look():
        while True:
            try:
                await asyncio.to_thread(upkeep, a)
            except Exception:
                a.logger.exception('Database upkeep failed')
            await asyncio.sleep(600)
    await asyncio.gather(look(), ats_rewind.worker(a))


def tunnel_user(a):
    """(host, tunnel ID, gateway port) while databases are reachable from outside, else None. For the tunnel pages and checks."""
    e = engine(a)
    if e.get('host') and e.get('gate_port') and _rows(a, 'SELECT 1 FROM managed_databases WHERE public=1'):
        return e['host'], e.get('tunnel'), e['gate_port']
    return None


def run(a, op, args):
    import ats_datamap
    import ats_offsite
    import ats_restore_test
    import ats_rewind
    simple = {'databases.list': listing, 'databases.backups': backups, 'databases.backup.read': backup_read, 'databases.setup': setup,
              'databases.backup.test': ats_restore_test.verify_database, 'databases.backup.fetch': ats_offsite.fetch_database,
              'databases.where': ats_datamap.get, 'databases.where.set': ats_datamap.set_where,
              'databases.rewind': ats_rewind.rewind, 'databases.rewind.set': ats_rewind.set_settings}
    locked = {'databases.engine': engine_action, 'databases.create': create, 'databases.rename': rename, 'databases.secret': change_secret,
              'databases.limits': set_limits, 'databases.host': set_host, 'databases.public': set_public, 'databases.link': link, 'databases.unlink': unlink,
              'databases.used_by': set_used_by, 'databases.backup': backup, 'databases.backup.delete': backup_delete, 'databases.restore': restore,
              'databases.revive': revive, 'databases.delete': delete}
    try:
        if op in simple:
            return simple[op](a, args)
        _ready(a)
        named = args.get('name') if op not in ('databases.create', 'databases.revive') else None
        with _lock(a), at(a, find(a, named)) if named else contextlib.nullcontext():
            return locked[op](a, args)
    except DatabaseError as error:
        raise a.ServiceOpError(str(error), error.code) from None
    except pg.PgError as error:
        raise a.ServiceOpError('PostgreSQL: ' + str(error)[:300]) from None
    except (pg.PgUnavailable, pg.PgTimeout) as error:
        raise a.ServiceOpError(str(error)[:300]) from None
