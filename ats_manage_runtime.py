"""Noninteractive ATS service operations, shared with signed webhook updates."""
import collections
import contextlib
import datetime
import fcntl
import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import threading
import time

import ats_apps
import ats_gate
import ats_github
import ats_old_receiver
import ats_steady
import ats_turn


def row(a, name):
    a.validate_service_name(name)
    value = a.db.query('SELECT * FROM services WHERE name=?', (name,), fetch_one=True)
    if not value:
        raise a.ServiceOpError('Service not found', 'notfound')
    return dict(value)


def base(s):
    value = s['storage_path'].rstrip('/')
    return value[:-4] if value.endswith('/api') else value


def paths(a, s):
    return a.get_service_path(s['storage_path'], s['name']), os.path.join(base(s), 'database', s['name'])


def safe_path(path):
    if not isinstance(path, str) or not re.fullmatch(r'/[A-Za-z0-9_./-]+', path) or '..' in path.split('/'):
        raise ValueError('Service storage paths must be absolute and contain only letters, digits, /, _, . and -')
    return path


def atomic(path, text, mode=0o600):
    fd, tmp = tempfile.mkstemp(prefix='.ats-', dir=os.path.dirname(path))
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, 'w') as out:
            out.write(text)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def environment(value):
    if not isinstance(value, dict) or len(value) > 200:
        raise ValueError('env must be an object with at most 200 entries')
    for key, val in value.items():
        if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,127}', key):
            raise ValueError('Invalid environment variable name')
        if not isinstance(val, str) or len(val) > 4096 or any(c in val for c in '\0\r\n'):
            raise ValueError('Environment values must be single-line strings')
    return value


def write_env(a, s, env):
    directory, _ = paths(a, s)
    def quote(v):
        return '"' + v.replace('\\', '\\\\').replace('"', '\\"').replace('`', '\\`').replace('$', '\\$') + '"'
    atomic(os.path.join(directory, '.ats.env'), ''.join(k + '=' + quote(v) + '\n' for k, v in environment(env).items()))
    atomic(os.path.join(directory, '.ats.docker.env'), ''.join(k + '=' + v + '\n' for k, v in env.items()))
    for filename in ('.ats.env', '.ats.docker.env'):
        shutil.chown(os.path.join(directory, filename), user=a.SERVICE_USER, group=a.SERVICE_GROUP)


def unit(a, s, own_config=True):
    directory, database = paths(a, s)
    safe_path(directory); safe_path(database)
    logs = os.path.join(directory, 'logs')
    cfg = a.ServiceConfig(name=s['name'], port=s['port'], domain=s['domain'], storage_path=s['storage_path'],
                          repo_url=s['repo_url'], workers=s['workers'], max_memory_mb=s['max_memory_mb'],
                          cpu_quota=s['cpu_quota'], runtime=s['runtime'], entrypoint=s.get('entrypoint') or 'app:app', app_server=s.get('app_server') or '')
    if s['runtime'] not in ats_apps.CONTAINERS:
        cfg.command, cfg.path = ats_apps.exec_start(s, directory, logs) or ('', '')
        content = a.generate_systemd_service(cfg, directory, logs, database, own_config=own_config)
        return content.replace('# Environment\n', f'# Environment\nEnvironmentFile=-{directory}/.ats.env\n')
    if s['runtime'] == 'compose':
        import ats_compose
        return ats_compose.unit(a, s)
    docker = shutil.which('docker')
    if not docker:
        raise a.ServiceOpError('Docker is not installed')
    docker = safe_path(docker)
    name = s['name']
    # systemd starts the Docker client as the service user; it needs socket access.
    return f'''[Unit]
Description={name} [ATS managed Docker]
After=network-online.target docker.service
Requires=docker.service
[Service]
Type=simple
User={a.SERVICE_USER}
Group={a.SERVICE_GROUP}
WorkingDirectory={directory}
ExecStartPre=-{docker} rm -f ats-{name}
ExecStart={docker} run --rm --name ats-{name} --publish 127.0.0.1:{s['port']}:{s['container_port']} --memory {s['max_memory_mb']}m --cpus {s['cpu_quota']/100:g} --restart no --env-file {directory}/.ats.docker.env --volume {database}:/data ats-{name}:latest
ExecStop={docker} stop -t 20 ats-{name}
StandardOutput=append:{logs}/stdout.log
StandardError=append:{logs}/stderr.log
Restart=on-failure
RestartSec=5
TimeoutStartSec=120
TimeoutStopSec=30
NoNewPrivileges=true
[Install]
WantedBy=multi-user.target
'''


def logrotate(a, s):
    directory, _ = paths(a, s)
    root = getattr(a, 'LOGROTATE_DIR', '/etc/logrotate.d')
    os.makedirs(root, exist_ok=True)
    atomic(os.path.join(root, 'ats-' + s['name']), f'''{directory}/logs/*.log {{
    weekly
    rotate 4
    compress
    copytruncate
    missingok
    notifempty
    su {a.SERVICE_USER} {a.SERVICE_GROUP}
}}
''', 0o644)


STEP_TITLES = {
    'tunnel': 'Making its own tunnel', 'clone': 'Getting the code', 'deps': 'Installing dependencies', 'compile': 'Building the app', 'swap': 'Putting the new version in place', 'build': 'Building the Docker image', 'unit': 'Writing the systemd unit',
    'cloudflare': 'Adding the Cloudflare route', 'start': 'Starting the service', 'health': 'Checking that the service is healthy',
    'backup': 'Backing up', 'stop': 'Stopping the service', 'disable': 'Disabling at boot', 'container': 'Removing the container and image',
    'files': 'Deleting service files', 'backups': 'Deleting backups', 'record': 'Removing the service from ATS', 'reload': 'Reloading systemd',
    'validate': 'Validating the config', 'write': 'Writing the config', 'restart': 'Restarting', 'checkout': 'Checking out the commit',
    'recover': 'Restoring the previous code', 'prepare': 'Updating package lists', 'install': 'Installing packages', 'enable': 'Starting the service',
    'access': 'Granting access', 'sign_in': 'Starting the sign-in', 'verify': 'Verifying', 'fetch_backup': 'Getting the backup from the Monitor', 'restore_test': 'Restoring it in a place of its own and opening what is in it',
    'rewind_set': 'Keeping the history of the databases', 'rewind_replay': 'Going back to that moment, in a place of its own', 'rewind_take': 'Taking the database out of it',
    'move_tunnel': 'Preparing the address on the old server', 'move_copy': 'Copying the files while the site runs', 'move_databases': 'Copying the databases while they run',
    'move_hold': 'Stopping the service on the old server', 'move_last': 'Copying what changed since', 'move_check': 'Starting it on this server and checking it',
    'move_release': 'Taking over from the old server', 'copy_engine': 'Giving the databases a PostgreSQL of their own', 'copy_round': 'Copying the last changes while the site runs',
    'dns': 'Updating the DNS records', 'upload': 'Uploading the backup', 'restore': 'Putting the backup back', 'remove': 'Deleting the database',
}


def log(a, message, level='info'):
    """A progress line for whoever started the job (Monitor's job log); silent for callers without one."""
    getattr(a, 'api_log', lambda message, level='info': None)(message, level)


def step(a, name, fn, title=None):
    """`title`: what this step is here, where its usual words would say something else."""
    emit = getattr(a, 'api_emit', lambda event: None)
    log(a, '▸ ' + (title or STEP_TITLES.get(name, name.replace('_', ' ').capitalize())) + '...')
    emit({'t': 'step', 'id': name, 'state': 'start'})
    try:
        result = fn()
    except Exception:
        emit({'t': 'step', 'id': name, 'state': 'fail'})
        raise
    emit({'t': 'step', 'id': name, 'state': 'done'})
    return result


def user(a, argv, directory, timeout=600, stream=False):
    """Run a command as the service user. `stream=True` (slow steps: clone, pull, installs, builds) sends each output line to
    the job log as it appears; quick queries whose output is parsed (rev-parse, status) are never streamed."""
    if stream and getattr(a, 'api_log', None) and hasattr(a, 'run_as_gaia_streaming'):
        rc, out = a.run_as_gaia_streaming(argv, cwd=directory, timeout=timeout, on_line=lambda line: log(a, line))
        if rc:
            raise a.ServiceOpError(a.redact_repo_url((out or 'Command failed')[-2000:]))
        return out.strip()
    rc, out, err = a.run_as_gaia(argv, cwd=directory, timeout=timeout, capture=True)
    if rc:
        # Commands may contain private repository URLs; redact before surfacing.
        raise a.ServiceOpError(a.redact_repo_url((err or out or 'Command failed')[-2000:]))
    return out.strip()


def git_remote(a, argv, directory, url, timeout=600, stream=True):
    """A git command that talks to the repository (clone, fetch, pull). A failure that looks like GitHub refusing access
    ends with what to do about it (log the service user in with gh), instead of git's bare "could not read Username"."""
    import ats_store
    app = ats_store.which(url)
    if app:                                                  # from the app store: its repository is made on the spot
        return ats_store.git(a, app, lambda argv: user(a, argv, directory, timeout=timeout, stream=stream), argv)
    try:
        return user(a, argv, directory, timeout=timeout, stream=stream)
    except a.ServiceOpError as error:
        extra = ats_github.hint(str(error), url, a.SERVICE_USER)
        if not extra:
            raise
        raise a.ServiceOpError(str(error).rstrip() + '\n' + extra.strip(), getattr(error, 'code', 'failed')) from None


def adopt_gh(a, name, s, directory, say):
    """A service whose URL still carries a token switches to gh once gh can read the repository: the token leaves the
    database and .git/config. If the check fails nothing changes, so the update goes on with the token as before."""
    url = s.get('repo_url') or ''
    if not ats_github.has_token(url) or not ats_github.ready(a.SERVICE_USER):
        return
    clean = ats_github.plain(url)
    try:
        user(a, ['git', 'ls-remote', '--exit-code', '--heads', '--', clean, s.get('branch') or 'main'], directory, timeout=60)
    except a.ServiceOpError:
        say('gh cannot read this repository yet, so its URL keeps the existing token.', 'warning')
        return
    user(a, ['git', 'remote', 'set-url', 'origin', clean], directory)
    sql(a, 'UPDATE services SET repo_url=?,updated_at=CURRENT_TIMESTAMP WHERE name=?', (clean, name))
    s['repo_url'] = clean
    a.audit_log('REPO_URL_GH', name, {'repo_url': clean})
    say('GitHub access now goes through gh: the token was removed from the repository URL.')


def dependencies(a, s, recreate=False):
    directory, _ = paths(a, s)
    if s['runtime'] == 'compose':
        import ats_compose
        ats_compose.build(a, s, recreate)
    elif s['runtime'] == 'docker':
        if not os.path.isfile(os.path.join(directory, 'Dockerfile')):
            raise ValueError('Docker runtime requires a Dockerfile in the repository root')
        import ats_docker
        argv = ['docker', 'build'] + (['--no-cache'] if recreate else []) + ['-t', 'ats-' + s['name'] + ':latest', '.']
        with ats_docker.watch(a, s['name'], ['ats-' + s['name'] + ':latest']):
            user(a, argv, directory, timeout=1800, stream=True)
    elif s['runtime'] in ats_apps.BUILT and ats_apps.new_style(s):
        ats_apps.prepare(a, s, directory)
    elif s['runtime'] == 'node':
        if not os.path.isfile(os.path.join(directory, 'package.json')):
            raise ValueError('Node runtime requires package.json')
        user(a, ['npm', 'ci' if os.path.isfile(os.path.join(directory, 'package-lock.json')) else 'install', '--omit=dev'], directory, stream=True)
    else:
        venv = os.path.join(directory, 'venv')
        if not os.path.isfile(os.path.join(venv, 'bin', 'python')):
            user(a, ['python3', '-m', 'venv', venv], directory, stream=True)
        python = os.path.join(venv, 'bin', 'python')
        req = os.path.join(directory, 'requirements.txt')
        if os.path.isfile(req):
            user(a, [python, '-m', 'pip', 'install', '-r', req], directory, stream=True)
        user(a, [python, '-m', 'pip', 'install', 'gunicorn', 'flask'], directory, stream=True)
        if ats_apps.new_style(s):
            ats_apps.prepare(a, s, directory)


def sql(a, statement, values=()):
    with contextlib.closing(sqlite3.connect(a.DB_FILE, timeout=30)) as connection:
        with connection:
            connection.execute('PRAGMA foreign_keys=ON')
            connection.execute(statement, values)


@contextlib.contextmanager
def global_lock(a):
    # Domain/port uniqueness and Cloudflare writes must be serialized across services.
    with open(os.path.join(a.ATS_HOME, 'manage.lock'), 'a') as lock:
        os.chmod(lock.name, 0o600)
        def take():
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise a.ServiceBusyError('Another deployment or configuration change is running') from None
        ats_turn.wait(take, a.ServiceBusyError, getattr(a, 'api_log', None))
        yield


def validate(a, args, current=None):
    import ats_api
    settings = ats_api.run(a, 'settings.get', {})
    s = dict(current or {})
    defaults = settings['defaults']
    for key in ('runtime', 'branch', 'workers', 'max_memory_mb', 'cpu_quota', 'container_port'):
        s.setdefault(key, defaults[key])
    s.update(args)
    s['name'] = a.validate_service_name(s.get('name', ''))
    s['repo_url'] = a.validate_git_url(s.get('repo_url', ''))
    s['branch'] = a.validate_branch(s['branch'])
    s['domain'] = a.validate_domain(s.get('domain', ''), exclude_name=s['name'] if current else None)
    auto = s['runtime'] == 'auto' and not current              # what it is, is read from the code once that is here (ats_apps.settle)
    if s['runtime'] not in ats_apps.RUNTIMES and not auto:
        raise ValueError('runtime must be python, node, static, docker or compose')
    s['workers'] = a.validate_workers(s['workers'])
    s['max_memory_mb'] = a.validate_memory(s['max_memory_mb'])
    s['cpu_quota'] = a.validate_cpu(s['cpu_quota'])
    port = s.get('port') or ats_api.run(a, 'ports.suggest', {})['port']
    s['port'] = current['port'] if current and port == current['port'] else a.validate_port(str(port))
    if s['runtime'] == 'compose' and 'container_port' not in args and not (current or {}).get('container_port'):
        s['container_port'] = None                            # as the Compose file says
    cp = s.get('container_port') or 8000
    if isinstance(cp, bool) or not isinstance(cp, int) or not 1 <= cp <= 65535:
        raise ValueError('container_port must be between 1 and 65535')
    s['container_port'] = cp if s['runtime'] != 'compose' or s.get('container_port') else None
    if not current:
        s['storage_path'] = a.validate_storage(s.get('storage_root') or settings['storage_root'])
    safe_path(s['storage_path'])
    if s.get('entrypoint'):
        if s['runtime'] != 'python' and not auto:
            raise ValueError('An app entry point only applies to Python services')
        s['entrypoint'] = a.validate_entrypoint(s['entrypoint'])
        if s['entrypoint'] == 'app:app': s['entrypoint'] = None        # the default
    else:
        s['entrypoint'] = None
    if 'env' in s:
        environment(s['env'])
        # Variables from the service's environment file override the unit's own Environment= lines in systemd, whatever
        # their order. A Node service gets PORT from ATS (the port its route and health check use): a PORT variable would
        # silently move the app to another port and take the site down.
        no_port_variable(s)
    if not auto:
        ats_apps.validate(s)
    if not current or 'tunnel' in args:
        s['tunnel'] = tunnel_choice(a, s.get('tunnel'))
        import ats_balance
        if any(t['id'] == s['tunnel'] and owner != s['name'] for owner, t in ats_balance.shared(a).items()):
            raise ValueError('That tunnel serves one load-balanced site only; choose another tunnel')
    s['database_mode'] = s.get('database_mode') or 'local'
    if s['database_mode'] not in ('local', 'remote'):
        raise ValueError('database_mode must be local (files on this server, backed up) or remote (another host)')
    if 'auto_update' in args and not isinstance(args['auto_update'], bool):
        raise ValueError('auto_update must be boolean')
    s['auto_update'] = bool(s.get('auto_update', True))
    s['private'] = ats_gate.prepared(s.get('private'))
    import ats_store
    if not current:
        s['store'] = ats_store.prepared(a, s, s.get('store'))
        if s['store'] and s['runtime'] != 'compose':
            raise ValueError('An app from the store runs with Docker Compose')
    elif s['repo_url'] != current['repo_url'] and ats_store.which(s['repo_url']):
        raise ValueError('Install an app from the App store as a service of its own')
    return s


def no_port_variable(s):
    if s['runtime'] == 'node' and 'PORT' in (s.get('env') or {}):
        raise ValueError(f"PORT is set by ATS for Node services (it is always the service's port, {s['port']}). "
                         "Remove it from the environment variables; change the port in the configuration instead.")


def tunnel_choice(a, wanted):
    """The registry ID of the tunnel a service should use (the default when none is asked for); None when this server has no
    tunnel registry and no tunnel config (the deploy then fails at the route, as it always has)."""
    import ats_tunnels
    if wanted is not None and (not isinstance(wanted, str) or not ats_tunnels.KEY_RE.fullmatch(wanted)):
        raise ValueError('tunnel must be the ID or name of one of this server\'s tunnels')
    try:
        return ats_tunnels.get(a, wanted or None)['id']
    except ats_tunnels.TunnelError as error:
        if wanted or error.code != 'not_configured':
            raise ValueError(str(error)) from None
        return None


def cf_for(a, s):
    """The Cloudflare manager of the tunnel that serves service `s`."""
    import ats_tunnels
    try:
        return ats_tunnels.for_service(a, s)
    except ats_tunnels.TunnelError as error:
        raise a.ServiceOpError(str(error), error.code) from None


def hostname_free(a, s, cf, port=None):
    """Refuse a hostname this tunnel or another tunnel on this server already routes elsewhere."""
    import ats_tunnels
    try:
        if hasattr(cf, 'ensure_hostname_free'):
            cf.ensure_hostname_free(s['domain'], port) if port is not None else cf.ensure_hostname_free(s['domain'])
        ats_tunnels.ensure_hostname_free(a, s['domain'], (cf.tunnel or {}).get('id') if getattr(cf, 'tunnel', None) else s.get('tunnel'))
    except ValueError as exc:
        raise a.ServiceOpError(str(exc), 'conflict') from None


def at_commit(a, directory, wanted):
    """Put a clone on exactly the commit another server runs: on its branch, or on no branch when that server is on none."""
    if not re.fullmatch(r'[0-9a-f]{40,64}', str(wanted.get('commit') or '')):
        raise a.ServiceOpError('The commit to use is not known', 'validation')
    user(a, ['git', 'checkout', '--force', '--detach', wanted['commit']] if wanted.get('detached') else ['git', 'reset', '--hard', wanted['commit']], directory)


def deploy(a, args, staged=None, preview=None):
    """`staged` ({'commit', 'detached'}): a copy for a move, at that commit and switched off; ats_move.py fills it and starts it.
    `preview` (ats_previews.Hook): a test copy of another service, which has its own ref and data."""
    started = time.time()
    name = a.validate_service_name(args.get('name', ''))
    with global_lock(a), a.service_lock(name):
        if a.db.query('SELECT id FROM services WHERE name=?', (name,), fetch_one=True):
            raise a.ServiceOpError('Service already exists', 'conflict')
        wanted_tunnel = new_tunnel_args(a, args)
        s = validate(a, {k: v for k, v in args.items() if k != 'new_tunnel'})
        if hasattr(a, 'ensure_unit_name_free'):
            try:
                a.ensure_unit_name_free(name)
            except ValueError as exc:
                raise a.ServiceOpError(str(exc), 'conflict') from None
        cf = cf_for(a, s) if wanted_tunnel is None else None
        if wanted_tunnel is not None:
            import ats_tunnels
            try:
                ats_tunnels.ensure_hostname_free(a, s['domain'], None)
            except ValueError as exc:
                raise a.ServiceOpError(str(exc), 'conflict') from None
        elif not s['tunnel'] and not os.path.isfile(cf.config_path):
            # Without this the clone and the install would run for minutes first, only to fail at the route.
            raise a.ServiceOpError('This server has no Cloudflare tunnel yet, so the site could not be reached. Set one up first (Monitor: Settings > '
                                   'This server > Tunnels, or run sudo python3 app.py and choose T).', 'conflict')
        if cf is not None:
            hostname_free(a, s, cf)
        directory, database = paths(a, s)
        log_path = os.path.join(getattr(a, 'LOGROTATE_DIR', '/etc/logrotate.d'), 'ats-' + name)
        locations = [directory, database, a._unit_path(name), log_path]
        if any(os.path.lexists(path) for path in locations):
            raise a.ServiceOpError('A service path already exists; resolve it before deploying', 'conflict')
        route_created = False
        made_tunnel = None
        if wanted_tunnel is not None:
            # A tunnel of its own for this service, made last of all checks: a deploy that fails from here on deletes it again.
            made_tunnel = step(a, 'tunnel', lambda: own_tunnel(a, wanted_tunnel))
            s['tunnel'] = made_tunnel['id']
            cf = cf_for(a, s)
        import ats_balance
        import ats_operations as ops
        record = ops.begin(a, s, 'deploy')
        a.audit_log('DEPLOY_START', name, {'runtime': s['runtime']})
        try:
            for parent in (os.path.dirname(directory), os.path.dirname(database)):
                os.makedirs(parent, mode=0o755, exist_ok=True)
            os.makedirs(directory, mode=0o750)
            os.makedirs(database, mode=0o750)
            for path in (directory, database):
                shutil.chown(path, user=a.SERVICE_USER, group=a.SERVICE_GROUP)
            what = [] if preview else ['--branch', s['branch'], '--single-branch']
            step(a, 'clone', lambda: git_remote(a, ['git', 'clone', '--progress', *what, '--', s['repo_url'], directory], os.path.dirname(directory), s['repo_url']))
            if staged:
                at_commit(a, directory, staged)
            elif preview:                                      # the live service's settings, whatever the code suggests now
                preview.checkout(s, directory)
                ats_apps.settle(a, s, directory, set(args) | set(ats_apps.FIELDS) | {'entrypoint', 'workers', 'container_port'})
                no_port_variable(s)
            elif not ats_balance.shared(a).get(name):          # a copy for load balancing is what its main server is
                ats_apps.settle(a, s, directory, set(args))
                no_port_variable(s)
            logs = os.path.join(directory, 'logs')
            if os.path.lexists(logs):
                if os.path.islink(logs) or not os.path.isdir(logs):
                    raise ValueError('Repository logs path must be a regular directory')
            else:
                os.mkdir(logs, 0o750)
            shutil.chown(logs, user=a.SERVICE_USER, group=a.SERVICE_GROUP)
            write_env(a, s, s.get('env', {}))
            if preview:
                preview.fill(s, directory)
            step(a, 'build' if s['runtime'] in ats_apps.CONTAINERS else 'deps', lambda: dependencies(a, s))
            step(a, 'unit', lambda: atomic(a._unit_path(name), unit(a, s), 0o644))
            logrotate(a, s)
            a.run_root(['systemctl', 'daemon-reload'])
            def route():
                ats_gate.expect(a, s)
                outcome = cf.add_route(s['domain'], s['port'])
                if outcome == 'unmanaged' and getattr(cf, 'tunnel', None) and cf.tunnel.get('account'):
                    log(a, f"No DNS record was made for {s['domain']}: its domain is not in this tunnel's Cloudflare account, or the account's token may not see it. "
                           "Add the DNS record yourself, or use a tunnel from the account that holds the domain.", 'warn')
            step(a, 'cloudflare', route)
            route_created = True
            def start():
                a.run_root(['systemctl', 'enable', name])
                a._systemctl_and_verify('start', name)
            def health():
                if not a.health_check_deployment(name, s['port']):
                    raise a.ServiceOpError('Service failed health checks')
            if not staged:
                step(a, 'start', start)
                step(a, 'health', health)
            secret = a.generate_webhook_secret()
            sql(a, '''INSERT INTO services(name,port,domain,storage_path,repo_url,workers,max_memory_mb,cpu_quota,branch,runtime,container_port,auto_update,webhook_secret,database_mode,tunnel,entrypoint,app_server,build_command,start_command,static_dir,compose_file,compose_service,node,private,store)
                      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''', tuple(s[k] for k in ('name','port','domain','storage_path','repo_url','workers','max_memory_mb','cpu_quota','branch','runtime','container_port')) + (int(s.get('auto_update', True)), secret, s['database_mode'], s.get('tunnel'), s['entrypoint']) + tuple(s.get(k) for k in ats_apps.FIELDS) + (s['private'], s['store']))
            ats_gate.arrived(a, s['domain'])
            sql(a, 'INSERT INTO deployments(service_name,status,duration_seconds) VALUES (?,?,?)', (name, 'success', time.time()-started))
            ops.finish(a, record, 'success', ops.commit(a,s))
            a.audit_log('DEPLOY_SUCCESS', name)
            note_data(a, name)
            return {'name': name, 'url': 'https://' + s['domain'], 'port': s['port'], 'runtime': s['runtime'], 'tunnel': s.get('tunnel'), 'webhook': ats_old_receiver.info(a, name) or None,
                    'database': {'mode': s['database_mode'], 'path': database if s['database_mode'] == 'local' else None}}
        except Exception as error:
            # The rollback below deletes the service folder and with it the app's own logs, which hold the real reason
            # (a missing app.py, an import error, a bad setting). Keep their last lines in the error.
            evidence = startup_evidence(a, directory)
            if evidence:
                error = a.ServiceOpError(f'{error}\n\n{evidence}', getattr(error, 'code', 'failed'))
            ops.finish(a, record, 'failed', ops.commit(a,s), error)
            for command in (['systemctl','stop',name], ['systemctl','disable',name]):
                try: a.run_root(command)
                except Exception: pass
            if s['runtime'] == 'compose':
                import ats_compose
                ats_compose.down(a, s)
            if route_created:
                try: cf.remove_route(s['domain'])
                except Exception: pass
            try: ats_gate.arrived(a, s['domain'])
            except Exception: pass
            for path in locations:
                if os.path.isdir(path) and not os.path.islink(path): shutil.rmtree(path)
                elif os.path.lexists(path): os.unlink(path)
            if s['runtime'] == 'docker':
                for command in (['docker','rm','-f','ats-'+name], ['docker','rmi','ats-'+name+':latest']):
                    try: a.run_root(command)
                    except Exception: pass
            a.run_root(['systemctl','daemon-reload'])
            if made_tunnel:
                drop_own_tunnel(a, made_tunnel)
            a.audit_log('DEPLOY_FAILED', name, {'error': a.redact_repo_url(str(error))})
            if evidence:
                raise error from None
            raise


def new_tunnel_args(a, args):
    """`new_tunnel: {name, account}` in a deploy: make a tunnel for this service. None when it is not asked for."""
    wanted = args.get('new_tunnel')
    if wanted is None:
        return None
    if args.get('tunnel'):
        raise a.ServiceOpError('Choose a tunnel or a new one, not both', 'validation')
    if not isinstance(wanted, dict) or set(wanted) - {'name', 'account'} or not isinstance(wanted.get('name'), str) \
            or not isinstance(wanted.get('account'), str):
        raise a.ServiceOpError('new_tunnel must give the name of the new tunnel and the Cloudflare account it is made in', 'validation')
    import ats_tunnels
    try:
        name = ats_tunnels._name(wanted['name'])
        cfg = a._ats_load_config_file()
        if not any(x['id'] == wanted['account'] for x in ats_tunnels.accounts(cfg)):
            raise ats_tunnels.TunnelError('Choose one of the Cloudflare accounts added here', 'validation')
        if any(t['name'].lower() == name.lower() for t in ats_tunnels.tunnels(a, cfg)):
            raise ats_tunnels.TunnelError('This server already has a tunnel named %s; choose it instead, or another name' % name, 'conflict')
        if not ats_tunnels.cloudflared_binary():
            raise ats_tunnels.TunnelError('cloudflared is not installed on this server, so no tunnel can be made here yet', 'unsupported')
    except ats_tunnels.TunnelError as error:
        raise a.ServiceOpError(str(error), error.code) from None
    return {'name': name, 'account': wanted['account']}


def own_tunnel(a, wanted):
    import ats_tunnels
    try:
        return ats_tunnels.create(a, {'name': wanted['name'], 'account': wanted['account'], 'default': False})
    except ats_tunnels.TunnelError as error:
        raise a.ServiceOpError('The new tunnel could not be made: ' + str(error), error.code) from None


def drop_own_tunnel(a, made):
    """Delete the tunnel a failed deploy made for itself. Never raises: a leftover tunnel is listed in Tunnels, where it can be deleted."""
    import ats_tunnels
    try:
        result = ats_tunnels.delete(a, {'id': made['id'], 'confirm': made['name']})
        for warning in result.get('warnings') or []:
            log(a, warning, 'warn')
    except Exception as error:
        log(a, 'The tunnel %s made for this deploy is still there (%s). Delete it in Tunnels.' % (made['name'], str(error)[:160]), 'warn')


def note_data(a, name):
    """After new code: look again at where the service keeps its data. Never fails the deploy it follows."""
    try:
        import ats_datamap
        ats_datamap.sync(a, [name])
    except Exception as error:
        a.logger.warning(f"[{name}] Where it keeps its data was not checked: {type(error).__name__}")


def startup_evidence(a, directory, lines=25):
    """The last lines the app wrote to its error and stderr logs, or '' when there are none."""
    found = []
    for leaf in ('error.log', 'stderr.log') + (('stdout.log',) if os.path.isfile(os.path.join(directory, '.ats.compose.json')) else ()):      # Compose writes what the containers say there
        path = os.path.join(directory, 'logs', leaf)
        try:
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            with open(path, 'rb') as f:
                f.seek(max(0, os.path.getsize(path) - 16384))
                tail = f.read().decode('utf-8', 'replace').splitlines()[-lines:]
        except OSError:
            continue
        tail = [a.redact_repo_url(line)[:300] for line in tail if line.strip()]
        if tail:
            found.append(f'Last lines of logs/{leaf}:\n' + '\n'.join(tail))
    return '\n\n'.join(found)


def backup_unit(a, name, content):
    """Keep a copy of a unit before ATS replaces it (ATS_HOME/unit-backups/NAME.YYYYmmdd-HHMMSS-micro-NN.service, private), so a unit edited
    by hand can always be put back. Returns the path, or None when it could not be written."""
    try:
        folder = os.path.join(a.ATS_HOME, 'unit-backups')
        os.makedirs(folder, mode=0o700, exist_ok=True)
        # Every name has the same shape (microseconds and a two-digit counter), so sorting the names sorts the backups by time.
        # The old "-1" suffix sorted BEFORE the plain name ('-' < '.'), so the newest of two same-second backups looked oldest.
        stamp = datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f')
        for n in range(100):                          # two backups in the same microsecond still get distinct names
            path = os.path.join(folder, f"{name}.{stamp}-{n:02d}.service")
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                break
            except FileExistsError:
                continue
        else:
            return None
        with os.fdopen(fd, 'w') as stream:
            stream.write(content)
        return path
    except OSError:
        return None


def inside_unit(name, cgroup_file='/proc/self/cgroup'):
    """True when this process runs inside <name>.service (e.g. started from ATS Monitor's own Manage tab)."""
    try:
        with open(cgroup_file) as stream:
            return re.search(rf'/{re.escape(name)}\.service(/|$)', stream.read(), re.M) is not None
    except OSError:
        return False


def _comparable(text):
    """Unit text without the lines that only describe it: the Documentation= URL carries the main domain (which Settings can
    change) and Description= the ATS version, so neither says anything about whether someone edited the unit."""
    return '\n'.join(line for line in (text or '').splitlines() if not line.startswith(('Description=', 'Documentation=')))


def ats_written(a, s, current):
    """True when the unit text `current` is what this or an earlier ATS writes for service `s` (ignoring its description
    lines); False when someone edited it by hand (the ATS Monitor's own instructions ask for that: user, environment, permissions)."""
    if current is None:
        return False
    directory, database = paths(a, s)
    cfg = a.ServiceConfig(name=s['name'], port=s['port'], domain=s['domain'], storage_path=s['storage_path'], repo_url=s['repo_url'],
                          workers=s['workers'], max_memory_mb=s['max_memory_mb'], cpu_quota=s['cpu_quota'], runtime=s['runtime'])
    candidates = {unit(a, s)}
    if s['runtime'] not in ats_apps.CONTAINERS:
        candidates |= {unit(a, s, own_config=False),                                                   # deployed by an earlier ATS
                       a.generate_systemd_service(cfg, directory, os.path.join(directory, 'logs'), database, own_config=False)}   # older CLI deploy
    return _comparable(current) in {_comparable(c) for c in candidates}


# The lines of a unit each setting lives in. A unit that is not exactly ATS's own (edited by hand, written by an older ATS,
# or after the main domain changed) is never regenerated: only these lines are changed, everything else is kept.
def _unit_edits(old, new):
    port, cport = new['port'], new.get('container_port') or 8000
    mem, cpu = new['max_memory_mb'], new['cpu_quota']
    if new['runtime'] == 'compose':
        return {'port': [(r'(?m)^Environment=ATS_PORT=\d+$', f'Environment=ATS_PORT={port}')], 'max_memory_mb': [(r'(?m)^Environment=ATS_MEMORY=.*$', f'Environment=ATS_MEMORY={mem}m')],
                'cpu_quota': [(r'(?m)^Environment=ATS_CPUS=.*$', f'Environment=ATS_CPUS={cpu / 100:g}')]}
    if new['runtime'] == 'docker':
        return {
            'port': [(r'--publish 127\.0\.0\.1:\d+:', f'--publish 127.0.0.1:{port}:')],
            'container_port': [(r'(--publish 127\.0\.0\.1:\d+:)\d+', rf'\g<1>{cport}')],
            'max_memory_mb': [(r'--memory \d+[mMgG]?\b', f'--memory {mem}m')],
            'cpu_quota': [(r'--cpus [0-9.]+', f'--cpus {cpu / 100:g}')],
        }
    edits = {
        'max_memory_mb': [(r'(?m)^MemoryMax=.*$', f'MemoryMax={mem}M'), (r'(?m)^MemoryHigh=.*$', f'MemoryHigh={int(mem * 0.9)}M')],
        'cpu_quota': [(r'(?m)^CPUQuota=.*$', f'CPUQuota={cpu}%')],
        'workers': [(r'--workers \d+', f'--workers {new["workers"]}')],
        'entrypoint': [(r'(?m)^(\s+)[A-Za-z_][\w.]*:\w+(?:\(\))?[ \t]*$', lambda m: m.group(1) + (new.get('entrypoint') or 'app:app'))],
    }
    if new['runtime'] == 'static':
        edits['port'] = [(r'--port \d+', f'--port {port}')]
        return edits
    edits['port'] = ([(r'(?m)^Environment="PORT=\d+"$', f'Environment="PORT={port}"')] if new['runtime'] == 'node'
                     else [(r'--bind 127\.0\.0\.1:\d+', f'--bind 127.0.0.1:{port}')])
    return edits


def edit_unit(a, old, new, text, fields):
    """Apply the settings in `fields` that live in the unit to `text` by changing only their own lines. Returns the new text,
    or the list of settings whose line is not there (then nothing may be changed)."""
    template = unit(a, old)
    edits, missing = _unit_edits(old, new), []
    for field in fields:
        if unit(a, dict(old, **{field: new[field]})) == template:
            continue                                     # ATS does not keep this setting in the unit (e.g. workers with gunicorn.conf.py)
        if field in ats_apps.FIELDS and new['runtime'] in ats_apps.BUILT:
            wanted = unit(a, new)                        # how a Node app or a static site is started is these two lines
            for line in (r'(?m)^ExecStart=.*$', r'(?m)^Environment="PATH=.*$'):
                found = re.search(line, wanted)
                if not found or not re.search(line, text):
                    missing.append(field)
                    break
                text = re.sub(line, lambda m: found.group(0), text)
            continue
        for pattern, replacement in edits.get(field, [(None, None)]):
            if pattern is None or not re.search(pattern, text):
                missing.append(field)
                break
            text = re.sub(pattern, replacement, text)
    return missing or text


def refresh_unit(a, name, s, say=None):
    """Bring a service's unit up to date with how this ATS starts services (e.g. an app's own gunicorn.conf.py) - but only a
    unit that is exactly what an earlier ATS wrote. A unit someone edited by hand (the ATS Monitor's own instructions ask for
    that) is never replaced: it may carry the user, environment and permissions that service needs. Whatever is replaced is
    backed up first. Returns the previous unit to restore if the restart fails, else None."""
    path = a._unit_path(name)
    try:
        with open(path) as stream:
            current = stream.read()
    except OSError:
        return None
    wanted = unit(a, s)
    if current == wanted:
        return None
    if not ats_written(a, s, current):
        if say:
            say('This service\'s systemd unit was changed by hand, so ATS left it as it is.')
        return None
    if inside_unit(name):
        # Restarting the service would end this very process (it lives in that unit's cgroup) before it could check the new
        # unit and put the old one back: that is how ATS Monitor was left down on 2026-12-11. The next update run from outside
        # (webhook, CLI) brings it up to date.
        if say:
            say('This update runs inside the service itself, so its systemd unit is left as it is for now.')
        return None
    if not backup_unit(a, name, current):
        return None                                   # never replace a unit that could not be kept first
    atomic(path, wanted, 0o644)
    a.run_root(['systemctl', 'daemon-reload'])
    return current


def _inside(a, directory, old, new):
    return user(a, ['git', 'merge-base', old, new], directory) == user(a, ['git', 'rev-parse', old], directory)


def _still_there(a, s, directory, commit):
    """After a fetch: this commit has to be on the branch."""
    branch = s.get('branch') or 'main'
    try:
        on_branch = _inside(a, directory, commit, 'FETCH_HEAD')
    except a.ServiceOpError:
        on_branch = False                                     # unknown here: it was taken off the branch before it was fetched
    if not on_branch:
        raise a.ServiceOpError(f'{commit[:7]} is not on {branch} any more, so there is nothing to deploy', 'conflict')


def _bring(a, s, directory, commit):
    """The code of exactly this commit, which has to be on the branch and newer than what is here. What is newer already stays."""
    git_remote(a, ['git', 'fetch', 'origin', s.get('branch') or 'main'], directory, s.get('repo_url'))
    _still_there(a, s, directory, commit)
    if _inside(a, directory, commit, 'HEAD'):
        return 'Already up to date'
    return user(a, ['git', 'merge', '--ff-only', commit], directory)


def update(a, name, s, log=None, rebuild=False, reinstall=False, commit=None):
    """`commit`: bring exactly this one, the one whose checks passed, and not what was pushed after it."""
    started = time.time()
    # Progress goes to whoever asked (the CLI menu prints it, webhooks log it). Only step names and short
    # commit ids are reported, never git output, so a repository URL or token cannot leak through it.
    say = log or (lambda message, level='info': None)
    directory, _ = paths(a, s)
    with a.service_lock(name):
        import ats_operations as ops
        if not os.path.isdir(directory):
            raise a.ServiceOpError(f'The code folder for {name} is missing ({directory}). Redeploy the service to recreate it.', 'conflict')
        import ats_previews
        throwaway = ats_previews.find(a, name)                 # a test copy goes wherever its branch goes, also when that was rewritten
        dirty = '' if throwaway else user(a, ['git','status','--porcelain','--untracked-files=no'], directory)
        if dirty:
            names = [line.strip().split(' ', 1)[-1].strip() for line in dirty.splitlines()]
            raise a.ServiceOpError('Preserve tracked local changes before updating: ' + ', '.join(names[:5]) + (' and more' if len(names) > 5 else '') +
                                   ' changed on this server. Redeploy keeps database files and saves other changes as a patch.','conflict')
        before = user(a, ['git', 'rev-parse', 'HEAD'], directory)
        ops.init(a)
        with ops.connection(a) as conn:
            known = conn.execute("SELECT id FROM ops_deployments WHERE name=? AND repository=? AND commit_sha=? AND status='success'",(name,ops.repo_key(a,s),before)).fetchone()
        if not known:
            baseline=ops.begin(a,s,'baseline');ops.finish(a,baseline,'success',before)
        record = ops.begin(a,s,'rebuild' if rebuild else 'dependencies' if reinstall else 'update',before)
        current_branch = user(a, ['git','branch','--show-current'],directory)
        a.audit_log('UPDATE_STARTED', name)
        previous_unit = node_unit = fresh = None
        rebuilt = moved = touched = False
        was = dict(s)
        try:
            # Fetch/reset is the same branch policy used by the webhook and manual updates.
            branch = s.get('branch') or 'main'
            adopt_gh(a, name, s, directory, say)
            if ats_apps.staged(s):
                # Built beside the running version: until it is complete nothing here changes, and a build that fails stays a message.
                say(f'Getting {commit[:7]} from origin/{branch}...' if commit else f'Getting the latest code of origin/{branch}...')
                step(a, 'clone', lambda: git_remote(a, ['git', 'fetch', 'origin', branch], directory, s.get('repo_url')))
                wanted = user(a, ['git', 'rev-parse', 'FETCH_HEAD'], directory)
                if commit:                                        # the one whose checks passed; what is newer already stays
                    _still_there(a, s, directory, commit)
                    wanted = before if current_branch == branch and _inside(a, directory, commit, 'HEAD') else commit
                if not throwaway and current_branch == branch and user(a, ['git', 'rev-list', '--count', wanted + '..' + before], directory) != '0':
                    raise a.ServiceOpError(f'The copy on this server has commits that origin/{branch} does not, so it cannot be fast-forwarded. '
                                           'Look at it with: git log origin/' + branch + '..HEAD, then redeploy or reset it by hand.', 'conflict')
                if wanted != before or rebuild or reinstall:
                    say(f'Building the new version ({wanted[:7]}) while the site runs...')
                    fresh = ats_apps.Staged(a, s, directory, wanted)
                    step(a, 'deps', fresh.build)
            if current_branch != branch:
                say(f'Switching to branch {branch}...')
                if not ats_apps.staged(s): git_remote(a,['git','fetch','origin',branch],directory,s.get('repo_url'))
                user(a,['git','checkout','-B',branch,wanted if ats_apps.staged(s) else commit or 'FETCH_HEAD'],directory)
            say(f'Getting {commit[:7]} from origin/{branch}...' if commit else f'Pulling the latest code from origin/{branch}...')
            try:
                def rewritten():
                    if not ats_apps.staged(s):
                        git_remote(a, ['git', 'fetch', 'origin', branch], directory, s.get('repo_url'))
                    return user(a, ['git', 'reset', '--hard', wanted if ats_apps.staged(s) else 'FETCH_HEAD'], directory)
                output = (step(a, 'clone', rewritten) if throwaway else
                          user(a, ['git', 'merge', '--ff-only', wanted], directory) if ats_apps.staged(s) else        # exactly what was built
                          step(a, 'clone', lambda: _bring(a, s, directory, commit) if commit else
                               git_remote(a, ['git', 'pull', '--ff-only', 'origin', s.get('branch') or 'main'], directory, s.get('repo_url'))))
            except a.ServiceOpError as error:
                if 'fast-forward' in str(error):
                    raise a.ServiceOpError(f'The copy on this server has commits that origin/{branch} does not, so it cannot be fast-forwarded. '
                                           'Look at it with: git log origin/' + branch + '..HEAD, then redeploy or reset it by hand.', 'conflict') from None
                raise
            # Whether anything changed is decided by the commit, not by git's wording: when the branch was switched above,
            # checkout already moved to the new code and the pull then (correctly) says "Already up to date".
            after = user(a, ['git', 'rev-parse', 'HEAD'], directory)
            unchanged = before == after if before and after else ('Already up to date' in output or 'Already up-to-date' in output)
            # An outdated unit is brought up to date here, so an ATS upgrade reaches services already deployed (the next update
            # or push), and the service is restarted with it even when no new code arrived.
            previous_unit = refresh_unit(a, name, s, say) if s.get('runtime') != 'docker' else None
            if previous_unit is not None:
                say('The way this service is started was brought up to date with this ATS version.')
            if unchanged and not rebuild and not reinstall and (commit or s.get('runtime') not in ats_apps.CONTAINERS) and previous_unit is None and fresh is None:
                ops.finish(a,record,'success',ops.commit(a,s))
                say('Already up to date: nothing to deploy', 'success')
                return {'ok': True, 'status': 'active' if a.check_systemd_active(name) else 'inactive', 'message': 'Already up to date', 'updated': False}
            if before and after and before != after:
                say(f'New code pulled ({before[:7]} -> {after[:7]})')
            changed = user(a, ['git','diff','--name-only',before,'HEAD','--','requirements.txt','package.json','package-lock.json'], directory) if before else ''
            if fresh:
                moved = True
                step(a, 'swap', fresh.swap)
            elif s.get('runtime') in ats_apps.CONTAINERS or changed or reinstall or rebuild or (s.get('build_command') and not unchanged):
                say('Building the images...' if s.get('runtime') == 'compose' else 'Rebuilding the Docker image...' if s.get('runtime') == 'docker' else 'Dependencies changed: reinstalling them...')
                rebuilt = True
                step(a, 'build' if s.get('runtime') in ats_apps.CONTAINERS else 'deps', lambda: dependencies(a, s, recreate=reinstall))
            node_unit = ats_apps.adopt(a, was, s)
            import ats_background
            ats_background.wait(a, name)
            say('Restarting the service...')
            def health():
                if not a.health_check_deployment(name, s['port']):
                    raise a.ServiceOpError('Service failed health checks after update')
            import ats_balance
            with ats_balance.turn(a, name):              # a load-balanced copy steps aside while it restarts
                touched = True
                step(a, 'start', lambda: a._systemctl_and_verify('restart', name))
                say('Checking that the service is healthy...')
                step(a,'health',health)
            ops.finish(a,record,'success',ops.commit(a,s))
            sql(a, 'INSERT INTO deployments(service_name,status,duration_seconds) VALUES (?,?,?)', (name,'success',time.time()-started))
            a.audit_log('UPDATE', name)
            note_data(a, name)
            say('Service restarted with new code', 'success')
            return {'ok': True, 'status': 'active', 'message': 'Service restarted with new code', 'updated': True}
        except Exception as error:
            if fresh and moved:
                fresh.undo()
            if was.get('node') != s.get('node'):
                ats_apps.unadopt(a, was, node_unit)
                s['node'] = was.get('node')
            if previous_unit is not None:          # the new start command did not come up healthy: go back to the previous one
                try:
                    atomic(a._unit_path(name), previous_unit, 0o644)
                    a.run_root(['systemctl', 'daemon-reload'])
                    if not before:
                        a._systemctl('restart', name)
                except Exception:
                    pass
            # New code that does not come up must not stay in place: put the commit that was running back (and its dependencies,
            # if they were reinstalled for the new code), and start it again - the same thing a failed rollback does.
            recovery = ''
            try:
                head = user(a, ['git', 'rev-parse', 'HEAD'], directory)
            except Exception:
                head = None
            if before and head and head != before:
                say('The update failed: putting the previous code back...', 'warn')
                try:
                    if current_branch == (s.get('branch') or 'main'):
                        user(a, ['git', 'reset', '--quiet', '--hard', before], directory)
                    else:
                        # The update had switched branches: moving the new branch back to a commit it may not contain would make
                        # every later update fail ("cannot be fast-forwarded"). A detached checkout of the old commit is what a
                        # rollback leaves too; the next update fetches the branch and checks it out cleanly.
                        user(a, ['git', 'checkout', '--quiet', '--force', '--detach', before], directory)
                    if s['runtime'] in ats_apps.CONTAINERS and not touched:          # the containers never stopped: they run from the previous images
                        recovery = f'; the previous code ({before[:7]}) was put back and kept running'
                        try:
                            dependencies(a, s)             # a part that was built already goes back to the previous image as well
                        except Exception as again:
                            recovery += f', but its images could not be built again ({a.redact_repo_url(str(again))[-200:]}). Update it before you restart it'
                    else:
                        if rebuilt:
                            dependencies(a, s)
                        a._systemctl_and_verify('restart', name)
                        recovery = f'; the previous code ({before[:7]}) was put back and restarted'
                except Exception as restore_error:
                    recovery = (f'; putting the previous code ({before[:7]}) back failed too '
                                f'({a.redact_repo_url(str(restore_error))[:200]}): check the service')
                say('Previous code restored' if 'failed too' not in recovery else 'Could not restore the previous code', 'warn')
            elif previous_unit is not None and before:
                try:
                    a._systemctl('restart', name)
                except Exception:
                    pass
            elif moved:                            # the same code, built again: the old build is back
                try:
                    a._systemctl_and_verify('restart', name)
                    recovery = '; the previous build was put back and restarted'
                except Exception:
                    recovery = '; the previous build was put back, but the service did not start: check its logs'
            message = a.redact_repo_url(str(error)) + recovery
            ops.finish(a,record,'failed',ops.commit(a,s),message)
            sql(a, 'INSERT INTO deployments(service_name,status,duration_seconds,error_message) VALUES (?,?,?,?)', (name,'failed',time.time()-started,message))
            a.audit_log('UPDATE_FAILED', name, {'error': message})
            if recovery:
                raise a.ServiceOpError(message) from error
            raise
        finally:
            if fresh:
                fresh.clean()


def build_settings(a, args):
    """Change how a service is built and started (ats_apps.py), and do it: the running version is only replaced once the new one is
    built and answers. Always builds, also when nothing changed."""
    name = args.get('name', '')
    if set(args) - {'name', 'build_command', 'start_command', 'static_dir', 'app_server', 'compose_file', 'compose_service', 'container_port'}:
        raise ValueError('Unknown build setting')
    started = time.time()
    with a.service_lock(a.validate_service_name(name)):
        import ats_balance
        import ats_operations as ops
        s = row(a, name)
        if s['runtime'] == 'docker':
            raise a.ServiceOpError('A Docker service is built by its Dockerfile. Change the Dockerfile in the repository instead.', 'unsupported')
        if inside_unit(name):
            raise a.ServiceOpError('This would restart the service that is doing the work. Run it from the ATS menu on the server.', 'conflict')
        directory, _ = paths(a, s)
        if not os.path.isdir(directory):
            raise a.ServiceOpError(f'The code folder for {name} is missing ({directory}). Redeploy the service to recreate it.', 'conflict')
        new = ats_apps.validate(dict(s, **{k: v for k, v in args.items() if k != 'name'}))
        port = new.get('container_port')
        if 'container_port' in args and (s['runtime'] != 'compose' or port is not None and (isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535)):
            raise ValueError('container_port must be between 1 and 65535, and is only set here for a Compose service')
        head = user(a, ['git', 'rev-parse', 'HEAD'], directory)
        active = a.check_systemd_active(name)
        record = ops.begin(a, new, 'build', head)
        fresh, unit_before, moved, changed = None, None, False, False
        fields = sorted(k for k in ats_apps.FIELDS + ('container_port',) if (new.get(k) or None) != (s.get(k) or None))
        a.audit_log('BUILD_STARTED', name, {'fields': fields})
        try:
            if ats_apps.staged(new):
                fresh = ats_apps.Staged(a, new, directory, head)
                step(a, 'deps', fresh.build)
            else:
                step(a, 'deps', lambda: dependencies(a, new))
            with ats_balance.turn(a, name):
                if fresh:
                    moved = True
                    step(a, 'swap', fresh.swap)
                unit_before = step(a, 'unit', lambda: ats_apps.adopt(a, s, new))
                changed = True
                if active:
                    def health():
                        if not a.health_check_deployment(name, new['port']):
                            raise a.ServiceOpError('The service does not answer correctly with these settings')
                    step(a, 'start', lambda: a._systemctl_and_verify('restart', name))
                    step(a, 'health', health)
            ops.finish(a, record, 'success', head)
            sql(a, 'INSERT INTO deployments(service_name,status,duration_seconds) VALUES (?,?,?)', (name, 'success', time.time() - started))
            a.audit_log('BUILD', name, {'fields': fields})
            return {'name': name, 'changed': fields, 'restarted': active, 'domain': s['domain']}
        except Exception as error:
            if moved:
                fresh.undo()
            if changed:
                ats_apps.unadopt(a, s, unit_before)
            recovery = '; nothing was changed'
            if active and (moved or changed):
                try:
                    a._systemctl_and_verify('restart', name)
                    recovery = '; the previous version was put back and restarted'
                except Exception:
                    recovery = '; the previous version was put back, but the service did not start: check its logs'
            message = a.redact_repo_url(str(error)).rstrip().rstrip('.') + recovery
            ops.finish(a, record, 'failed', head, message)
            sql(a, 'INSERT INTO deployments(service_name,status,duration_seconds,error_message) VALUES (?,?,?,?)', (name, 'failed', time.time() - started, message))
            a.audit_log('BUILD_FAILED', name, {'error': message})
            raise a.ServiceOpError(message, getattr(error, 'code', 'failed')) from error
        finally:
            if fresh:
                fresh.clean()


REBUILT = {'.ats.build.json', '.ats.compose.json', '.ats.compose.images.json', '.ats.compose.env', 'venv', '.venv', 'node_modules', '__pycache__', '.pytest_cache', '.git', 'logs', '.ats.env', '.ats.docker.env', '.ats.database.json'}
DATA_FILE = re.compile(r'\.(db|sqlite|sqlite3|db3)(-wal|-shm|-journal)?$', re.I)


def carry_over(a, old, new, say):
    """Move what an app keeps in its own code folder into a new checkout: uploads, a local database, a .env file, build output.
    A redeploy replaces the folder, and those files are in no repository, so they used to be deleted with it.

    Files git does not track (ignored ones too) move over unless the new checkout has its own; database files always move,
    because the live data is worth more than the copy in a repository. Returns [(from, to)] for put_back()."""
    moves, kept_new, made = [], [], ats_apps.made_before(old)

    def move(relative):
        source, target = os.path.join(old, relative), os.path.join(new, relative)
        if REBUILT & set(relative.split(os.sep)) or ats_apps.is_built(relative, made) or not os.path.lexists(source):
            return
        if os.path.isdir(source) and not os.path.islink(source) and os.path.isdir(target) and not os.path.islink(target):
            for child in sorted(os.listdir(source)):
                move(os.path.join(relative, child))
            return
        if os.path.lexists(target):
            if not DATA_FILE.search(relative) or os.path.isdir(target):
                kept_new.append(relative)
                return
            os.unlink(target)
        parent = os.path.dirname(relative)
        if parent and not os.path.isdir(os.path.join(new, parent)):
            os.makedirs(os.path.join(new, parent), exist_ok=True)
            while parent:                                  # new folders belong to whoever owned the old ones
                info = os.stat(os.path.join(old, parent))
                os.chown(os.path.join(new, parent), info.st_uid, info.st_gid)
                os.chmod(os.path.join(new, parent), info.st_mode & 0o7777)
                parent = os.path.dirname(parent)
        os.rename(source, target)
        moves.append((source, target))

    try:
        if os.path.isdir(os.path.join(old, '.git')):
            untracked = user(a, ['git', 'ls-files', '-z', '--others', '--directory'], old, timeout=60).split('\0')
            changed = user(a, ['git', 'ls-files', '-z', '--modified'], old, timeout=60).split('\0')
        else:
            untracked, changed = sorted(os.listdir(old)), []
        for relative in untracked:
            if relative: move(os.path.normpath(relative))
        edited = []
        for relative in changed:
            if not relative or not os.path.lexists(os.path.join(old, relative)): continue
            if DATA_FILE.search(relative): move(os.path.normpath(relative))
            else: edited.append(relative)
        if edited:
            # Hand edits of tracked files do not belong in the new code, but they are not thrown away either.
            patch = user(a, ['git', 'diff', '--binary', 'HEAD', '--'] + edited, old, timeout=60)
            target = os.path.join(new, 'logs', time.strftime('before-redeploy-%Y%m%d-%H%M%S.patch'))
            with open(target, 'w') as out: out.write(patch + '\n')
            shutil.chown(target, user=a.SERVICE_USER, group=a.SERVICE_GROUP)
            say(f"{len(edited)} file{'s' if len(edited) != 1 else ''} changed by hand on this server {'are' if len(edited) != 1 else 'is'} "
                f"replaced by the repository's version. The changes were saved in logs/{os.path.basename(target)}", 'warn')
    except Exception:
        put_back(moves)
        raise
    if moves:
        names = sorted({os.path.relpath(source, old) for source, _ in moves})
        say('Kept from the old folder (not part of the repository): ' + ', '.join(names[:12]) + (f' and {len(names) - 12} more' if len(names) > 12 else ''))
    if kept_new:
        say('The new code has its own version of: ' + ', '.join(sorted(kept_new)[:12]), 'warn')
    return moves


def put_back(moves):
    for source, target in reversed(moves):
        if os.path.lexists(target) and not os.path.lexists(source):
            os.makedirs(os.path.dirname(source), exist_ok=True)
            os.rename(target, source)


def leave_tunnel(a, cf, domain):
    """Take `domain` out of the tunnel a service just moved away from. That tunnel may be the reason it moved (stopped, or deleted
    in Cloudflare), so its trouble never undoes the move, and a tunnel that is not running is not started. Returns a note or None."""
    if not os.path.isfile(cf.config_path): return None
    try:
        cf.remove_route(domain, dns=False, restart=a.check_systemd_active(_unit_of(a, cf)))
        return None
    except Exception as exc:
        return (f"{domain} now uses the new tunnel, but its old route is still in {cf.config_path} "
                f"({str(exc).splitlines()[0][:200] if str(exc) else type(exc).__name__}). It does no harm; it goes away when the service is deleted.")


def configure(a, args, balancing=False):
    name = args['name']
    with global_lock(a), a.service_lock(name):
        old = row(a, name)
        if not balancing and any(k in args and args[k] != old.get(k) for k in ('domain', 'tunnel')):
            import ats_balance
            ats_balance.guard(a, old.get('tunnel'), name, 'Its domain and tunnel can be changed')
        if 'runtime' in args: raise a.ServiceOpError('Runtime cannot be changed in place', 'unsupported')
        allowed = {'name','domain','port','repo_url','branch','workers','max_memory_mb','cpu_quota','container_port','env','auto_update','tunnel','entrypoint'}
        if set(args)-allowed: raise ValueError('Unknown configuration field')
        new = validate(a, args, old)
        directory, _ = paths(a, new)
        files = [a._unit_path(name), os.path.join(directory,'.ats.env'), os.path.join(directory,'.ats.docker.env')]
        snapshots = {p: open(p,'rb').read() if os.path.isfile(p) else None for p in files}
        old_cf = cf_for(a, old)
        if not new.get('tunnel'): new['tunnel'] = old.get('tunnel')
        new_cf = cf_for(a, new)
        moving = os.path.realpath(new_cf.config_path) != os.path.realpath(old_cf.config_path)
        import ats_tunnels
        # Where it moved from may still have its route (see below): it has to follow a port or name change too.
        leftovers = ats_tunnels.leftover_routes(a, old, old_cf.config_path) if old.get('tunnel') else []
        saved_routes, notes = {}, []
        for cf in ((old_cf, new_cf) if moving or new['domain'] != old['domain'] or new['port'] != old['port'] else ()):
            if moving and cf is old_cf and not os.path.isfile(cf.config_path): continue      # that tunnel's file is gone: nothing to keep
            with open(cf.config_path) as stream: saved_routes[cf.config_path] = (cf, stream.read())
        if moving:
            try:
                if hasattr(new_cf, 'ensure_hostname_free'): new_cf.ensure_hostname_free(new['domain'], new['port'])
                for t, target in ats_tunnels.routed_by(a, new['domain']):
                    if t['config'] not in [old_cf.config_path, new_cf.config_path] + [x.config_path for x in leftovers]:
                        raise ValueError(f"{new['domain']} is already routed by the tunnel {t['name']} on this server (to {target or 'an unnamed service'}).")
            except ValueError as exc:
                raise a.ServiceOpError(str(exc), 'conflict') from None
        elif new['domain'] != old['domain']:
            hostname_free(a, new, new_cf)                          # never repoint another app's hostname
        restart = any(k in args and args[k] != old.get(k) for k in ('port','workers','max_memory_mb','cpu_quota','container_port','env')) or new['entrypoint'] != (old.get('entrypoint') or None)
        import ats_store
        restart = restart or new['domain'] != old['domain'] and ats_store.about(old) is not None       # it is told its address
        columns = ('domain','port','repo_url','branch','workers','max_memory_mb','cpu_quota','container_port','auto_update','tunnel','entrypoint')
        try:
            with open(a._unit_path(name)) as stream:
                before_unit = stream.read()
        except OSError:
            before_unit = None
        new_unit = unit(a, new)
        changed = [k for k in sorted(set(args) - {'name'}) if new.get(k) != old.get(k)]
        if before_unit is None or ats_written(a, old, before_unit):
            wanted_unit = new_unit                       # ATS's own unit (or none yet): write the current template
        else:
            wanted_unit = edit_unit(a, old, new, before_unit, changed)
            if isinstance(wanted_unit, list):
                fields = wanted_unit
                raise a.ServiceOpError(
                    f"The systemd unit of {name} was changed by hand and has no line ATS can change for {', '.join(fields)}. "
                    f"Change {'it' if len(fields) == 1 else 'them'} in {a._unit_path(name)} yourself (then systemctl daemon-reload "
                    f"and restart {name}), or change the other settings on their own. Nothing was changed.", 'conflict')
        active = a.check_systemd_active(name)
        # Restarting the service this very process runs in would end it before the change is saved (and could not be checked):
        # save everything first and let systemd restart it afterwards.
        deferred = restart and active and inside_unit(name)
        created_dns = moved_dns = False
        try:
            if new['repo_url'] != old['repo_url']: user(a,['git','remote','set-url','origin',new['repo_url']],directory)
            if 'env' in args: write_env(a, new, args['env'])
            if before_unit != wanted_unit:
                if before_unit is not None:
                    backup_unit(a, name, before_unit)
                atomic(a._unit_path(name), wanted_unit, 0o644)
            if moving or new['domain'] != old['domain'] or new['port'] != old['port']: ats_gate.expect(a, new)
            if moving:
                # Into the new tunnel first (its DNS record is repointed there), then out of the old one.
                outcome = new_cf.add_route(new['domain'], new['port'], dns=True, move=True)
                created_dns, moved_dns = outcome == 'created', outcome == 'moved'
                if outcome in (None, 'unmanaged') and new['domain'] == old['domain'] and new['port'] == old['port']:
                    # ATS could not repoint the DNS record, so visitors still arrive through the old tunnel: taking the route out
                    # of it now would take the site down. Both tunnels serve it until the record is changed.
                    import ats_dns
                    try: target = ats_dns.Client('', new_cf.config_path).target()
                    except ats_dns.DnsError: target = 'the new tunnel'
                    notes.append(f"The DNS record for {new['domain']} was not moved, because " +
                                 ("its domain is not in the new tunnel's Cloudflare account (or its token may not see it)" if outcome else 'no Cloudflare token is stored for the new tunnel') +
                                 f". Point it at {target} in Cloudflare. Until then the old tunnel keeps serving the site.")
                    log(a, notes[-1], 'warn')
                else:
                    if outcome in (None, 'unmanaged'):
                        notes.append(f"Point the DNS record for {new['domain']} at the new tunnel yourself: ATS has no access to its domain.")
                        log(a, notes[-1], 'warn')
                    left = leave_tunnel(a, old_cf, old['domain'])
                    if left:
                        notes.append(left)
                        log(a, left, 'warn')
            else:
                if new['domain'] != old['domain']: old_cf.remove_route(old['domain'], dns=False)      # old DNS record stays until success
                if new['domain'] != old['domain'] or new['port'] != old['port']:
                    created_dns = new_cf.add_route(new['domain'],new['port'], dns=new['domain'] != old['domain']) == 'created'    # a port change never depends on DNS
            for cf in leftovers:
                if cf.config_path in (old_cf.config_path, new_cf.config_path): continue
                if new['domain'] != old['domain']: cf.remove_route(old['domain'], dns=False)
                elif new['port'] != old['port']: cf.add_route(old['domain'], new['port'], dns=False)
            a.run_root(['systemctl','daemon-reload'])
            if old['runtime'] == 'compose': sql(a, 'UPDATE services SET container_port=? WHERE name=?', (new['container_port'], name))      # its file is made anew at the start
            if ats_store.about(old): sql(a, 'UPDATE services SET domain=? WHERE name=?', (new['domain'], name))                      # and says its address
            if restart and active and not deferred:
                import ats_balance
                with ats_balance.turn(a, name): a._systemctl_and_verify('restart',name)
            sql(a, 'UPDATE services SET '+','.join(k+'=?' for k in columns)+',updated_at=CURRENT_TIMESTAMP WHERE name=?', tuple(new[k] for k in columns)+(name,))
            a.audit_log('CONFIG_UPDATE', name, {'fields': sorted(set(args)-{'name'})})
            if ats_gate.known(new):
                ats_gate.arrived(a, new['domain'])
                ats_gate.sync(a)                                  # the sign-in leads on to the new port from now on
            if new['domain'] != old['domain']:
                warning = old_cf.remove_dns(old['domain'])        # the rename worked: the old name's record is now dead weight
                if warning: getattr(a, 'api_log', lambda *x: None)(warning, 'warning')
        except Exception:
            if old['runtime'] == 'compose': sql(a, 'UPDATE services SET container_port=?, domain=? WHERE name=?', (old['container_port'], old['domain'], name))
            if created_dns:
                new_cf.remove_dns(new['domain'])                  # undo the record this change created
            if moved_dns:
                try: old_cf.ensure_dns(old['domain'], move=True)  # point the record back at the old tunnel
                except Exception: pass
            if new['repo_url'] != old['repo_url']:
                try: user(a,['git','remote','set-url','origin',old['repo_url']],directory)
                except Exception: pass
            for path, data in snapshots.items():
                if data is None:
                    if os.path.lexists(path): os.unlink(path)
                else:
                    atomic(path, data.decode(), 0o644 if path.endswith('.service') else 0o600)
                    if not path.endswith('.service'): shutil.chown(path,user=a.SERVICE_USER,group=a.SERVICE_GROUP)
            try: ats_gate.arrived(a, new['domain'])
            except Exception: pass
            for path, (cf, data) in saved_routes.items():
                try:
                    with open(path) as stream: untouched = stream.read() == data
                    if untouched: continue                 # never restart a tunnel (and all its sites) for nothing
                    a._atomic_write_text(path, data)       # keeps the file's owner and mode
                    cf.restart()
                except Exception: pass
            try:
                a.run_root(['systemctl','daemon-reload'])
                if active: a._systemctl_and_verify('restart',name)
            except Exception: pass
            raise
        import ats_api
        detail = ats_api.run(a,'services.get',{'name':name})
        detail['restarted'] = restart and active
        detail['restart_deferred'] = deferred
        detail['warnings'] = notes
        if deferred:
            a.run_root(['systemctl', '--no-block', 'restart', name])      # queued: systemd restarts it after this process has finished
        return detail


PUSH_WAIT = 20 * 60             # seconds a pushed update waits for the one already running
DNS_OPS = {'cloudflare.dns.get', 'cloudflare.dns.set', 'cloudflare.dns.clear', 'cloudflare.dns.check'}


def dns_ops(a, op, args):
    """The Cloudflare API token for DNS records. The token is stored in ATS's root-only config file and is never returned."""
    import ats_dns
    if op == 'cloudflare.dns.get':
        client = a.cloudflare.dns_client()
        target = error = None
        if client is not None:
            try: target = client.target()
            except ats_dns.DnsError as exc: error = str(exc)
        return {'configured': client is not None, 'target': target, 'target_error': error}
    if op == 'cloudflare.dns.check':
        # Each service is checked with the account and target of the tunnel that serves it.
        clients, rows = {}, []
        for s in [dict(s) for s in a.db.query('SELECT name,domain,tunnel FROM services ORDER BY name', fetch_all=True)][:200]:
            key = s.get('tunnel') or None
            if key not in clients:
                try: clients[key] = cf_for(a, s).dns_client()
                except a.ServiceOpError as exc: clients[key] = str(exc)
            client = clients[key]
            if client is None: continue
            state, detail = ('error', client) if isinstance(client, str) else client.check(s['domain'])
            rows.append({'name': s['name'], 'domain': s['domain'], 'state': state, 'detail': detail})
        return {'configured': bool(rows) or a.cloudflare.dns_client() is not None, 'domains': rows}
    if set(args) - {'token'}: raise ValueError('Unknown field')
    with global_lock(a):
        cfg = a._ats_load_config_file()
        if op == 'cloudflare.dns.clear':
            cfg.pop('cloudflare_api_token', None); a._ats_save_config_file(cfg)
            a.audit_log('CLOUDFLARE_DNS_TOKEN_CLEARED', 'SYSTEM')
            return {'configured': False}
        token = ats_dns.validate_token(args.get('token'))
        probe = ats_dns.Client(token, a.CLOUDFLARE_CONFIG)
        try:
            zones = probe.zones()
            if not zones: raise ats_dns.DnsError('The token is valid but cannot see any Cloudflare zone. Give it Zone > Zone > Read for your domains.')
            probe.call('GET', '/zones/%s/dns_records' % zones[0]['id'], {'per_page': 1})     # proves DNS read access; DNS edit is proven on first use
        except ats_dns.DnsError as exc:
            raise a.ServiceOpError(str(exc), 'validation')
        cfg['cloudflare_api_token'] = token; a._ats_save_config_file(cfg)
        a.audit_log('CLOUDFLARE_DNS_TOKEN_SET', 'SYSTEM', {'zones': len(zones)})
        return {'configured': True, 'zones': sorted(z['name'] for z in zones)[:50], 'edit_checked': False}


def tunnel_arg(a, args):
    """(manager, services served by it) for the tunnel an operation names in `tunnel` (the default tunnel without one)."""
    import ats_tunnels
    ident = args.get('tunnel')
    if ident is not None and (not isinstance(ident, str) or not ats_tunnels.KEY_RE.fullmatch(ident)):
        raise ValueError('tunnel must be the ID or name of one of this server\'s tunnels')
    try:
        cf = ats_tunnels.manager(a, ident) if ident or ats_tunnels.tunnels(a) else a.cloudflare
    except ats_tunnels.TunnelError as error:
        raise a.ServiceOpError(str(error), error.code) from None
    services = [dict(s) for s in a.db.query('SELECT * FROM services', fetch_all=True)]
    if getattr(cf, 'tunnel', None):
        default = ats_tunnels.default_id(a)
        services = [s for s in services if (s.get('tunnel') or default) == cf.tunnel['id']]
    return cf, services


def _unit_of(a, cf):
    return getattr(cf, 'service_name', None) or a.CLOUDFLARED_SERVICE


def cloudflare(a, op, args):
    with global_lock(a):
        cf, services = tunnel_arg(a, args)
        with open(cf.config_path) as stream: config = a.yaml.safe_load(stream)
        if not isinstance(config, dict) or not isinstance(config.get('ingress'), list): raise ValueError('Invalid Cloudflare ingress config')
        import ats_databases
        gateway = ats_databases.tunnel_user(a)            # the databases' address, when this tunnel serves it
        if gateway and (not getattr(cf, 'tunnel', None) or gateway[1] == cf.tunnel['id']):
            services = services + [{'name': 'databases (ATS)', 'domain': gateway[0], 'port': gateway[2]}]
        owners = {s['domain']:s for s in services}
        routes = []
        for entry in config['ingress']:
            owner = owners.get(entry.get('hostname'))
            routes.append(dict(entry, owner=owner['name'] if owner else None, ok=bool(owner and ats_gate.right(a, owner, entry.get('service')))))
        if op == 'cloudflare.status':
            t = getattr(cf, 'tunnel', None) or {}
            return {'service':_unit_of(a, cf),'active':a.check_systemd_active(_unit_of(a, cf)),'config_path':cf.config_path,'routes':routes,'missing':[s['name'] for s in services if not any(r.get('hostname')==s['domain'] for r in routes)],'orphans':[],'dns':{'configured':cf.dns_client() is not None},
                    'tunnel':{'id':t.get('id'),'name':t.get('name')} if t else None}
        if op == 'cloudflare.restart':
            cf.restart() if hasattr(cf, 'restart') else a.restart_cloudflared_resilient()
            a.audit_log('CLOUDFLARE_RESTART','SYSTEM',{'tunnel':(getattr(cf, 'tunnel', None) or {}).get('id')})
            return {'active':a.check_systemd_active(_unit_of(a, cf))}
        if args.get('remove_orphans'):
            # Unowned routes cannot be distinguished from unrelated applications.
            raise a.ServiceOpError('Unowned routes need manual review; automatic removal is unavailable','unsupported')
        added, fixed, wanted = [], [], {}
        for s in services:
            found = next((r for r in routes if r.get('hostname')==s['domain']),None)
            if not found or not found['ok']:
                wanted[s['domain']] = s['port']
                (fixed if found else added).append(s['domain'])
        if wanted: cf.set_routes(wanted)                   # one restart for all of them
        dns = None
        if cf.dns_client() is not None:
            dns = {'created': [], 'fixed': [], 'problems': []}
            for s in services:      # one bad record must not stop the others
                try:
                    outcome = cf.ensure_dns(s['domain'])
                    if outcome in ('created','fixed'): dns[outcome].append(s['domain'])
                except Exception as exc:
                    dns['problems'].append({'domain': s['domain'], 'error': str(exc).splitlines()[0][:240] if str(exc) else type(exc).__name__})
        a.audit_log('CLOUDFLARE_SYNC','SYSTEM',{'added':added,'fixed':fixed,'dns':dns})
        return {'added':added,'fixed':fixed,'removed':[],'dns':dns}


GONE = re.compile(r'not loaded|not-found|not found|does not exist|no such (file|unit|container|image)|could not be found|unknown (unit|container)', re.I)
MISSING = object()


def tolerant(argv, what, timeout=60):
    """Run one cleanup command. Success and "already gone" both mean done.

    Returns None when done, MISSING when the program is not installed, otherwise a short reason.
    """
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return f'{what} timed out after {timeout}s'
    except FileNotFoundError:
        return MISSING
    except OSError as exc:
        return f'{what} failed: {exc.strerror or exc}'
    if result.returncode == 0:
        return None
    text = (result.stderr or result.stdout or '').strip()
    return None if GONE.search(text) else f'{what} failed: {text[-300:]}'


def still_answering(port, patience=5):
    """True when a program listens on the port of a service that was just stopped: the service moved out of ATS (into a container of
    its own, say) and its address now belongs to that program. A listener that is only slow to go away gets a few seconds."""
    import socket
    import ats_soon
    deadline = time.monotonic() + patience
    while True:
        try:
            with socket.create_connection(('127.0.0.1', int(port)), timeout=2, source_address=(ats_soon.SOURCE, 0)):
                pass
        except (OSError, ValueError, OverflowError):
            return False
        if time.monotonic() >= deadline:
            return True
        time.sleep(0.5)


def delete(a, args):
    """Delete a service as a series of idempotent steps.

    Every step may be repeated, so an interrupted or partly failed delete is finished by simply running it
    again. Cleanup that cannot matter for the outcome (a stopped container, a missing unit, a Cloudflare
    route that cannot be edited right now) is reported as a warning instead of blocking the delete.
    """
    name = a.validate_service_name(args['name'])
    if args.get('confirm') != name: raise ValueError('Type the service name to confirm deletion')
    warnings = []
    log = getattr(a, 'api_log', lambda message, level='info': None)

    def warn(message):
        warnings.append(message)
        log(message, 'warn')

    import ats_previews
    for copy in ats_previews.copies(a, name):                  # test copies go with their service
        log(f'Deleting its test copy {copy}...')
        warnings += ats_previews.remove(a, copy)['warnings']
    with global_lock(a), a.service_lock(name):
        s = row(a, name)
        import ats_balance
        if (ats_balance.shared(a).get(name) or {}).get('role') == 'owner':
            ats_balance.guard(a, s.get('tunnel'), name, 'It can be deleted')
        directory, database = paths(a, s)
        if args.get('backup_first'):
            def backup():
                if not a.create_local_backup(s): raise a.ServiceOpError('Backup failed; nothing was deleted')
            step(a, 'backup', backup)

        def stop():
            problem = tolerant(['systemctl', 'stop', name], 'Stopping ' + name, 120)
            if problem is MISSING: raise a.ServiceOpError('systemctl is not available on this server')
            if problem: raise a.ServiceOpError(problem)
            if a.check_systemd_active(name): raise a.ServiceOpError(name + ' is still running after the stop request; nothing else was deleted')
        step(a, 'stop', stop)

        def jobs():
            import ats_background
            ats_background.forget(a, name)
        jobs()

        def disable():
            problem = tolerant(['systemctl', 'disable', name], 'Disabling ' + name)
            if problem and problem is not MISSING: warn(problem)
        step(a, 'disable', disable)

        def route():
            if s.get('port') and still_answering(s['port']):
                warn(f"Something else on this server answers on port {s['port']}, so {s['domain']} keeps its Cloudflare route and DNS record. "
                     'Remove them in the tunnel settings if nothing should answer there.')
                return
            try:
                import ats_tunnels
                cf = cf_for(a, s)
                for other in (ats_tunnels.leftover_routes(a, s, cf.config_path) if s.get('tunnel') else ()):
                    other_warning = other.remove_route(s['domain'])
                    if other_warning: log(a, other_warning, 'warn')
                dns_warning = cf.remove_route(s['domain'])
                if dns_warning: warn(dns_warning)
            except Exception as exc:
                warn(f"The Cloudflare route for {s['domain']} was not removed ({str(exc).splitlines()[0][:200] if str(exc) else type(exc).__name__}). "
                     'The service is deleted anyway; run Cloudflare sync or edit the tunnel config to drop the route.')
        step(a, 'cloudflare', route)

        if s['runtime'] == 'compose':
            def project():
                import ats_compose
                problem = ats_compose.down(a, s)
                if problem and problem is not MISSING: warn(problem)
            step(a, 'container', project)
        elif s['runtime'] == 'docker':
            def container():
                if not shutil.which('docker'):
                    warn('Docker is not installed on this server, so the container and image could not be removed (there is nothing to remove if it never ran).')
                    return
                for command in (['docker', 'rm', '-f', 'ats-' + name], ['docker', 'rmi', 'ats-' + name + ':latest']):
                    problem = tolerant(command, ' '.join(command[:2]), 120)
                    if problem and problem is not MISSING: warn(problem)
            step(a, 'container', container)

        def units():
            for path in (a._unit_path(name), os.path.join(getattr(a, 'LOGROTATE_DIR', '/etc/logrotate.d'), 'ats-' + name)):
                try:
                    if os.path.lexists(path): os.unlink(path)
                except OSError as exc:
                    raise a.ServiceOpError(f'Could not remove {path}: {exc.strerror}')
        step(a, 'unit', units)

        if args.get('delete_files', True):
            def files():
                for path in (directory, database):
                    if os.path.islink(path): raise ValueError('Refusing to delete a symlinked service path')
                    if os.path.isdir(path):
                        try:
                            shutil.rmtree(path)
                        except OSError as exc:
                            raise a.ServiceOpError(f'Could not delete {path}: {exc.strerror}. Fix the permissions or close what is using it, then run the delete again.')
            step(a, 'files', files)

        if args.get('delete_backups', False):
            def backups():
                for backup in a.db.query('SELECT * FROM backups WHERE service_name=?', (name,), fetch_all=True):
                    filename = backup['filename']
                    if os.path.basename(filename) != filename: raise ValueError('Invalid backup record')
                    done = True
                    if backup['location'] == 'gdrive':
                        problem = tolerant(['rclone', 'deletefile', a.GDRIVE_FOLDER + '/' + name + '/' + filename], 'Drive backup ' + filename, 120)
                        if problem is MISSING:
                            warn(f'rclone is not installed, so the Google Drive backup {filename} was kept (its record stays so you can delete it later).')
                            done = False
                        elif problem:
                            warn(problem + ' (record kept)')
                            done = False
                    else:
                        path = backup['local_path'] or os.path.join(a.BACKUP_DIR, filename)
                        if os.path.islink(path): raise ValueError('Refusing a symlinked backup')
                        try:
                            if os.path.isfile(path): os.unlink(path)
                        except OSError as exc:
                            warn(f'Could not delete backup {filename}: {exc.strerror} (record kept)')
                            done = False
                    if done: sql(a, 'DELETE FROM backups WHERE id=?', (backup['id'],))
            step(a, 'backups', backups)

        def record():
            # Backup records not deleted above are kept on purpose.
            with contextlib.closing(sqlite3.connect(a.DB_FILE)) as conn:
                with conn: conn.execute('DELETE FROM services WHERE name=?', (name,))
        step(a, 'record', record)
        import ats_databases
        ats_databases.service_deleted(a, name)

        def reload():
            problem = tolerant(['systemctl', 'daemon-reload'], 'systemctl daemon-reload')
            if problem and problem is not MISSING: warn(problem)
        step(a, 'reload', reload)
        a.audit_log('SERVICE_DELETE', name, {'warnings': len(warnings)})
    ats_previews.cleared(a, name)
    return {'deleted': True, 'warnings': warnings}



# ── Cloudflare tunnel config file: read and edit safely ──
CF_MAX = 512 * 1024
CF_BACKUP = re.compile(r'\.bak-\d{8}-\d{6}\Z')
CF_BACKUP_NAME = re.compile(r'[A-Za-z0-9._-]{1,120}\.bak-\d{8}-\d{6}\Z')


def cloudflare_backups(path, yaml):
    """Timestamped copies the editor made next to the config, newest first, with what each one routes."""
    folder, base, found = os.path.dirname(path), os.path.basename(path), []
    try: names = os.listdir(folder)
    except OSError: return []
    for name in sorted(names, reverse=True):
        if not (name.startswith(base + '.bak-') and CF_BACKUP.search(name)): continue
        full = os.path.join(folder, name)
        try:
            info = os.lstat(full)
            if not stat.S_ISREG(info.st_mode) or info.st_size > CF_MAX: continue
            with open(full, 'rb') as stream: data = stream.read()
        except OSError: continue
        hosts = []
        try:
            config = yaml.safe_load(data.decode('utf-8', 'replace')) or {}
            hosts = sorted({rule.get('hostname') for rule in config.get('ingress', []) if isinstance(rule, dict) and rule.get('hostname')})
        except Exception: pass
        found.append({'name': name, 'at': int(info.st_mtime), 'size': info.st_size, 'sha256': hashlib.sha256(data).hexdigest(), 'hostnames': hosts[:50]})
    return found


def cloudflare_file(a, op, args):
    """Read or replace the configured tunnel config. Only the path in ATS's own settings is ever touched.

    A change is validated (YAML shape plus `cloudflared ingress validate` when installed), the previous file is
    kept as a timestamped backup, the write is atomic and keeps owner and mode, and if cloudflared will not
    start with the new file the previous one is put back.
    """
    warnings = []
    with global_lock(a):
        cf, services = tunnel_arg(a, args)
        path = os.path.realpath(cf.config_path)
        try:
            with open(path, 'rb') as stream: raw = stream.read(CF_MAX + 1)
        except FileNotFoundError:
            raw = None
        except OSError as exc:
            raise a.ServiceOpError(f'Cannot read {path}: {exc.strerror}')
        if raw is not None and len(raw) > CF_MAX: raise ValueError('The Cloudflare config is larger than 512 KiB')
        digest = hashlib.sha256(raw or b'').hexdigest()
        if op == 'cloudflare.config.get':
            return {'path': cf.config_path, 'exists': raw is not None, 'content': (raw or b'').decode('utf-8', 'replace'),
                    'sha256': digest, 'service': _unit_of(a, cf), 'active': a.check_systemd_active(_unit_of(a, cf)),
                    'validator': bool(shutil.which('cloudflared')), 'tunnel': (getattr(cf, 'tunnel', None) or {}).get('id')}
        if op == 'cloudflare.config.backups':
            return {'path': cf.config_path, 'backups': cloudflare_backups(path, a.yaml)}
        content, base, restart = args.get('content'), args.get('base_sha256'), args.get('restart', True)
        restored = None
        if op == 'cloudflare.config.restore':
            restored = args.get('name')
            if not isinstance(restored, str) or not CF_BACKUP_NAME.fullmatch(restored) or not restored.startswith(os.path.basename(path) + '.bak-'):
                raise ValueError('Choose one of the listed backups')
            try:
                descriptor = os.open(os.path.join(os.path.dirname(path), restored), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
                with os.fdopen(descriptor, 'rb') as stream:
                    if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode): raise ValueError('Choose one of the listed backups')
                    content = stream.read(CF_MAX + 1).decode('utf-8')
            except FileNotFoundError:
                raise a.ServiceOpError('That backup no longer exists. Reload the list.', 'conflict')
            except (OSError, UnicodeDecodeError) as exc:
                raise a.ServiceOpError('That backup cannot be read' + (f': {exc.strerror}' if isinstance(exc, OSError) else ' as text'))
        if not isinstance(content, str) or '\x00' in content: raise ValueError('content must be text')
        if not isinstance(base, str) or not re.fullmatch('[0-9a-f]{64}', base): raise ValueError('base_sha256 is required')
        if not isinstance(restart, bool): raise ValueError('restart must be true or false')
        text = content.replace('\r\n', '\n')
        text = text if text.endswith('\n') else text + '\n'
        if len(text.encode()) > CF_MAX: raise ValueError('The Cloudflare config is larger than 512 KiB')
        if base != digest:
            raise a.ServiceOpError('The file changed on the server after you opened it. Reload it and apply your edit again.', 'conflict')
        try:
            before = a.yaml.safe_load((raw or b'').decode('utf-8', 'replace')) or {}
        except a.yaml.YAMLError:
            before = {}

        def validate():
            try:
                config = a.yaml.safe_load(text)
            except a.yaml.YAMLError as exc:
                raise ValueError('Not valid YAML: ' + (str(exc).splitlines() or ['parse error'])[0][:200])
            if not isinstance(config, dict): raise ValueError('The file must be a YAML mapping')
            ingress = config.get('ingress')
            if not isinstance(ingress, list) or not ingress or any(not isinstance(rule, dict) for rule in ingress):
                raise ValueError('ingress must be a non-empty list of rules')
            last = ingress[-1]
            if last.get('hostname') or last.get('path') or not last.get('service'):
                raise ValueError('The last ingress rule must be a catch-all with only a service, for example "service: http_status:404"')
            if any(not rule.get('service') for rule in ingress[:-1]): raise ValueError('Every ingress rule needs a service')
            if isinstance(before, dict):
                for key in ('tunnel', 'credentials-file'):
                    if before.get(key) and not config.get(key): raise ValueError(f'"{key}" must not be removed: the tunnel could not start')
            if shutil.which('cloudflared'):
                with tempfile.TemporaryDirectory(prefix='ats-cf-') as scratch:
                    candidate = os.path.join(scratch, 'config.yml')
                    atomic(candidate, text)
                    result = subprocess.run(['cloudflared', 'tunnel', '--config', candidate, 'ingress', 'validate'], capture_output=True, text=True, timeout=30)
                    if result.returncode:
                        lines = [line for line in (result.stderr or result.stdout).strip().splitlines() if line.strip()]
                        raise ValueError('cloudflared rejected the config: ' + (lines[-1][:240] if lines else 'validation failed'))
            else:
                warnings.append('cloudflared is not installed here, so only the YAML structure was checked.')
            return config
        config = step(a, 'validate', validate)

        saved = {}

        def backup():
            if raw is None: return
            stamp = datetime.datetime.now().strftime('%Y%m%d-%H%M%S')
            saved['backup'] = f'{path}.bak-{stamp}'
            atomic(saved['backup'], raw.decode('utf-8', 'replace'))
            old = sorted(name for name in os.listdir(os.path.dirname(path)) if name.startswith(os.path.basename(path)) and CF_BACKUP.search(name))
            for name in old[:-10]:
                try: os.unlink(os.path.join(os.path.dirname(path), name))
                except OSError: pass
        step(a, 'backup', backup)

        def replace(data):
            info = os.stat(path) if raw is not None else None
            handle, temporary = tempfile.mkstemp(prefix='.ats-cf-', dir=os.path.dirname(path))
            try:
                with os.fdopen(handle, 'wb') as stream:
                    os.fchmod(stream.fileno(), info.st_mode & 0o7777 if info else 0o600)
                    if info: os.fchown(stream.fileno(), info.st_uid, info.st_gid)
                    stream.write(data); stream.flush(); os.fsync(stream.fileno())
                os.replace(temporary, path)
            finally:
                if os.path.exists(temporary): os.unlink(temporary)
        try:
            step(a, 'write', lambda: replace(text.encode()))
        except OSError as exc:
            raise a.ServiceOpError(f'Could not write {path}: {exc.strerror}')

        restarted = False
        if restart:
            def bring_up():
                restart_tunnel = cf.restart if hasattr(cf, 'restart') else a.restart_cloudflared_resilient
                try:
                    restart_tunnel()
                except Exception as exc:
                    try:
                        if raw is None: os.unlink(path)
                        else: replace(raw)
                        if not isinstance(exc, ats_steady.Refused): restart_tunnel(max_attempts=1, poll_timeout=15)
                    except Exception:
                        pass
                    first = (str(exc).splitlines() or [type(exc).__name__])[0][:200]
                    raise a.ServiceOpError(f'cloudflared did not start with the new config, so the previous file was restored ({first})')
            step(a, 'restart', bring_up)
            restarted = True
        else:
            warnings.append('The file was saved but cloudflared was not restarted, so the running tunnel still uses the old routes.')
        routes = {rule.get('hostname') for rule in config['ingress'] if isinstance(rule, dict)}
        a.audit_log('CLOUDFLARE_CONFIG_RESTORE' if restored else 'CLOUDFLARE_CONFIG_EDIT', 'SYSTEM',
                    dict({'bytes': len(text.encode()), 'restarted': restarted}, **({'from': restored} if restored else {})))
        return {'saved': True, 'restored': restored, 'restarted': restarted, 'backup': saved.get('backup'), 'sha256': hashlib.sha256(text.encode()).hexdigest(),
                'missing_routes': sorted(x['domain'] for x in services if x['domain'] not in routes), 'warnings': warnings}


# ── installing the tools ATS can use but does not require ──
# The package manager never runs with an inherited PATH (ATS runs as root); tests point this at fakes.
SAFE_PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
INSTALLABLE = {
    'docker': {'binary': 'docker', 'apt': ['docker.io'], 'dnf': ['docker'], 'label': 'Docker'},
    # A plugin of docker, under another name in each distribution: see compose_package().
    'docker-compose': {'binary': None, 'label': 'Docker Compose'},
    'rclone': {'binary': 'rclone', 'apt': ['rclone'], 'dnf': ['rclone'], 'label': 'rclone'},
    'git': {'binary': 'git', 'apt': ['git'], 'dnf': ['git'], 'label': 'git'},
    'node': {'binary': 'node', 'apt': ['nodejs', 'npm'], 'dnf': ['nodejs', 'npm'], 'label': 'Node.js'},
    'npm': {'binary': 'npm', 'apt': ['nodejs', 'npm'], 'dnf': ['nodejs', 'npm'], 'label': 'npm'},
    # Not in the distributions: from Cloudflare's own package repository, added first (see cloudflare_repository).
    'cloudflared': {'binary': 'cloudflared', 'apt': ['cloudflared'], 'dnf': ['cloudflared'], 'label': 'cloudflared'},
    # Its server programs are not on the PATH on Debian and Ubuntu (see installed_program).
    'nftables': {'binary': 'nft', 'apt': ['nftables'], 'dnf': ['nftables'], 'label': 'nftables'},
    'nodejs-lts': {'binary': None, 'label': 'Node.js for apps that need a newer one'},      # from nodejs.org, beside the server's own (ats_apps.install_node)
    'postgresql': {'binary': 'postgres', 'apt': ['postgresql'], 'dnf': ['postgresql-server', 'postgresql-contrib'], 'label': 'PostgreSQL'},
}
CLOUDFLARE_PACKAGES = 'https://pkg.cloudflare.com'
APT_KEYRING, APT_SOURCE = '/usr/share/keyrings/cloudflare-main.gpg', '/etc/apt/sources.list.d/cloudflared.list'
YUM_SOURCE = '/etc/yum.repos.d/cloudflared.repo'


def fetch_package_file(name):
    """A small file (the signing key, the repository definition) of Cloudflare's package repository, over verified HTTPS."""
    import urllib.error
    import urllib.request
    try:
        with urllib.request.urlopen(urllib.request.Request(CLOUDFLARE_PACKAGES + '/' + name, headers={'User-Agent': 'ats'}), timeout=30) as response:
            data = response.read(65537)
    except (urllib.error.URLError, OSError) as error:
        raise ValueError(f"Cloudflare's package repository could not be reached ({getattr(error, 'reason', error)})") from None
    if not data or len(data) > 65536:
        raise ValueError(f"Cloudflare's package repository sent an unusable {name}")
    return data


def cloudflare_repository(manager):
    """Add Cloudflare's signed package repository, as its own instructions do. Returns the files written (none when present)."""
    made = []

    def put(path, data):
        if os.path.lexists(path): return
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        with os.fdopen(fd, 'wb') as out: out.write(data)
        os.chmod(path, 0o644)
        made.append(path)
    try:
        if manager == 'apt':
            if not os.path.lexists(APT_KEYRING): put(APT_KEYRING, fetch_package_file('cloudflare-main.gpg'))
            put(APT_SOURCE, f'deb [signed-by={APT_KEYRING}] {CLOUDFLARE_PACKAGES}/cloudflared any main\n'.encode())
        elif not os.path.lexists(YUM_SOURCE):
            definition = fetch_package_file('cloudflared.repo')
            if b'pkg.cloudflare.com' not in definition or b'[' not in definition: raise ValueError("Cloudflare's package repository sent an unusable cloudflared.repo")
            put(YUM_SOURCE, definition)
    except Exception:
        for path in made: os.unlink(path)
        raise
    return made


def installed_program(name):
    """The path of an installable tool's program, or None."""
    if name == 'postgresql':
        import ats_databases
        folder = ats_databases.bindir()
        return folder and os.path.join(folder, 'postgres')
    if name == 'docker-compose':
        docker = shutil.which('docker')
        return docker if docker and not subprocess.run([docker, 'compose', 'version'], capture_output=True, timeout=30).returncode else None
    return shutil.which(INSTALLABLE[name]['binary'])


def compose_package(a, manager):
    """The package with the Compose plugin for the Docker that is installed here: Docker's own, or the distribution's."""
    if not shutil.which('docker'):
        raise a.ServiceOpError('Install Docker first. Docker Compose is a part of it.', 'conflict')
    for package in ('docker-compose-plugin', 'docker-compose-v2', 'docker-compose'):
        if manager == 'apt':
            found = subprocess.run(['apt-cache', 'policy', package], capture_output=True, text=True, timeout=60, env=dict(os.environ, LC_ALL='C', PATH=SAFE_PATH)).stdout
            version = re.search(r'Candidate: (?:\d+:)?v?(\d+)', found)
            if version and (package != 'docker-compose' or int(version.group(1)) >= 2):           # the one of Debian 12 is the old program without the plugin
                return [package]
        elif not subprocess.run(['dnf', '--quiet', 'info', package], capture_output=True, timeout=120, env=dict(os.environ, PATH=SAFE_PATH)).returncode:
            return [package]
    raise a.ServiceOpError("This server's package lists have no Docker Compose. Install Docker from docker.com's own packages, which bring it along.", 'unsupported')


def package_manager():
    for manager, binary in (('apt', 'apt-get'), ('dnf', 'dnf')):
        if shutil.which(binary): return manager
    return None


def install_dependency(a, args):
    """Install a tool ATS needs from the distribution's own packages; cloudflared from Cloudflare's signed package repository.
    Only the names in INSTALLABLE, with fixed package names; no script from the internet is ever run."""
    name = args.get('name')
    if not isinstance(name, str) or name not in INSTALLABLE: raise ValueError('Only ' + ', '.join(sorted(INSTALLABLE)) + ' can be installed from here')
    spec = INSTALLABLE[name]
    log = getattr(a, 'api_log', lambda message, level='info': None)
    if name == 'nodejs-lts':
        with global_lock(a):
            made = step(a, 'install', lambda: ats_apps.install_node(a, log))
        if made['already']:
            return {'installed': False, 'already': True, 'name': 'Node.js', 'version': made['version'], 'warnings': []}
        a.audit_log('DEPENDENCY_INSTALL', 'SYSTEM', {'name': name, 'version': made['version']})
        return {'installed': True, 'name': 'Node.js', 'version': made['version'], 'warnings': [],
                'next': "Apps that need a newer Node.js than the server's own use it from their next deploy or build. The others keep the one they have."}
    warnings = []
    with global_lock(a):
        if installed_program(name):
            return {'installed': False, 'already': True, 'name': name, 'warnings': []}
        manager = package_manager()
        if not manager:
            raise a.ServiceOpError(f"No supported package manager (apt or dnf) was found. Install {spec['label']} on this server manually.", 'unsupported')
        packages = spec.get(manager)
        # needrestart (installed by default on Ubuntu Server) restarts "outdated" services after an apt run when it is not
        # interactive. One of them is the ATS service this very install is running inside, which would kill the install in
        # the middle of dpkg and drop the API (a 502 through the tunnel) until it came back. List-only mode and a suspend
        # flag keep it from restarting anything; the operator can restart services afterwards on purpose.
        env = dict(os.environ, DEBIAN_FRONTEND='noninteractive', LC_ALL='C', PATH=SAFE_PATH, NEEDRESTART_MODE='l', NEEDRESTART_SUSPEND='1')

        def isolated(argv):
            """Run the package manager in its own systemd scope, outside the ATS unit's control group, so restarting the ATS
            service while it works cannot kill it half-way through dpkg. Without systemd (containers, minimal images) it runs directly."""
            if shutil.which('systemd-run', path=SAFE_PATH) and os.path.isdir('/run/systemd/system'):
                return ['systemd-run', '--scope', '--quiet', '--collect', '--description=ATS package install', '--'] + argv
            return argv

        def stream(argv, timeout):
            tail = collections.deque(maxlen=12)
            process = subprocess.Popen(isolated(argv), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, text=True, env=env)
            timer = threading.Timer(timeout, process.kill)
            timer.start()
            try:
                for line in process.stdout:
                    line = line.rstrip()
                    if line:
                        tail.append(line[:200])
                        if not line.startswith(('Reading', 'Building', '(Reading')): log(line[:200])
                code = process.wait()
            finally:
                timer.cancel()
            if code:
                joined = ' '.join(tail).lower()
                if 'dpkg was interrupted' in joined or 'dpkg --configure -a' in joined:
                    raise a.ServiceOpError('A previous package installation on this server was interrupted. Run "sudo dpkg --configure -a" there, then try again.', 'busy')
                if any('lock' in line.lower() for line in tail):
                    raise a.ServiceOpError('The package manager is busy (another update is running). Try again in a few minutes.', 'busy')
                raise a.ServiceOpError(f'{argv[0]} failed (exit {code}): ' + ' | '.join(list(tail)[-3:]))

        repository = []

        def prepare():
            if name == 'cloudflared':
                log("Adding Cloudflare's package repository (pkg.cloudflare.com)")
                try: repository.extend(cloudflare_repository(manager))
                except (ValueError, OSError) as error: raise a.ServiceOpError(str(error)) from None
            if manager != 'apt': return
            # A broken third-party repository (expired key, offline mirror) makes `apt-get update` exit non-zero even though
            # the package lists we need are fine; that must not block the install, only be reported.
            try:
                stream(['apt-get', 'update', '-qq', '-o', 'Acquire::Retries=2'], 300)
            except a.ServiceOpError as error:
                if getattr(error, 'code', '') == 'busy':
                    raise
                warnings.append('The package lists could not be fully refreshed (' + str(error)[:160] + '); installing from the lists already on this server.')
        step(a, 'prepare', prepare)
        # Wait for another apt/dpkg run (unattended-upgrades often holds the lock for minutes) instead of failing at once,
        # and never stop to ask about a changed config file.
        install = (['apt-get', 'install', '-y', '--no-install-recommends', '-o', 'DPkg::Lock::Timeout=300',
                    '-o', 'Dpkg::Options::=--force-confdef', '-o', 'Dpkg::Options::=--force-confold'] if manager == 'apt' else ['dnf', 'install', '-y'])
        try:
            step(a, 'install', lambda: stream(install + (packages or compose_package(a, manager)), 1500))
        except Exception:
            for path in repository:                        # a repository that did not work must not break the server's next apt run
                try: os.unlink(path)
                except OSError: pass
            raise
        if name == 'docker':
            def enable():
                problem = tolerant(['systemctl', 'enable', '--now', 'docker'], 'Starting the Docker service', 120)
                if problem and problem is not MISSING: warnings.append(problem)
            step(a, 'enable', enable)

            def access():
                problem = tolerant(['usermod', '-aG', 'docker', a.SERVICE_USER], f'Giving {a.SERVICE_USER} access to Docker')
                if problem and problem is not MISSING: warnings.append(problem)
            step(a, 'access', access)

        def verify():
            program = installed_program(name)
            if not program: raise a.ServiceOpError(f"{spec['label']} was installed but is not on the PATH")
            result = subprocess.run([program] + (['compose', 'version'] if name == 'docker-compose' else ['--version']), capture_output=True, text=True, timeout=20)
            return (result.stdout or result.stderr).strip().splitlines()[0][:200] if (result.stdout or result.stderr).strip() else ''
        version = step(a, 'verify', verify)
        a.audit_log('DEPENDENCY_INSTALL', 'SYSTEM', {'name': name, 'version': version})
        next_step = {'rclone': "Configure the Google Drive remote on this server with `rclone config` (name it the remote ATS expects).",
                     'docker': f"Docker is running and {a.SERVICE_USER} was added to the docker group.",
                     'cloudflared': 'Create a tunnel for this server next.'}.get(name, f"{spec['label']} is ready to use.")
        return {'installed': True, 'name': name, 'version': version, 'next': next_step, 'warnings': warnings}


def run(a, op, args):
    import ats_balance
    import ats_tunnels
    if op in ats_tunnels.OPS: return ats_tunnels.run(a, op, args)
    if op in ats_balance.OPS: return ats_balance.run(a, op, args)
    if op in DNS_OPS: return dns_ops(a, op, args)
    if op not in {'cloudflare.config.get','cloudflare.config.set','cloudflare.config.backups','cloudflare.config.restore','system.install','cloudflare.status','cloudflare.sync','cloudflare.restart','services.deploy','services.delete','services.config.set','services.resources','services.action','services.build','webhook.test','webhook.deliver','services.redeploy'}:
        raise a.ServiceOpError('Unsupported operation','unsupported')
    if op in ('cloudflare.config.get','cloudflare.config.set','cloudflare.config.backups','cloudflare.config.restore'): return cloudflare_file(a,op,args)
    if op=='system.install': return install_dependency(a,args)
    if op.startswith('cloudflare.'): return cloudflare(a,op,args)
    if op=='services.deploy': return deploy(a,args)
    if op=='services.delete': return delete(a,args)
    if op=='services.config.set': return configure(a,args)
    if op=='services.build': return build_settings(a,args)
    s=row(a,args.get('name','')); name=s['name']
    if op=='services.resources':
        usage=a.service_resource_usage(name,s)
        uptime = 0
        if usage.get('pid') and a.psutil:
            try: uptime = max(0,time.time()-a.psutil.Process(usage['pid']).create_time())
            except Exception: pass
        return {'cpu_pct':usage.get('cpu_percent',0),'mem_mb':usage.get('memory_mb',0),'mem_limit_mb':s['max_memory_mb'],'pids':1+usage.get('children',0) if usage.get('running') else 0,'uptime_s':uptime,'limits':{k:s[k] for k in ('workers','max_memory_mb','cpu_quota')}}
    if op=='services.action':
        action=args.get('action')
        if action in ('start','stop','restart'): return getattr(a,'service_'+action)(name,s,log=getattr(a,'api_log',a._logger_log))
        if action in ('update','rebuild','reinstall_deps'): return update(a,name,s,log=getattr(a,'api_log',None),rebuild=action=='rebuild',reinstall=action=='reinstall_deps')
        raise ValueError('Invalid service action')
    if op=='webhook.deliver':
        # A GitHub push the Local's receiver verified and forwarded to this (Global) server. Recorded here too, so this
        # server's own webhook history shows it, then run through the same update path as every other update.
        ref = args.get('ref') or 'refs/heads/'+s['branch']
        commit, delivery = args.get('commit'), args.get('delivery') or ''
        if not isinstance(ref, str) or len(ref) > 200 or (commit is not None and (not isinstance(commit, str) or not re.fullmatch('[0-9a-f]{40,64}', commit))) \
                or not isinstance(delivery, str) or (delivery and not re.fullmatch('[A-Za-z0-9_-]{1,100}', delivery)):
            raise ValueError('Invalid delivery')
        if args.get('exact') not in (None, True) or args.get('exact') and not commit:
            raise ValueError('exact needs the commit')
        event = a.record_webhook_event(name, 'push', ref, commit, 'accepted', 'Sent by the Monitor', delivery=delivery, signature='verified')
        if not s.get('auto_update', 1):
            a.update_webhook_event(event, 'skipped', 'Auto update is turned off for this service')
            log(a, 'Auto update is turned off for this service: the push was recorded, nothing was deployed', 'warn')
            return {'updated': False, 'skipped': True, 'message': 'Auto update is turned off for this service'}
        # A push that arrives while the service is being updated (two pushes in a row) waits for that update and then runs, or the
        # newest commit would never be deployed.
        deadline, waiting = time.monotonic() + PUSH_WAIT, False
        try:
            while True:
                try:
                    outcome = update(a, name, row(a, name), log=getattr(a, 'api_log', None), **({'commit': commit} if args.get('exact') else {}))
                    break
                except a.ServiceBusyError:
                    if time.monotonic() >= deadline: raise
                    if not waiting:
                        waiting = True
                        log(a, 'Another change to this service is running; waiting for it to finish...')
                    time.sleep(3)
        except a.ServiceBusyError as error:
            a.update_webhook_event(event, 'busy', str(error))
            raise
        except Exception as error:
            a.update_webhook_event(event, 'failed', a.redact_repo_url(str(error)))
            raise
        a.update_webhook_event(event, 'updated', outcome.get('message', ''))
        return dict(outcome, delivery=delivery)
    if op=='webhook.test':
        event = a.record_webhook_event(name, 'test', 'refs/heads/'+s['branch'], None, 'accepted', 'Manual test')
        try:
            update(a,name,s,log=getattr(a,'api_log',None))
            a.update_webhook_event(event, 'updated', 'Manual test completed')
        except Exception as error:
            a.update_webhook_event(event, 'failed', a.redact_repo_url(str(error)))
            raise
        return {'ok':True,'status':200,'message':'Service updated through the webhook update path'}
    if op=='services.redeploy':
        # Stage the replacement checkout; the old code is retained until the new
        # service has passed health checks, then removed.
        repo=a.validate_git_url(args.get('repo_url','')); branch=a.validate_branch(args.get('branch') or s['branch'])
        import ats_store
        if repo!=s['repo_url'] and (ats_store.which(repo) or ats_store.about(s)):
            raise a.ServiceOpError('An app from the store and a repository of your own are two services. Install or deploy the other one beside it, then delete this one','conflict')
        with ats_balance.turn(a,name), global_lock(a), a.service_lock(name):
            directory,_=paths(a,s)
            staging=tempfile.mkdtemp(prefix='.ats-redeploy-',dir=os.path.dirname(directory))
            saved=staging+'-previous'
            moved=stopped=False; kept=[]; unit_before=None
            was_active=a.check_systemd_active(name)
            import ats_operations as ops
            replacement=dict(s,repo_url=repo,branch=branch)
            record=ops.begin(a,replacement,'redeploy',ops.commit(a,s))
            try:
                shutil.chown(staging,user=a.SERVICE_USER,group=a.SERVICE_GROUP)
                step(a,'clone',lambda:git_remote(a,['git','clone','--progress','--branch',branch,'--single-branch','--',repo,staging],os.path.dirname(directory),repo))
                built=ats_apps.staged(s)
                if built:                        # while the old version still runs
                    ats_apps.settings_files(a,directory,staging)
                    step(a,'deps',lambda:ats_apps.prepare(a,replacement,staging))
                stopped=True
                step(a,'stop',lambda:a._systemctl('stop',name))
                if os.path.isdir(directory): os.rename(directory,saved); moved=True      # a missing folder is what a redeploy repairs
                os.rename(staging,directory)
                for filename in ('.ats.env','.ats.docker.env'):
                    src=os.path.join(saved,filename)
                    if os.path.isfile(src):
                        with open(src) as source: atomic(os.path.join(directory,filename),source.read())
                    else: atomic(os.path.join(directory,filename),'')
                    shutil.chown(os.path.join(directory,filename),user=a.SERVICE_USER,group=a.SERVICE_GROUP)
                logs=os.path.join(directory,'logs')
                if os.path.lexists(logs):
                    if os.path.islink(logs) or not os.path.isdir(logs): raise ValueError('Invalid repository logs directory')
                else: os.mkdir(logs,0o750)
                shutil.chown(logs,user=a.SERVICE_USER,group=a.SERVICE_GROUP)
                # Before the start, which gives the copied files to the service's own user: copied afterwards, a log only the app writes
                # (logs/app.log) stayed owned by root and the app could no longer write it.
                previous_logs=os.path.join(saved,'logs')
                if os.path.isdir(previous_logs) and not os.path.islink(previous_logs): shutil.copytree(previous_logs,logs,dirs_exist_ok=True,symlinks=True)
                if moved: kept=carry_over(a,saved,directory,lambda message,level='info':log(a,message,level))
                if not built: step(a,'build' if s['runtime'] in ats_apps.CONTAINERS else 'deps',lambda:dependencies(a,replacement))
                unit_before=ats_apps.adopt(a,s,replacement)
                step(a,'start',lambda:a._systemctl_and_verify('start',name))
                def health():
                    if not a.health_check_deployment(name,s['port']): raise a.ServiceOpError('Replacement failed health check')
                step(a,'health',health)
                sql(a,'UPDATE services SET repo_url=?,branch=?,updated_at=CURRENT_TIMESTAMP WHERE name=?',(repo,branch,name))
                moved=False
                if os.path.isdir(saved): shutil.rmtree(saved,ignore_errors=True)
                ops.finish(a,record,'success',ops.commit(a,replacement))
                a.audit_log('REDEPLOY',name)
                note_data(a,name)
            except Exception as error:
                ops.finish(a,record,'failed',ops.commit(a,replacement),error)
                if moved:
                    log(a,'Redeploy failed: putting the previous code back','warn')
                    # The new code may be running (it started but is not healthy): starting a running service changes nothing.
                    try: a._systemctl('stop',name)
                    except Exception: pass
                    put_back(kept)
                    if os.path.isdir(directory): shutil.rmtree(directory)
                    os.rename(saved,directory)
                    ats_apps.unadopt(a,s,unit_before)
                    if s['runtime'] in ats_apps.CONTAINERS: dependencies(a,s)
                    a._systemctl_and_verify('start',name)
                elif stopped and was_active and os.path.isdir(directory):
                    try: a._systemctl('start',name)
                    except Exception: log(a,f'{name} could not be started again','error')
                raise
            finally:
                if os.path.isdir(staging): shutil.rmtree(staging)
        return {'name':name,'url':'https://'+s['domain'],'port':s['port'],'runtime':s['runtime'],'webhook':ats_old_receiver.info(a,name) or None}
    raise a.ServiceOpError('Unsupported operation','unsupported')
