"""Docker Compose apps: a repository with a Compose file runs as one service. See docs/compose.md.

Compose itself reads the file, with the service's environment variables. ATS takes what Compose made of it and writes its own file from
that (.ats.compose.json), which is the one that runs: only the part that answers visitors gets a port, on this machine only; every
volume and data folder lies in the service's database folder, where backups and moves find it; and what would reach out of the app
(the Docker socket, folders of the server, privileged containers) is refused.

The service's systemd unit runs `docker compose up` in the foreground. The port and the limits are variables in ATS's file with their
values in the unit, so a change of them needs no new file.
"""
import contextlib
import json
import os
import posixpath
import re
import shutil
import stat
import subprocess

import yaml

import ats_manage_runtime as runtime

FILES = ('compose.yaml', 'compose.yml', 'docker-compose.yaml', 'docker-compose.yml')
FIELDS = ('compose_file', 'compose_service')
OURS, ENV, ARCHIVE = '.ats.compose.json', '.ats.compose.env', '__compose__.tar'
PINS = '.ats.compose.images.json'                       # on a server of a live copy: the exact version of each image that is fetched
EXACT = re.compile(r'@sha256:[0-9a-f]{64}$')
MARK = '# Written by ATS from the environment variables of this service. Change them in the Monitor.\n'
SERVICE_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,62}')
FILE_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._/-]{0,199}\.ya?ml')
# What a container may say. Anything else is refused by name: a setting ATS does not know could reach out of the app.
ALLOWED = {'annotations', 'attach', 'build', 'cap_drop', 'command', 'configs', 'container_name', 'cpu_count', 'cpu_percent', 'cpu_shares', 'cpus', 'cpuset', 'depends_on', 'deploy', 'develop', 'dns',
           'dns_opt', 'dns_search', 'domainname', 'entrypoint', 'env_file', 'environment', 'expose', 'extra_hosts', 'group_add', 'healthcheck', 'hostname', 'image', 'init', 'labels', 'links', 'logging',
           'mem_limit', 'mem_reservation', 'mem_swappiness', 'memswap_limit', 'networks', 'oom_kill_disable', 'oom_score_adj', 'pids_limit', 'platform', 'ports', 'profiles', 'pull_policy', 'read_only',
           'restart', 'scale', 'secrets', 'security_opt', 'shm_size', 'stdin_open', 'stop_grace_period', 'stop_signal', 'sysctls', 'tmpfs', 'tty', 'ulimits', 'user', 'volumes', 'working_dir', 'cap_add'}
DROPPED = {'container_name', 'ports', 'deploy', 'develop', 'logging', 'cpus', 'cpu_count', 'cpu_percent', 'mem_limit', 'mem_reservation', 'memswap_limit', 'mem_swappiness', 'oom_kill_disable',
           'oom_score_adj', 'profiles', 'scale', 'env_file', 'attach', 'restart', 'pull_policy'}
BUILD = {'context', 'dockerfile', 'dockerfile_inline', 'args', 'target', 'labels', 'cache_from', 'no_cache', 'pull', 'shm_size', 'tags', 'platforms', 'extra_hosts', 'additional_contexts'}
CAPS = {'CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'FSETID', 'KILL', 'NET_BIND_SERVICE', 'SETFCAP', 'SETGID', 'SETPCAP', 'SETUID', 'SYS_CHROOT', 'AUDIT_WRITE', 'MKNOD', 'SYS_NICE', 'IPC_LOCK'}
# Ports of programs that answer no browser: never the web part by themselves.
NOT_WEB = {22, 25, 465, 587, 1433, 1883, 2181, 3306, 5432, 5672, 6379, 9042, 9092, 11211, 27017, 33060}
WEB_NAMES = ('web', 'app', 'frontend', 'site', 'www', 'nginx', 'caddy', 'proxy', 'server', 'ui', 'client')
MADE = {'node_modules', '.next', 'venv', '.venv', 'vendor', '__pycache__'}            # comes out of the image again: no data
EMPTY = {'.gitkeep', '.keep', '.gitignore'}


class Refused(ValueError):
    pass


# ── the settings ───────────────────────────────────────────────────────────
def validate(s):
    """The Compose settings of a service as they may be saved."""
    if s.get('runtime') != 'compose':
        for key in FIELDS:
            if s.get(key):
                raise ValueError(f'{key} only applies to a Compose service')
            s[key] = None
        return s
    if s.get('compose_file'):
        name = str(s['compose_file']).removeprefix('./')
        if not FILE_RE.fullmatch(name) or '..' in name.split('/') or '//' in name:
            raise ValueError('compose_file must be a .yml or .yaml file in the repository')
        s['compose_file'] = name
    if s.get('compose_service') and not (isinstance(s['compose_service'], str) and SERVICE_RE.fullmatch(s['compose_service'])):
        raise ValueError('compose_service must be the name of a service in the Compose file')
    for key in FIELDS:
        s[key] = s.get(key) or None
    return s


def project(name):
    return 'ats-' + name.lower()


def find(directory, wanted=None):
    """The Compose file of a repository, relative to it, or None."""
    for name in (wanted,) if wanted else FILES:
        path = os.path.join(directory, name)
        if os.path.isfile(path) and not os.path.islink(path) and os.path.realpath(path).startswith(os.path.realpath(directory) + os.sep):
            return name
    return None


# ── which part answers visitors ────────────────────────────────────────────
def _targets(part):
    """The ports inside a container that its file publishes or names, as numbers."""
    out = []
    for p in part.get('ports') or []:
        value = p.get('target') if isinstance(p, dict) else str(p).split('/')[0].split(':')[-1]
        if (p.get('protocol') if isinstance(p, dict) else 'udp' if str(p).endswith('/udp') else 'tcp') not in (None, 'tcp'):
            continue
        with contextlib.suppress(TypeError, ValueError):
            out.append(int(str(value).split('-')[0]))
    return out


def web_part(parts, wanted=None, port=None):
    """(name, port) of the part that answers visitors. Raises Refused with what to say when that cannot be told."""
    if wanted:
        if wanted not in parts:
            raise Refused(f"The Compose file has no service named {wanted}. It has: {', '.join(sorted(parts))}")
        chosen = wanted
    else:
        published = {n: [t for t in _targets(p) if t not in NOT_WEB] for n, p in parts.items()}
        found = [n for n, targets in published.items() if targets]
        if not found:
            exposed = [n for n, p in parts.items() if p.get('build') and not _targets(p)]
            found = exposed if len(exposed) == 1 and port else []
        if not found:
            raise Refused('None of the services in the Compose file publishes a port for a website. Say which one answers visitors, and on which port')
        chosen = next((n for w in WEB_NAMES for n in found if n.lower() == w), None) or (found[0] if len(found) == 1 else None)
        if not chosen:                                     # the one in front: nobody else waits for it
            needed = {d for p in parts.values() for d in (p.get('depends_on') or ())}
            front = [n for n in found if n not in needed]
            chosen = front[0] if len(front) == 1 else None
        if not chosen:
            raise Refused(f"Several services in the Compose file publish a port ({', '.join(sorted(found))}). Say which one answers visitors")
    if port:
        return chosen, port
    part = parts[chosen]
    targets = [t for t in _targets(part) if t not in NOT_WEB] or [int(x) for x in map(lambda e: str(e).split('/')[0], part.get('expose') or []) if x.isdigit()]
    if not targets:
        raise Refused(f'The Compose file does not say on which port {chosen} listens. Give the port inside the container')
    return chosen, next((t for t in targets if t in (80, 8080, 8000, 3000, 5000)), targets[0])


def look(root, wanted=None):
    """What the deploy dialog shows: read from the file alone, without running anything. None without a Compose file."""
    name = find(root, wanted)
    if not name:
        return None
    out = {'file': name, 'files': [f for f in FILES if os.path.isfile(os.path.join(root, f))], 'services': [], 'web': None, 'port': None, 'problem': None, 'variables': []}
    try:
        with open(os.path.join(root, name), encoding='utf-8', errors='replace') as stream:
            text = stream.read(262144)
        parts = {str(k): v for k, v in (yaml.safe_load(text) or {}).get('services', {}).items() if isinstance(v, dict)}
    except (OSError, yaml.YAMLError, AttributeError, RecursionError):
        return dict(out, problem=f'{name} could not be read')
    out['services'] = [{'name': k, 'image': str(v.get('image') or '')[:200] or None, 'build': bool(v.get('build')), 'ports': _targets(v)} for k, v in list(parts.items())[:30] if not v.get('profiles')]
    needed = {}
    for m in re.finditer(r'(?<!\$)\$(?:\{([A-Za-z_]\w*)(:?[-?+][^}]*)?\}|([A-Za-z_]\w*))', text):
        key, more = m.group(1) or m.group(3), m.group(2) or ''
        needed[key] = needed.get(key, True) and not more.startswith((':-', '-', ':+', '+'))
    out['variables'] = sorted(k for k, v in needed.items() if v)[:50]
    try:
        out['web'], out['port'] = web_part({k: v for k, v in parts.items() if not v.get('profiles')})
    except (Refused, TypeError, ValueError) as error:
        out['problem'] = str(error) if isinstance(error, Refused) else None
    return out


# ── from Compose's file to ours ────────────────────────────────────────────
def _tracked(directory, relative):
    """Files of the repository under a path. A folder that only holds a .gitkeep is an empty one."""
    done = subprocess.run(['git', '-c', 'safe.directory=*', '-C', directory, 'ls-files', '--', relative], capture_output=True, text=True, timeout=60)
    return any(os.path.basename(x) not in EMPTY for x in done.stdout.splitlines())


def convert(model, name, directory, data, wanted=None, port=None, tracked=None, images=None, outside=None):
    """Compose's own reading of the file (`docker compose config`) -> (our file, notes). Raises Refused.
    `images` says which folders each image keeps data in. `outside`: folders of the server an administrator gave to an app from the store, and where it
    may see them (ats_store.py); only for reading. Every text in it already has its dollar signs doubled, so only the variables put in here are filled in."""
    tracked = tracked or (lambda relative: _tracked(directory, relative))
    parts, notes, out = model.get('services') or {}, [], {}
    if not parts:
        raise Refused('The Compose file has no services')
    directory, home = os.path.realpath(directory), data
    web, inside = web_part(parts, wanted, port)

    def no(part, what):
        raise Refused(f'{part} {what}. ATS does not run that, because it reaches out of the app')

    def within(part, path, what):
        real = os.path.realpath(path)
        if real != directory and not real.startswith(directory + os.sep):
            no(part, f'uses {what} outside the repository ({path})')
        return real
    for kind in ('networks', 'volumes', 'secrets', 'configs'):
        for key, value in (model.get(kind) or {}).items():
            value = value or {}
            if value.get('external'):
                raise Refused(f'The Compose file expects {kind[:-1]} {key} to be there already (external). Take "external" out, so that it is made for this app')
            if kind == 'volumes' and (value.get('driver') not in (None, 'local') or value.get('driver_opts')):
                raise Refused(f'The volume {key} has storage options of its own. ATS keeps volumes in its own folder, so that they are backed up. Take the options out')
            if kind == 'networks' and value.get('driver') not in (None, 'bridge'):
                raise Refused(f"The network {key} uses the driver {value['driver']}. Only ordinary (bridge) networks work here")
            if value.get('file'):
                within(f'The {kind[:-1]} {key}', value['file'], 'a file')
    volumes, folders = {}, []
    taken = {str(m.get('source')) for p in parts.values() for m in p.get('volumes') or () if isinstance(m, dict)}

    def nameless(part, path):
        """A volume without a name is lost to backups, and at times altogether: give it one."""
        key = re.sub(r'[^A-Za-z0-9_.-]+', '-', f"{part}-{path.strip('/')}")[:80]
        while key in taken:
            key += '-2'
        volumes[key] = True
        return key
    for part, given in parts.items():
        given = {k: v for k, v in given.items() if v not in (None, [], {}, '')}
        unknown = sorted(set(given) - ALLOWED)
        if unknown:
            no(part, f"uses {', '.join(unknown)}")
        extra = sorted({str(c).upper().removeprefix('CAP_') for c in given.get('cap_add') or []} - CAPS)
        if extra:
            no(part, f"asks for rights over the server ({', '.join(extra)})")
        if any(str(x).replace('=', ':') not in ('no-new-privileges:true', 'no-new-privileges') for x in given.get('security_opt') or []):
            no(part, 'changes how Docker shields it (security_opt)')
        new = {k: v for k, v in given.items() if k not in DROPPED}
        if 'build' in given:
            build = given['build']
            odd = sorted(set(build) - BUILD)
            if odd:
                no(part, f"builds with {', '.join(odd)}")
            within(part, build.get('context') or directory, 'a build folder')
            for path in (build.get('additional_contexts') or {}).values():
                if not re.match(r'(docker-image|service|target):', str(path)):
                    within(part, path, 'a build folder')
            new['build'] = {k: v for k, v in build.items() if k != 'tags'}
            new['image'] = f'{project(name)}-{part.lower()}:latest'
        mounts = []
        for mount in given.get('volumes') or []:
            mount = dict(mount)
            if mount['type'] == 'volume':
                if mount.get('source'):
                    volumes[mount['source']] = True
                elif posixpath.basename(mount['target'].rstrip('/')) not in MADE:
                    mount['source'] = nameless(part, mount['target'])
            elif mount['type'] == 'bind' and mount.get('read_only') and (outside or {}).get(os.path.realpath(mount['source'])) == mount['target']:
                mount = {'type': 'bind', 'source': os.path.realpath(mount['source']), 'target': mount['target'], 'read_only': True, 'bind': {'create_host_path': False}}
                notes.append(f"{part} reads {mount['source']} on this server. It cannot change it, and the backups leave it out.")
            elif mount['type'] == 'bind':
                real = within(part, mount['source'], 'a folder')
                relative = os.path.relpath(real, directory)
                if relative != '.' and not tracked(relative):                  # not in the repository, so it is the app's data
                    if os.path.isfile(real):
                        raise Refused(f'{part} uses the file {relative}, which is not in the repository. Put it there, or give its values as environment variables')
                    mount['source'] = os.path.join(home, 'folders', relative)
                    folders.append(os.path.join('folders', relative))
                else:
                    if not os.path.lexists(real):
                        raise Refused(f'{part} uses {relative}, which is not in the repository')
                    mount['source'] = real
                    if relative == '.' and not mount.get('read_only'):
                        notes.append(f'{part} uses the whole repository as a folder, as on a development computer. What it writes there is not in the backups.')
            elif mount['type'] != 'tmpfs':
                no(part, f"uses a {mount['type']} mount")
            mounts.append(mount)
        covered = {m['target'].rstrip('/') for m in mounts} | {str(t).split(':')[0].rstrip('/') for t in ([given['tmpfs']] if isinstance(given.get('tmpfs'), str) else given.get('tmpfs') or [])}
        for path in sorted((images or {}).get(new.get('image')) or ()):        # its image says that it keeps data there
            if path.rstrip('/') not in covered:
                key = nameless(part, path)
                mounts.append({'type': 'volume', 'source': key, 'target': path})
                notes.append(f'{part} keeps files in {path}, and the Compose file has no volume for them. ATS keeps them as the volume {key}.')
        if mounts:
            new['volumes'] = mounts
        networks = {k: {x: y for x, y in (v or {}).items() if x in ('aliases', 'priority')} or None for k, v in (given.get('networks') or {}).items()}
        if networks:
            new['networks'] = networks
        gone = [t for t in _targets(given)] if part != web else []
        if gone:
            notes.append(f"{part} is not open to the outside (port {', '.join(map(str, gone))}). The other parts of the app reach it as {part}.")
        asked = str(given.get('restart') or '')
        new['restart'] = 'no' if asked == 'no' else 'unless-stopped' if asked in ('always', 'unless-stopped') else asked if asked.startswith('on-failure') else 'on-failure'
        new['mem_limit'], new['cpus'] = '${ATS_MEMORY}', '${ATS_CPUS}'
        new['logging'] = {'driver': 'json-file', 'options': {'max-size': '10m', 'max-file': '2'}}
        if part == web:
            new['ports'] = [{'mode': 'ingress', 'host_ip': '127.0.0.1', 'target': inside, 'published': '${ATS_PORT}', 'protocol': 'tcp'}]
        out[part] = new
    ours = {'name': project(name), 'x-ats': {'web': web, 'port': inside, 'notes': notes, 'folders': sorted(set(folders)), 'images': images or {}}, 'services': out}
    ours['networks'] = {k: {x: y for x, y in (v or {}).items() if x in ('driver', 'internal', 'labels')} or None for k, v in (model.get('networks') or {}).items()}
    if volumes:
        ours['volumes'] = {k: {'name': f'{project(name)}_{k}', 'driver': 'local', 'driver_opts': {'type': 'none', 'o': 'bind', 'device': os.path.join(home, 'volumes', k)}} for k in sorted(volumes)}
    for kind in ('secrets', 'configs'):
        if model.get(kind):
            ours[kind] = {k: {x: y for x, y in v.items() if x != 'name'} for k, v in model[kind].items()}
    return ours, notes


# ── on the disk ────────────────────────────────────────────────────────────
def plugin(a):
    """Compose is there, or say what to do."""
    docker = shutil.which('docker')
    if not docker:
        raise a.ServiceOpError('Docker is not installed on this server. Install it in Settings > This server.', 'unsupported')
    if subprocess.run([docker, 'compose', 'version'], capture_output=True, timeout=30).returncode:
        raise a.ServiceOpError('Docker Compose is not installed on this server. Install it in Settings > This server.', 'unsupported')
    return docker


def _keeps(a, docker, model, name, before):
    """{image: folders} that the images of an app declare for data. What was known of an image that is not here now still holds."""
    found = {}
    for part, p in (model.get('services') or {}).items():
        image = f'{project(name)}-{part.lower()}:latest' if p.get('build') else p.get('image')
        if not image or image in found:
            continue
        code, text, problem = a.run_as_gaia([docker, 'image', 'inspect', image, '--format', '{{json .Config.Volumes}}'], capture=True, timeout=30)
        if code and 'no such image' not in (problem or '').lower():
            raise a.ServiceOpError('Docker did not answer: ' + (problem or '').strip()[-200:])
        paths = before.get(image) if code else sorted(json.loads(text.strip() or 'null') or ())
        if paths:
            found[image] = paths
    return found


def _dotenv(env):
    return ''.join('%s="%s"\n' % (k, v.replace('\\', '\\\\').replace('"', '\\"').replace('$', '\\$')) for k, v in env.items())


def render(a, s, env=None):
    """Read the Compose file of a service with its variables and write ours. Returns the notes, or None when nothing changed."""
    import ats_api
    import ats_store
    directory, data = runtime.paths(a, s)
    docker, name = plugin(a), find(directory, s.get('compose_file'))
    if not name:
        raise a.ServiceOpError(f"The repository has no {s['compose_file']}" if s.get('compose_file') else 'The repository has no Compose file (compose.yaml or docker-compose.yml)', 'validation')
    env = ats_api.read_env(a, s) if env is None else env
    dotenv, mine = os.path.join(directory, '.env'), os.path.join(directory, ENV)
    with contextlib.suppress(OSError):
        os.makedirs(os.path.join(directory, '.git', 'info'), exist_ok=True)
        with open(os.path.join(directory, '.git', 'info', 'exclude'), 'a+') as stream:      # a .env that the repository gets later may replace this one
            stream.seek(0)
            if '/.env\n' not in stream.read():
                stream.write('/.env\n')
    files = {mine: _dotenv(dict(ats_store.variables(a, s), **env))}
    try:
        with open(dotenv) as stream:
            ours = stream.readline() == MARK
    except FileNotFoundError:
        ours = True
    except (OSError, UnicodeDecodeError):
        ours = False
    if ours:                                               # many files say `env_file: .env` or ${X}, and the .env itself is in no repository
        files[dotenv] = MARK + _dotenv(env)
    for path, text in files.items():
        runtime.atomic(path, text)
        shutil.chown(path, user=a.SERVICE_USER, group=a.SERVICE_GROUP)
    argv = [docker, 'compose', '-p', project(s['name']), '--project-directory', directory, '-f', os.path.join(directory, name)]
    for path in ([dotenv] if os.path.isfile(dotenv) else []) + [mine]:
        argv += ['--env-file', path]
    code, text, problem = a.run_as_gaia(argv + ['config', '--format', 'json'], capture=True, timeout=60, cwd=directory)
    if code:
        lines = [x for x in (problem or '').strip().splitlines() if 'level=warning' not in x] or ['it gave no reason']
        raise a.ServiceOpError(f'Docker Compose cannot use {name}: {lines[-1][:400]}' + ('. Set it in the environment variables of this service.' if 'required variable' in lines[-1] else ''), 'validation')
    try:
        model = json.loads(text)
        images = _keeps(a, docker, model, s['name'], ((read(a, s) or {}).get('x-ats') or {}).get('images') or {})
        made, notes = convert(model, s['name'], directory, data, s.get('compose_service'), s.get('container_port') or None, images=images, outside=ats_store.outside(a, s))
    except Refused as error:
        raise a.ServiceOpError(f'{error}.', 'validation') from None
    for part in made['services'].values():                 # a live copy runs exactly the images the other server runs
        if 'build' not in part and part.get('image') in _pins(directory):
            part['image'] = _pins(directory)[part['image']]
    part = made['services'][made['x-ats']['web']]           # the part that answers visitors has the service's own variables, as with every other runtime
    part['environment'] = dict(part.get('environment') or {}, **{k: v.replace('$', '$$') for k, v in env.items()})
    for folder in ['volumes/' + v for v in made.get('volumes') or ()] + made['x-ats']['folders']:
        path = data
        for leaf in folder.split('/'):
            path = os.path.join(path, leaf)
            if os.path.islink(path):
                raise a.ServiceOpError(f'{path} is a link', 'validation')
            if not os.path.isdir(path):
                os.mkdir(path, 0o755)
                shutil.chown(path, user=a.SERVICE_USER, group=a.SERVICE_GROUP)
                if folder.startswith('folders/') and path == os.path.join(data, folder):
                    os.chmod(path, 0o777)                      # whoever the container runs as may write there; on the server nobody else gets this far
    target, text = os.path.join(directory, OURS), json.dumps(made, indent=1)
    try:
        with open(target) as stream:
            if stream.read() == text:
                return None
    except OSError:
        pass
    runtime.atomic(target, text)
    shutil.chown(target, user=a.SERVICE_USER, group=a.SERVICE_GROUP)
    return notes


def command(a, s):
    directory, _ = runtime.paths(a, s)
    return [shutil.which('docker') or 'docker', 'compose', '-p', project(s['name']), '--project-directory', directory, '-f', os.path.join(directory, OURS)]


def read(a, s):
    try:
        with open(os.path.join(runtime.paths(a, s)[0], OURS)) as stream:
            return json.load(stream)
    except (OSError, ValueError):
        return None


def _tagged(image):
    """The name Docker lists an image under."""
    image = image.removeprefix('docker.io/').removeprefix('library/')
    return image if '@' in image or ':' in image.rsplit('/', 1)[-1] else image + ':latest'


def build(a, s, recreate=False):
    """Before a (re)start: our file, and every image built or fetched, so that the app is only away for the change itself."""
    directory, _ = runtime.paths(a, s)
    if recreate:                                             # the newest of everything is wanted
        with contextlib.suppress(FileNotFoundError):
            os.unlink(os.path.join(directory, PINS))
    notes = render(a, s)
    for note in notes or ():
        runtime.log(a, note)
    said = set(notes or ())
    base = command(a, s)
    made = read(a, s)['services']
    fixed = variables(s)
    import ats_docker
    built = sum('build' in p for p in made.values())
    with ats_docker.watch(a, s['name'], [_tagged(p['image']) for p in made.values() if p.get('image')], built):
        if built:
            runtime.user(a, ['env', *fixed] + base + ['build'] + (['--no-cache', '--pull'] if recreate else []), directory, timeout=3600, stream=True)
        fetched = [n for n, p in made.items() if 'build' not in p]
        if fetched:
            runtime.user(a, ['env', *fixed] + base + ['pull', '--quiet'] + ([] if recreate else ['--policy', 'missing']) + fetched, directory, timeout=3600, stream=True)
    for note in render(a, s) or ():                          # once more: the images are here now and say where they keep data
        if note not in said:
            runtime.log(a, note)


def _pins(directory):
    try:
        with open(os.path.join(directory, PINS)) as stream:
            return {k: v for k, v in json.load(stream).items() if EXACT.search(v)}
    except (OSError, ValueError, AttributeError, TypeError):
        return {}


def exact(a, s):
    """{image: its exact version} for the images this app fetches, as they run here now. Two servers that each fetch "postgres:16" can get two
    different ones, and the data of one may not open with the other."""
    out, pins = {}, {v: k for k, v in _pins(runtime.paths(a, s)[0]).items()}
    for part in ((read(a, s) or {}).get('services') or {}).values():
        image = part.get('image')
        if 'build' in part or not image:
            continue
        if EXACT.search(image):
            out[pins.get(image, image)] = image
            continue
        code, text, _ = a.run_as_gaia([plugin(a), 'image', 'inspect', image, '--format', '{{json .RepoDigests}}'], capture=True, timeout=30)
        with contextlib.suppress(ValueError, TypeError):
            found = [x for x in json.loads(text) if isinstance(x, str) and EXACT.search(x)] if not code else []
            if found:
                out[image] = found[0]
    return out


def pin(a, name, images):
    """Run these exact versions here from now on. They are fetched now, so that they are here when this server has to take over."""
    s = runtime.row(a, name)
    directory, _ = runtime.paths(a, s)
    images = {str(k): v for k, v in (images or {}).items() if isinstance(v, str) and EXACT.search(v) and k != v}
    if images == _pins(directory):
        return False
    before = _pins(directory)
    runtime.atomic(os.path.join(directory, PINS), json.dumps(images))
    try:
        build(a, s)
    except BaseException:                                    # tried again at the next round
        runtime.atomic(os.path.join(directory, PINS), json.dumps(before))
        raise
    return True


def variables(s):
    return [f"ATS_PORT={s['port']}", f"ATS_MEMORY={s['max_memory_mb']}m", f"ATS_CPUS={s['cpu_quota'] / 100:g}"]


def unit(a, s):
    directory, _ = runtime.paths(a, s)
    base = ' '.join(runtime.safe_path(x) if x.startswith('/') else x for x in command(a, s))
    lines = '\n'.join(f'Environment={x}' for x in variables(s))
    return f'''[Unit]
Description={s['name']} [ATS managed Compose]
After=network-online.target docker.service
Requires=docker.service
[Service]
Type=simple
User={a.SERVICE_USER}
Group={a.SERVICE_GROUP}
WorkingDirectory={directory}
{lines}
ExecStart={base} up --no-color --no-build --remove-orphans
ExecStop={base} stop
StandardOutput=append:{directory}/logs/stdout.log
StandardError=append:{directory}/logs/stderr.log
Restart=always
RestartSec=5
TimeoutStartSec=300
TimeoutStopSec=90
KillMode=mixed
NoNewPrivileges=true
[Install]
WantedBy=multi-user.target
'''


def patience(a, name):
    """How many seconds a health check may take: a first start makes a database, and then waits for it. None for any other service."""
    try:
        with open(a._unit_path(name)) as stream:
            return 90 if OURS in stream.read() else None
    except OSError:
        return None


def sync(a, name):
    """Before a start: our file as the settings and variables are now. Nothing for any other service."""
    s = runtime.row(a, name)
    if s['runtime'] == 'compose':
        render(a, s)


def down(a, s):
    """Remove the containers, networks, volume records and images of an app. Its data is in the service's folder, not in the records."""
    made = read(a, s)
    if not shutil.which('docker') or not made:
        return None
    problem = runtime.tolerant(['env', *variables(s)] + command(a, s) + ['down', '--volumes', '--remove-orphans'], 'Removing the containers', 300)
    for image in [p['image'] for p in made['services'].values() if 'build' in p]:
        runtime.tolerant(['docker', 'rmi', image], 'Removing an image', 120)
    return problem


def containers(a, s):
    """What runs, for the Overview: one line per part of the app."""
    made = read(a, s)
    if not made:
        return None
    done = subprocess.run(['env', *variables(s)] + command(a, s) + ['ps', '--all', '--format', 'json'], capture_output=True, text=True, timeout=30)
    rows = []
    for line in done.stdout.splitlines():
        with contextlib.suppress(ValueError):
            value = json.loads(line)
            rows += value if isinstance(value, list) else [value]
    found = {r.get('Service'): r for r in rows if isinstance(r, dict)}
    parts = [{'name': n, 'image': p.get('image'), 'built': 'build' in p, 'state': (found.get(n) or {}).get('State') or 'missing', 'health': (found.get(n) or {}).get('Health') or None,
              'status': (found.get(n) or {}).get('Status') or '', 'web': n == made['x-ats']['web'], 'once': p.get('restart') == 'no'} for n, p in made['services'].items()]
    return {'file': find(runtime.paths(a, s)[0], s.get('compose_file')), 'web': made['x-ats']['web'], 'port': made['x-ats']['port'], 'services': parts, 'volumes': sorted(made.get('volumes') or ()),
            'folders': made['x-ats']['folders'], 'notes': made['x-ats']['notes']}


# ── backups: everything stands still for a moment, and the owners are kept ──
@contextlib.contextmanager
def still(a, s):
    """All containers paused, so that what is copied is one moment, databases included: they see it as a power cut and recover."""
    base, env = command(a, s), dict(os.environ, **dict(x.split('=', 1) for x in variables(s)))
    ask = lambda *words: subprocess.run(base + list(words), capture_output=True, text=True, timeout=120, env=env)
    running = ask('ps', '--status', 'running', '--quiet').stdout.split() if read(a, s) else []
    if running:
        done = ask('pause')
        if done.returncode:
            ask('unpause')
            raise a.ServiceOpError('The containers could not be paused for the copy: ' + (done.stderr or done.stdout).strip()[-300:])
    beside = _jobs(s, 'running')                             # a scheduled job runs in a container of its own, which Compose does not pause
    try:
        if beside:
            subprocess.run(['docker', 'pause', *beside], capture_output=True, timeout=120)
        yield
    finally:
        if beside:
            subprocess.run(['docker', 'unpause', *beside], capture_output=True, timeout=120)
        if running:
            for attempt in range(3):
                if not ask('unpause').returncode or not ask('ps', '--status', 'paused', '--quiet').stdout.split():
                    break


def _jobs(s, state):
    """Containers that `docker compose run` made for this app, which its other commands leave out."""
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        found = subprocess.run(['docker', 'ps', '--quiet', '--no-trunc', '--filter', f"label=com.docker.compose.project={project(s['name'])}", '--filter', 'label=com.docker.compose.oneoff=True',
                                '--filter', f'status={state}'], capture_output=True, text=True, timeout=30).stdout.split()
        return [x for x in found if re.fullmatch(r'[0-9a-f]{64}', x)]
    return []


def wake(a):
    """Once a minute: an ATS that was killed in the middle of a backup left an app paused."""
    for s in a.db.query("SELECT * FROM services WHERE runtime='compose'", fetch_all=True) or []:
        s = dict(s)
        with contextlib.suppress(a.ServiceBusyError, OSError, subprocess.SubprocessError):
            with a.service_lock(s['name']):
                env = dict(os.environ, **dict(x.split('=', 1) for x in variables(s)))
                if read(a, s) and subprocess.run(command(a, s) + ['ps', '--status', 'paused', '--quiet'], capture_output=True, text=True, timeout=30, env=env).stdout.split():
                    subprocess.run(command(a, s) + ['unpause'], capture_output=True, timeout=60, env=env)
                    a.logger.warning(f"[{s['name']}] Its containers were still paused from an interrupted copy. They go on now.")
                beside = _jobs(s, 'paused')
                if beside:
                    subprocess.run(['docker', 'unpause', *beside], capture_output=True, timeout=60)


def archive(a, s, target):
    """Everything in the service's database folder as one tar with owners and rights. Returns its size, or 0 when there is nothing."""
    _, data = runtime.paths(a, s)
    size = count = 0
    for root, _, names in os.walk(data):
        for leaf in names:
            with contextlib.suppress(OSError):
                info = os.lstat(os.path.join(root, leaf))
                size, count = size + info.st_blocks * 512, count + stat.S_ISREG(info.st_mode)
    if not count:
        return 0
    free = a._free_bytes(os.path.dirname(target))
    if free is not None and size * 2 > free:
        raise a.ServiceOpError(f'The data of this app is {size / 1024 ** 3:.1f} GB and only {free / 1024 ** 3:.1f} GB is free. A backup needs twice the size of the data.')
    with still(a, s):
        done = subprocess.run(['tar', '--create', '--file', target, '--directory', data, '--numeric-owner', '--sparse', '--xattrs', '--warning=no-file-ignored', '.'], capture_output=True, text=True)
    if done.returncode > 1:                                # 1: a file changed while it was read, which a stopped app or a log can do
        raise a.ServiceOpError('The data could not be read: ' + done.stderr.strip()[-300:])
    return os.path.getsize(target)


def unpack(stage):
    """A backup made by archive(), in the folder its zip was opened in: put the data there instead. False for any other backup."""
    source = os.path.join(stage, ARCHIVE)
    if not os.path.isfile(source):
        return False
    done = subprocess.run(['tar', '--extract', '--file', source, '--directory', str(stage), '--numeric-owner', '--preserve-permissions', '--same-owner', '--xattrs', '--keep-old-files'],
                          capture_output=True, text=True)
    if done.returncode:
        raise ValueError('The data in this backup could not be unpacked: ' + done.stderr.strip()[-300:])
    os.unlink(source)
    return True


# ── moving: files cross as the service user's, and get their owners back ───
def owners(a, name, after=''):
    """[[path, uid, gid, mode]] of everything in the data folder that is not simply the service user's, a page at a time."""
    import grp
    import pwd
    _, data = runtime.paths(a, runtime.row(a, name))
    plain, out = (pwd.getpwnam(a.SERVICE_USER).pw_uid, grp.getgrnam(a.SERVICE_GROUP).gr_gid), []
    for root, folders, names in os.walk(data):
        for leaf in folders + names:
            path = os.path.join(root, leaf)
            with contextlib.suppress(OSError):
                info = os.lstat(path)
                relative = os.path.relpath(path, data)
                if relative > after and ((info.st_uid, info.st_gid) != plain or info.st_mode & 0o7000):
                    out.append([relative, info.st_uid, info.st_gid, info.st_mode & 0o7777])
    out.sort()
    return {'owners': out[:5000], 'more': len(out) > 5000}


def own(a, name, ask, root=None, area='data'):
    """On the new server, after the last files: `ask('owners', ...)` is the old one's answer."""
    data = root or runtime.paths(a, runtime.row(a, name))[1]
    after = ''
    while True:
        page = ask('owners', name=name, after=after, **({'area': area} if area != 'data' else {}))
        for relative, uid, gid, mode in page['owners']:
            if not isinstance(relative, str) or relative.startswith('/') or '..' in relative.split('/') or not all(isinstance(x, int) and 0 <= x < 2 ** 32 for x in (uid, gid)):
                raise ValueError('Invalid owner')
            path = os.path.join(data, relative)
            if os.path.realpath(os.path.dirname(path)) != os.path.normpath(os.path.join(os.path.realpath(data), os.path.dirname(relative))):
                raise ValueError('Invalid path')
            if os.path.lexists(path):
                os.lchown(path, uid, gid)
                if not os.path.islink(path):
                    os.chmod(path, int(mode) & 0o7777)
        if not page['more']:
            return
        after = page['owners'][-1][0]
