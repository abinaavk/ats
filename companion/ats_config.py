"""This server's ATS settings, read from the same file ATS itself uses, so the Monitor never assumes a user, a folder or a disk.

Precedence for each value: the Monitor's own environment variable > ATS's settings file > a value derived from it > a
generic default. The file is found the way ATS finds it: ATS_CONFIG_FILE, else /etc/ats/config-<ATS_INSTANCE>.yml,
else /etc/ats/config.yml. It is a flat "key: value" YAML file; PyYAML is used when installed, and a small reader for that
flat form otherwise (the Global adapter must run with Flask alone).
"""
import os
import re
import time
from pathlib import Path

CONFIG_DIR = '/etc/ats'
_cache = {'at': 0.0, 'path': None, 'mtime': None, 'data': {}}
CACHE_SECONDS = 30


def config_path():
    explicit = os.environ.get('ATS_CONFIG_FILE')
    if explicit:
        return explicit
    instance = re.sub(r'[^A-Za-z0-9_-]', '', os.environ.get('ATS_INSTANCE', ''))
    return os.path.join(CONFIG_DIR, f'config-{instance}.yml' if instance else 'config.yml')


def _parse(text):
    try:
        import yaml
        data = yaml.safe_load(text) or {}
        return data if isinstance(data, dict) else {}
    except ImportError:
        pass
    data = {}
    for line in text.splitlines():
        line = line.split(' #', 1)[0].rstrip()
        if not line or line.lstrip().startswith('#') or line.startswith((' ', '\t')) or ':' not in line:
            continue
        key, value = line.split(':', 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in '\'"':
            value = value[1:-1]
        data[key.strip()] = value
    return data


def settings():
    """ATS's settings file as a dict ({} when it is missing or unreadable). Re-read when the file changes."""
    path = config_path()
    now = time.monotonic()
    try:
        mtime = os.stat(path).st_mtime
    except OSError:
        mtime = None
    if _cache['path'] == path and _cache['mtime'] == mtime and now - _cache['at'] < CACHE_SECONDS:
        return dict(_cache['data'])
    data = {}
    if mtime is not None:
        try:
            data = _parse(Path(path).read_text())
        except (OSError, UnicodeDecodeError, ValueError):
            data = {}
        except Exception:                      # a malformed file must never take the Monitor down
            data = {}
    _cache.update(at=now, path=path, mtime=mtime, data=data)
    return dict(data)


def _get(env, key):
    value = os.environ.get(env) if env else None
    if value:
        return value
    value = settings().get(key)
    return str(value) if value not in (None, '') else None


def service_user():
    return _get('ATS_SERVICE_USER', 'service_user')


def _has_db(folder):
    return bool(folder) and os.path.isfile(os.path.join(folder, 'ats.db'))


def ats_home():
    """Where ATS keeps ats.db and its logs.

    ATS's settings file is private to root (it can hold the Cloudflare token), so a Monitor running as the service user may
    not be able to read it. Then the folder that actually holds ats.db is found instead: this process's own home (or its
    ats/ subfolder), else the single /home/*/(ats/)ats.db on the machine. Nothing is assumed by name."""
    home = _get('ATS_HOME', 'ats_home')
    if home:
        return home
    user = service_user()
    if user:
        return f'/home/{user}/ats'
    candidates = []
    try:
        import pwd
        own = pwd.getpwuid(os.getuid()).pw_dir
        candidates += [os.path.join(own, 'ats'), own]
    except (ImportError, KeyError):
        pass
    found = [c for c in candidates if _has_db(c)]
    if found:
        return found[0]
    import glob
    shared = sorted({os.path.dirname(p) for p in glob.glob('/home/*/ats/ats.db') + glob.glob('/home/*/ats.db')})
    return shared[0] if len(shared) == 1 else None


def storage_root():
    """Where services are deployed (<root>/api/<name>) and backups are kept (<root>/backups)."""
    return _get('ATS_DEFAULT_STORAGE', 'default_storage') or '/opt'


def backup_dir():
    return os.environ.get('BACKUP_DIR') or os.path.join(storage_root(), 'backups')


def tunnels():
    """This server's Cloudflare tunnels as ATS lists them, [{'name', 'service'}]: every one it made or adopted (ats_tunnels.py), else
    the one its settings name. [] when it has none, None when ATS's settings are private to root and this process is not."""
    try:
        with open(config_path()):
            pass
    except FileNotFoundError:
        return []
    except OSError:
        return None
    cfg = settings()
    unit = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}')
    if isinstance(cfg.get('tunnels'), list):
        found = [t for t in cfg['tunnels'] if isinstance(t, dict)]
        return [{'name': str(t.get('name') or t['service'])[:64], 'service': t['service']} for t in found if isinstance(t.get('service'), str) and unit.fullmatch(t['service'])]
    if not os.path.exists(str(cfg.get('cloudflare_config') or '/etc/cloudflared/config.yml')):
        return []
    service = str(cfg.get('cloudflared_service') or 'cloudflared')
    return [{'name': 'default', 'service': service}] if unit.fullmatch(service) else []


_name = {'at': -1e9, 'value': None}


def server_name():
    """The name to show for this server: its ATS cluster name when it has one, else the machine's hostname.
    Cached for a minute: it is shown on every page (the sign-in page too), and opening the registry is not free."""
    now = time.monotonic()
    if _name['value'] is not None and now - _name['at'] < 60:
        return _name['value']
    _name.update(at=now, value=_server_name())
    return _name['value']


def _server_name():
    try:
        # Through registry(): a single-server Monitor must not create /etc/ats/cluster.sqlite3 just to show a name.
        from cluster_support import configured_node
        node = configured_node()
        if node and node.get('name'):
            return str(node['name'])
    except Exception:
        pass
    import socket
    return socket.gethostname().split('.')[0] or 'this server'
