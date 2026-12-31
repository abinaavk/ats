"""Load the server registry and signed transport.

Two modes:
  * control mode (MONITOR_CONTROL_DB is set): the Monitor is the control plane and owns its registry. The transport and
    the fleet watcher come from this repository's control/ folder, so no ATS checkout is needed on the Monitor's machine.
    Every ATS, including one on the same machine, is a paired server (global-only).
  * legacy mode: the registry belongs to the primary Local ATS and its transport is imported from the ATS checkout.
    This is also the mode of the private host adapter (remote_host.py) that ATS runs on every server.
Deployment logic lives exclusively in ATS either way.
"""
import os
from pathlib import Path
import shlex
import sys

CONTROL = bool(os.environ.get('MONITOR_CONTROL_DB'))
CONTROL_DIR = Path(__file__).resolve().parent / 'control'


def _transport_dir():
    # An explicit installation must never silently load another checkout.
    if 'ATS_MODULE_DIR' in os.environ:
        return Path(os.environ['ATS_MODULE_DIR'])
    if os.environ.get('ATS_CLI'):
        try:
            argv = shlex.split(os.environ['ATS_CLI'])
        except ValueError as exc:
            raise RuntimeError('ATS_CLI is malformed; set ATS_MODULE_DIR to the ATS checkout') from exc
        for arg in argv:
            script = Path(arg)
            if script.is_absolute() and script.suffix == '.py':
                return script.resolve().parent
        raise RuntimeError('Set ATS_MODULE_DIR to the ATS checkout when ATS_CLI uses a wrapper or module')
    sibling = Path(__file__).resolve().parent.parent / 'ats'
    if (sibling / 'ats_cluster.py').is_file():
        return sibling
    # ATS's own settings say where it lives: its home folder is normally the checkout too.
    import ats_config
    for candidate in filter(None, [ats_config.ats_home(), ats_config.service_user() and f'/home/{ats_config.service_user()}/ats']):
        if (Path(candidate) / 'ats_cluster.py').is_file():
            return Path(candidate)
    return Path(ats_config.ats_home() or '/nonexistent-ats')


if CONTROL:
    os.environ['ATS_CLUSTER_DB'] = os.environ['MONITOR_CONTROL_DB']
    _transport = CONTROL_DIR
else:
    _transport = _transport_dir()
if not (_transport / 'ats_cluster.py').is_file():
    raise ModuleNotFoundError(
        'ATS multi-server transport is missing. Install/update ATS and '
        'set ATS_MODULE_DIR in the Monitor service environment to the absolute '
        'directory containing ats_cluster.py (for example /ats). '
        'This module is supplied by ATS, not a PyPI requirement.'
    )
# Keep Monitor's own app.py ahead of ATS's identically named entry point.
if CONTROL:
    sys.path.insert(0, str(_transport))    # control/ has no app.py, and must win over any ATS checkout on the path
else:
    sys.path.append(str(_transport))
from ats_cluster import Store, MAX_BODY
from ats_cluster import remote as _remote


def remote(server, payload, *, collect=None, **options):
    """ATS's signed request to a paired server, with who is behind it: that server's own log names them (ats_oplog.py there; an
    older ATS leaves the extra field alone)."""
    import access
    if collect is not None and CONTROL:
        options['collect'] = collect
    return _remote(server, payload if 'actor' in payload else dict(payload, actor=access.actor()), **options)


try:
    from ats_cluster import github_repository
except ImportError:  # An older ATS: the same rule ATS uses for mappings.
    import re as _re

    def github_repository(url):
        match = _re.fullmatch(r'(?:https?://(?:[^/@\s]+@)?github\.com/|git@github\.com:|ssh://git@github\.com/)([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?',
                              (url or '').strip(), _re.I)
        if not match:
            raise ValueError('not a github.com URL')
        return match.group(1)


def clone_repository(url):
    """owner/repository from a clone URL on any Git host (GitHub, Forgejo, Gitea), as the host names it in a push."""
    import re
    text = (url or '').strip()
    match = re.fullmatch(r'(?:https?://|ssh://)[^/\s]+/(?P<path>\S+)|[^@/\s]+@[^:/\s]+:(?P<scp>\S+)', text)
    parts = [x for x in re.sub(r'(?:\.git)?/*$', '', (match['path'] or match['scp']) if match else '', flags=re.I).split('/') if x]
    if len(parts) < 2 or not all(re.fullmatch(r'[A-Za-z0-9_.-]{1,100}', x) for x in parts[-2:]):
        raise ValueError('The repository URL does not name an owner and a repository')
    return '/'.join(parts[-2:])


try:
    from ats_cluster import RateLimited
except ImportError:  # An older ATS
    class RateLimited(ValueError):
        pass
try:
    from ats_cluster import TransportError
except ImportError:  # An older ATS: failures fall back to generic wording.
    class TransportError(Exception):
        code = 'transport'


def is_control(node):
    """True for the registry that manages servers: the Monitor's own (control mode) or the old primary Local's."""
    return bool(node) and node.get('role') in ('monitor', 'local')


def registry(store_factory=Store):
    """Opening a legacy Monitor must not create or require a new /etc database. In control mode the Monitor's own
    registry is created on first use."""
    path = os.environ.get('ATS_CLUSTER_DB', '/etc/ats/cluster.sqlite3')
    if CONTROL:
        return store_factory(path)
    try:
        os.stat(path)
    except FileNotFoundError:
        return None
    return store_factory(path)


def configured_node():
    store = registry()
    return store.node() if store else None


NO_SHELL_HERE = 'This Monitor opens no shell on itself. Choose one of your servers'


def own_machine(node, wanted):
    """True when a terminal was asked for on the machine the Monitor itself runs on, in control mode. Every server is a paired
    one there, and a shell beside the Monitor would open next to the registry that holds every server's key."""
    return CONTROL and (not wanted or bool(node) and wanted == node['id'])
