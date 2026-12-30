"""The program that carries out the Monitor's requests on this server (services, Docker, logs, backups).

It comes with ATS, in companion/: a copy of the files of ats-monitor it needs, refreshed with tools/sync_companion.py. A server
therefore needs no Monitor installed beside ATS. A server set up earlier with a separate copy (ATS_MONITOR_ADAPTER names its
remote_host.py) keeps using that one, and the included one takes over if that copy is removed.
"""
import os
from pathlib import Path
import shlex
import sys

HOME = Path(__file__).resolve().parent
INCLUDED = HOME / 'companion' / 'remote_host.py'


def included(adapter):
    """True for ATS's own copy, also when a path saved earlier names the one of another installed version of ATS."""
    if not adapter:
        return False
    folder = Path(adapter).resolve().parent
    return folder.name == 'companion' and (folder / 'SOURCE.json').is_file() and (folder.parent / 'ats_cluster.py').is_file()


def path(chosen=None):
    """The adapter to run: the separate copy this server was set up with while it exists, else the one that comes with ATS."""
    chosen = chosen or os.environ.get('ATS_MONITOR_ADAPTER')
    if chosen and Path(chosen).is_file() and not included(chosen):
        return str(chosen)
    return str(INCLUDED) if INCLUDED.is_file() else None


def separate(chosen=None):
    """The separate copy (its own checkout or release, updated on its own), or None when the included one is used."""
    found = path(chosen)
    return found if found and not included(found) else None


def environment(store, adapter):
    """The environment the adapter runs with. A separate copy has its settings in ATS's service; for the included one whatever is
    not set there gets this installation's own values, and its private files go beside the registry."""
    env = dict(os.environ)
    if not included(adapter):
        return env
    state = Path(store.path).resolve().parent / ('global-' + store.node()['id'])
    env.update(ATS_MONITOR_ADAPTER=str(adapter), ATS_MODULE_DIR=str(HOME))
    env.setdefault('ATS_CLI', shlex.join([sys.executable, str(HOME / 'app.py')]))
    env.setdefault('ATS_CLUSTER_DB', str(Path(store.path).resolve()))
    env.setdefault('ATS_SECURITY_DB', str(state / 'security.sqlite3'))
    env.setdefault('ATS_MONITOR_JOBS_DIR', str(state / 'jobs'))
    for folder in (Path(env['ATS_SECURITY_DB']).parent, Path(env['ATS_MONITOR_JOBS_DIR'])):
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    return env


def problem():
    """Why the included adapter cannot run with this Python, or None. A quick look: "server doctor" runs the full check."""
    import importlib.util
    if path() is None:
        return 'the companion folder is missing from this ATS; update ATS'
    if importlib.util.find_spec('flask') is None:
        return (f'the Python module flask is missing for {sys.executable}. Install it '
                '(Debian and Ubuntu: sudo apt install python3-flask python3-psutil), or this Monitor can see this server but not manage it')
    return None
