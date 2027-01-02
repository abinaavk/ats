"""Published versions of ATS and of this Monitor: which one is the newest, what changed in it, and which one runs here.

Servers look for themselves (ats_update) and install only what is published. This module is for the page: it reads the list of releases
at GitHub, at most once an hour for everyone together, and keeps it in the registry. Nothing about this Monitor or its servers is sent.
"""
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from flask import Blueprint, jsonify

import cluster_support
import fleet_api

bp = Blueprint('versions', __name__)
API = os.environ.get('ATS_RELEASE_API', 'https://api.github.com/repos/abinaavk')
INSTALLER = os.environ.get('ATS_INSTALLER_URL', 'https://ats.abinaavk.com/install.sh')          # where ATS is published for installing
REPOS = {'ats': 'ats', 'monitor': 'ats-monitor'}
TAG = re.compile(r'v\d{1,4}\.\d{1,4}\.\d{1,4}')
KEY, TTL, RETRY, KEEP = 'releases', 3600, 300, 20
_busy = threading.Lock()


def number(tag):
    return tuple(int(x) for x in tag[1:].split('.')) if isinstance(tag, str) and TAG.fullmatch(tag) else (0, 0, 0)


def lines(notes):
    """The "- " lines of a release's notes as plain text: they are shown, never run or linked."""
    found = []
    for line in str(notes or '').splitlines():
        if re.match(r'\s*[-*] \S', line):
            text = re.sub(r'\[([^\]]*)\]\([^)]*\)', r'\1', line.strip()[2:]).replace('`', '').replace('**', '')
            found.append(text.strip()[:300])
    return found[:20]


def _ask(path):
    request = urllib.request.Request(f'{API}/{path}', headers={'User-Agent': 'ats-monitor', 'Accept': 'application/vnd.github+json'})
    with urllib.request.urlopen(request, timeout=15) as reply:
        return json.loads(reply.read(4_000_000))


def read():
    """{'ats': [...], 'monitor': [...]}, newest first: {'version', 'at', 'changes'}. Drafts and pre-releases are not out."""
    found = {}
    for part, repo in REPOS.items():
        listed = _ask(f'{repo}/releases?per_page=30')
        if not isinstance(listed, list):
            raise ValueError('not a list')
        rows = [{'version': r['tag_name'], 'at': str(r.get('published_at') or '')[:10], 'changes': lines(r.get('body'))}
                for r in listed if isinstance(r, dict) and TAG.fullmatch(str(r.get('tag_name'))) and not r.get('draft') and not r.get('prerelease')]
        found[part] = sorted(rows, key=lambda r: number(r['version']), reverse=True)[:KEEP]
    return found


def _has(version, commit):
    """Whether a commit of this Monitor holds a published version: asked at GitHub, since a container has no git history."""
    try:
        return _ask(f"{REPOS['monitor']}/compare/{version}...{commit}?per_page=1").get('status') in ('ahead', 'identical')
    except (OSError, ValueError, AttributeError):
        return None


def here():
    """What this Monitor runs: {'version', 'short', 'commit', 'docker'}."""
    folder = Path(__file__).resolve().parent
    built = fleet_api.built_version(folder)
    if not built:
        try:
            built = fleet_api.ats('ats_status').repo_info(folder)
        except fleet_api.Unavailable:
            built = {}
        return {'version': built.get('version'), 'short': built.get('short'), 'commit': built.get('commit'), 'docker': False}
    return {'version': built.get('version'), 'short': built.get('short'), 'commit': built.get('commit'), 'docker': True}


def refresh(store):
    """Read the list now. A failure keeps the one there is and is tried again a few minutes later."""
    kept = store.kv_get(KEY, {})
    try:
        value = dict(read(), at=time.time(), error=None)
        mine = here()
        if not mine['version'] and mine['commit'] and value['monitor']:
            value['held'] = {'commit': mine['commit'], 'version': value['monitor'][0]['version'], 'has': _has(value['monitor'][0]['version'], mine['commit'])}
    except urllib.error.HTTPError as error:
        value = dict(kept, error=f'GitHub answered HTTP {error.code}', tried=time.time())
    except (OSError, ValueError, TypeError, KeyError) as error:
        value = dict(kept, error='GitHub did not answer: ' + type(error).__name__, tried=time.time())
    store.kv_set(KEY, value)
    return value


def known(store):
    """The list as last read; an old one is read again in the background, so no page waits for GitHub."""
    value = store.kv_get(KEY, {})
    now = time.time()
    if now - value.get('at', 0) > TTL and now - value.get('tried', 0) > RETRY and _busy.acquire(blocking=False):
        def work():
            try:
                refresh(store)
            finally:
                _busy.release()
        threading.Thread(target=work, daemon=True).start()
    return value


def released(store):
    """Whether ATS has a published version, so the installer can take it."""
    return bool(known(store).get('ats'))


def waiting(mine, value):
    """The version this Monitor should get, or None. None too when it cannot be told."""
    newest = (value.get('monitor') or [{}])[0].get('version')
    if not newest:
        return None
    if mine['version']:
        return newest if number(newest) > number(mine['version']) else None
    held = value.get('held') or {}
    return newest if held.get('commit') == mine['commit'] and held.get('version') == newest and held.get('has') is False else None


@bp.get('/api/versions')
@fleet_api.guarded
def overview():
    store, _ = fleet_api.local()
    value, mine = known(store), here()
    return jsonify(ats=value.get('ats') or [], monitor=value.get('monitor') or [], here=dict(mine, waiting=waiting(mine, value), ahead=bool((value.get('held') or {}).get('has')) and (value['held'].get('commit') == mine['commit'])), checked=value.get('at'), error=value.get('error'),
                   control=cluster_support.CONTROL)


@bp.post('/api/versions/check')
@fleet_api.guarded
def check():
    store, _ = fleet_api.local()
    if time.time() - max(store.kv_get(KEY, {}).get('at', 0), store.kv_get(KEY, {}).get('tried', 0)) < 20:
        return jsonify(ok=True)
    fleet_api.offload(refresh, store)
    return jsonify(ok=True)
