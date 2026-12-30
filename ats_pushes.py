"""Which commit is the newest on the branch a service follows, and does this server have it?

The Monitor receives the pushes and asks this (`push.heads`) to find one that never arrived, for instance because the Monitor was
off. The answer comes from `git ls-remote` with the access an update uses, so it works for every Git host. Nothing changes.
"""
from concurrent.futures import ThreadPoolExecutor
import re

import ats_manage_runtime as runtime
import ats_operations
from ats_cluster import clone_repository

AT_ONCE, TIMEOUT = 5, 20


def heads(a, args):
    names = args.get('names')
    if not isinstance(names, list) or not 1 <= len(names) <= 10 or not all(isinstance(n, str) for n in names):
        raise ValueError('names must list 1 to 10 services')
    ats_operations.init(a)
    services = [s for s in (a.db.query('SELECT * FROM services WHERE name=?', (n,), fetch_one=True) for n in dict.fromkeys(names)) if s]
    with ThreadPoolExecutor(AT_ONCE) as pool:
        return {'services': list(pool.map(lambda s: _head(a, dict(s)), services))}


def _head(a, s):
    branch = s.get('branch') or 'main'
    out = {'name': s['name'], 'branch': branch, 'auto_update': bool(s.get('auto_update', 1)), 'repository': None, 'head': None,
           'deployed': ats_operations.commit(a, s), 'known': False}
    try:
        out['repository'] = clone_repository(s.get('repo_url') or '')
        ref = 'refs/heads/' + branch
        answer = runtime.git_remote(a, ['git', 'ls-remote', '--exit-code', 'origin', ref], runtime.paths(a, s)[0], s.get('repo_url'), timeout=TIMEOUT, stream=False)
        found = [line.split()[0] for line in answer.splitlines() if line.split()[1:] == [ref]]
        out['head'] = found[0] if len(found) == 1 and re.fullmatch('[0-9a-f]{40,64}', found[0]) else None
    except (a.ServiceOpError, ValueError, OSError) as error:
        out['error'] = a.redact_repo_url(str(error)).strip().splitlines()[0][:200] if str(error).strip() else type(error).__name__
        return out
    # Seen before: it was deployed here once (and perhaps rolled back), or its push arrived, whatever came of it.
    with ats_operations.connection(a) as c:
        out['known'] = bool(c.execute('SELECT 1 FROM ops_deployments WHERE name=? AND commit_sha=? LIMIT 1', (s['name'], out['head'])).fetchone()) or \
            bool(a.db.query('SELECT 1 FROM webhook_events WHERE service_name=? AND commit_sha=? LIMIT 1', (s['name'], out['head']), fetch_one=True))
    return out
