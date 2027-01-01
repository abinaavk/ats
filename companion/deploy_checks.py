"""A push goes live only when its checks at GitHub have passed. See docs/deploy-checks.md.

The control service asks here before it hands a push to its server (control/ats_routing.py). The answer comes from GitHub's own API: the
check runs and statuses of exactly that commit. A push without checks goes on at once. What GitHub never starts or never finishes is not
waited for without end: the push is held, an alert says why, and "Deploy anyway" sends it on.

  pass     every check passed                                    the server gets exactly this commit
  none     there is nothing to wait for, and why                 the same
  wait     checks are running, or are about to start
  fail     a check failed                                        held; passes later when the check is run again and passes
  stuck    GitHub did not start or finish them                   held, or sent on when that is what the owner chose ("go")
"""
import base64
import fnmatch
import json
import re
import time
import urllib.parse

import github_api

MODES = ('wait', 'go', 'off')            # wait for the checks; the same, but go on when GitHub cannot run them; do not look at them
KEY = 'push_checks'
SETTLE = 20                              # GitHub needs a moment after a push before its checks show
STARTS = 10 * 60                         # a workflow that runs on this push has started by then
MAYBE = 2 * 60                           # one that may not run on it
LIMIT = 60 * 60                          # how long checks may take
PAUSE, PAUSE_PUBLIC = 15, 120            # seconds between looks; without a GitHub sign-in there are only 60 requests an hour
AGAIN, WATCH = 5 * 60, 24 * 3600         # a held push is looked at again this often, for this long
GOOD = {'success', 'neutral', 'skipped'}
SKIP = re.compile(r'\[(?:skip ci|ci skip|no ci|skip actions|actions skip)\]|^skip-checks:\s*true\s*$', re.I | re.M)
NOT_STARTED = re.compile(r'job was not started|not started because|spending limit|payments have failed|billing', re.I)


def settings(store):
    value = store.kv_get(KEY)
    value = value if isinstance(value, dict) else {}
    return {'mode': value.get('mode') if value.get('mode') in MODES else 'wait', 'own': {k: v for k, v in (value.get('own') or {}).items() if v in MODES}}


def choose(store, mode, repository=None):
    """For every repository, or for one (None: like all the others)."""
    value = settings(store)
    if repository is None:
        if mode not in MODES:
            raise ValueError('Choose wait, go or off')
        value['mode'] = mode
    elif mode is None:
        value['own'].pop(repository.lower(), None)
    elif mode in MODES:
        value['own'][repository.lower()] = mode
    else:
        raise ValueError('Choose wait, go or off')
    store.kv_set(KEY, value)
    return value


def mode_of(store, repository):
    value = settings(store)
    return value['own'].get(repository.lower(), value['mode'])


# ── does a workflow run on this push? ───────────────────────────────────────
def triggers(text, branch):
    """'yes', 'no', or 'maybe' (only when certain files changed, or written in a way this does not read). Reads just the `on:` part of a
    workflow file: a whole YAML reader is not among what the Monitor installs."""
    lines = [line for line in (re.sub(r'(^|\s)#.*$', '', raw).rstrip() for raw in text.splitlines()) if line]
    start = next((i for i, line in enumerate(lines) if re.match(r'''(?:on|"on"|'on'|true)\s*:''', line)), None)
    if start is None:
        return 'maybe'
    plain = lambda s: s.strip().strip('"\'')
    inline = lines[start].split(':', 1)[1].strip()
    if inline:
        if inline.startswith('{'):
            return 'maybe' if 'push' in inline else 'no'
        return 'yes' if 'push' in [plain(x) for x in inline.strip('[]').split(',')] else 'no'
    block = []
    for line in lines[start + 1:]:
        if not line[0].isspace() and not line.startswith('- '):
            break
        block.append(line)
    if not block:
        return 'maybe'
    depth = lambda line: len(line) - len(line.lstrip())
    top = depth(block[0])
    if block[0].lstrip().startswith('- '):
        return 'yes' if 'push' in [plain(line.lstrip()[2:]) for line in block] else 'no'
    at = next((i for i, line in enumerate(block) if depth(line) == top and plain(line.split(':', 1)[0]) == 'push'), None)
    if at is None:
        return 'no'
    if block[at].split(':', 1)[1].strip() not in ('', 'null', '~', '{}'):
        return 'maybe'
    filters, name = {}, None
    for line in block[at + 1:]:
        if depth(line) <= top:
            break
        text = line.strip()
        if text.startswith('- '):
            filters.setdefault(name, []).append(plain(text[2:]))
        else:
            name, _, rest = text.partition(':')
            name = plain(name)
            filters[name] = [plain(x) for x in rest.strip().strip('[]').split(',') if x.strip()]
    fits = lambda patterns: any(fnmatch.fnmatchcase(branch, p.replace('**', '*')) for p in patterns)
    if 'branches' in filters and not fits(filters['branches']) or 'branches-ignore' in filters and fits(filters['branches-ignore']):
        return 'no'
    if 'branches' not in filters and 'branches-ignore' not in filters and ('tags' in filters or 'tags-ignore' in filters):
        return 'no'                                           # only tags
    return 'maybe' if 'paths' in filters or 'paths-ignore' in filters else 'yes'


# ── asking GitHub ───────────────────────────────────────────────────────────
class GitHub:
    """What GitHub knows of one commit, asked with the Monitor's own sign-in, or without one for a public repository."""
    def __init__(self, repository, token=None):
        self.base, self.token = '/repos/' + repository, token

    def get(self, path, **params):
        return github_api._api(self.base + path, self.token, params or None) or {}

    def checks(self, commit):
        """[{name, done, good, conclusion, url, id}] of the check runs (the newest of each name) and the older commit statuses."""
        out = []
        for run in self.get(f'/commits/{commit}/check-runs', per_page=100).get('check_runs') or []:
            out.append({'name': str(run.get('name'))[:80], 'done': run.get('status') == 'completed', 'good': run.get('conclusion') in GOOD, 'conclusion': run.get('conclusion'),
                        'url': _link(run.get('html_url')), 'id': run.get('id')})
        for one in self.get(f'/commits/{commit}/status', per_page=100).get('statuses') or []:
            out.append({'name': str(one.get('context'))[:80], 'done': one.get('state') != 'pending', 'good': one.get('state') == 'success', 'conclusion': one.get('state'),
                        'url': None, 'id': None})
        return out

    def runs(self, commit):
        """The workflow runs of this commit, also those of which no check shows yet."""
        return [{'name': str(r.get('name'))[:80], 'done': r.get('status') == 'completed', 'good': r.get('conclusion') in GOOD, 'conclusion': r.get('conclusion'), 'url': _link(r.get('html_url'))}
                for r in self.get('/actions/runs', head_sha=commit, per_page=100).get('workflow_runs') or []]

    def not_started(self, check):
        """GitHub's own words when it refused to run a job (no minutes left, a payment that failed), else None."""
        if check['id'] is None:
            return None
        for note in self.get(f"/check-runs/{check['id']}/annotations", per_page=20) or []:
            message = str(note.get('message') or '') if isinstance(note, dict) else ''
            if NOT_STARTED.search(message):
                return message.strip().split('. ')[0][:200]
        return None

    def skips(self, commit):
        return bool(SKIP.search(str((self.get('/commits/' + commit).get('commit') or {}).get('message') or '')))

    def expects(self, commit, branch):
        """Whether a workflow of this commit runs on a push to this branch: 'yes', 'maybe' or 'no'."""
        try:
            files = self.get('/contents/.github/workflows', ref=commit)
        except github_api.GithubError as error:
            if error.code == 'notfound':
                return 'no'
            raise
        off = {w.get('path') for w in self.get('/actions/workflows', per_page=100).get('workflows') or [] if str(w.get('state', '')).startswith('disabled')}
        answers = set()
        for file in [f for f in files if isinstance(f, dict) and re.search(r'\.ya?ml$', str(f.get('name')))][:20]:
            if file.get('path') not in off:
                raw = self.get('/contents/' + urllib.parse.quote(file['path']), ref=commit).get('content') or ''
                answers.add(triggers(base64.b64decode(raw).decode('utf-8', 'replace'), branch))
        return 'yes' if 'yes' in answers else 'maybe' if 'maybe' in answers else 'no'


def _link(value):
    return value if isinstance(value, str) and value.startswith('https://github.com/') and len(value) < 400 else None


def _names(items):
    names = list(dict.fromkeys(i['name'] for i in items))
    return ', '.join(names[:3]) + (f' and {len(names) - 3} more' if len(names) > 3 else '')


def judge(hub, branch, commit, age, newer=False, waited=None):
    """(verdict, text, link). `age`: seconds since the push arrived, `waited`: since this began to wait (later, when a check is run again).
    `newer`: a later push to this repository arrived too."""
    found = hub.checks(commit)
    bad = [c for c in found if c['done'] and not c['good']]
    if bad:
        if all(c['conclusion'] == 'cancelled' for c in bad):
            return ('old', 'A newer push replaced it', None) if newer else ('fail', f'The checks were cancelled ({_names(bad)})', bad[0]['url'])
        why = [hub.not_started(c) for c in bad[:3]]
        if all(why):
            return 'stuck', f'GitHub did not run the checks: {why[0]}', bad[0]['url']
        bad = [c for c, w in zip(bad, why + [None] * len(bad)) if not w and c['conclusion'] != 'cancelled'] or bad
        return 'fail', f'The checks failed ({_names(bad)})', bad[0]['url']
    waiting = [c for c in found if not c['done']]
    if not waiting and (found or age >= SETTLE):
        runs = hub.runs(commit)
        waiting = [r for r in runs if not r['done']]
        broken = [r for r in runs if r['done'] and not r['good'] and r['conclusion'] not in ('cancelled', 'stale')]
        if broken and not found:                              # it ended before any job of it began
            first = broken[0]
            return ('fail', f"The checks could not start: {first['name']} has a mistake in its workflow file", first['url']) if first['conclusion'] == 'startup_failure' \
                else ('stuck', f"GitHub did not run the checks ({_names(broken)}: {first['conclusion']})", first['url'])
    if waiting:
        if (age if waited is None else waited) > LIMIT:
            return 'stuck', f'The checks did not finish within an hour ({_names(waiting)})', waiting[0]['url']
        return 'wait', f'Waiting for the checks at GitHub ({_names(waiting)})', waiting[0]['url']
    if found and age >= SETTLE:                               # another workflow may still be about to show
        return 'pass', f'All {len(found)} checks passed' if len(found) > 1 else 'The check passed', None
    if age < SETTLE:
        return 'wait', 'Looking for checks at GitHub', None
    if hub.skips(commit):
        return 'none', 'Its message says that no checks run', None
    expected = hub.expects(commit, branch)
    if expected == 'no':
        return 'none', 'This repository has no checks for pushes', None
    if age < (STARTS if expected == 'yes' else MAYBE):
        return 'wait', 'Waiting for GitHub to start the checks', None
    return ('none', 'GitHub started no checks for this push', None) if expected == 'maybe' else \
        ('stuck', 'GitHub did not start the checks within ten minutes. Its free minutes may be used up, or Actions is turned off for the repository', f'https://github.com{hub.base[6:]}/actions')


# ── for the control service ─────────────────────────────────────────────────
_github = {}                             # repository -> (is it at GitHub, when that was asked): only its server knows the address


def at_github(store, route):
    import push_api
    import git_hosts
    key = route['repository'].lower()
    known = _github.get(key)
    if not known or time.time() - known[1] > 3600:
        try:
            _github[key] = known = git_hosts.parse(push_api.repository_url(store, route))['host'] == 'github.com', time.time()
        except git_hosts.GitError:
            _github[key] = known = False, time.time()
    return known[0]


def ask(store, route, commit, arrived, newer=False, since=None):
    """What to do with one push now: {'do': 'send'|'wait'|'hold'|'drop', 'text', 'url', 'exact', 'pause'}."""
    mode = mode_of(store, route['repository'])
    if mode == 'off':
        return {'do': 'send', 'exact': False, 'text': None}
    if not at_github(store, route):
        return {'do': 'send', 'exact': False, 'text': None}
    token = github_api._load().get('token')
    age, waited = time.time() - arrived, time.time() - (since or arrived)
    pause = PAUSE if token else PAUSE_PUBLIC
    try:
        verdict, text, url = judge(GitHub(route['repository'], token), route['branch'], commit, age, newer, waited)
    except github_api.GithubError as error:
        if error.code in ('notfound', 'not_connected'):       # not ours to see: as before there were checks, and said so
            return {'do': 'send', 'exact': False, 'text': 'Did not wait for checks: ' + ('GitHub is not connected to this Monitor' if not token else 'the connected GitHub account cannot see this repository')}
        if waited <= LIMIT:
            return {'do': 'wait', 'text': f'Waiting: {error}', 'url': None, 'pause': 60}
        verdict, text, url = 'stuck', f'GitHub could not be asked about the checks: {error}', None
    if verdict == 'wait':
        return {'do': 'wait', 'text': text, 'url': url, 'pause': min(pause, SETTLE if age < SETTLE else pause)}
    if verdict == 'old':
        return {'do': 'drop', 'text': text}
    if verdict == 'fail' or verdict == 'stuck' and mode != 'go':
        return {'do': 'hold', 'text': text, 'url': url}
    return {'do': 'send', 'exact': True, 'text': f'{text}. It went live without them, as you chose' if verdict == 'stuck' else None}


def alert(store, route, commit, text, server):
    import ats_notify
    ats_notify.send(ats_notify.load(store), f"{route['service']}: a push is not live", f"{text}. {server} keeps running the version before {commit[:7]}. "
                    'Fix it and push again, run the checks again at GitHub, or press Deploy anyway on the service in the Monitor.', 'warn')


# ── held pushes ─────────────────────────────────────────────────────────────
def rows(store, *states):
    """The newest push of each repository, when it is in one of these states: [{repository, delivery, state, text, url, ...}]."""
    newest = {}
    with store.db() as db:
        found = db.execute("SELECT nonce,created,state,result FROM seen WHERE scope='webhook' AND created>? ORDER BY created,rowid", (time.time() - 7 * 86400,)).fetchall()
    for row in found:
        try:
            data = json.loads(row['result'])
            if row['nonce'] == data['delivery']:
                newest[data['route']['repository'].lower()] = (row, data)
        except (ValueError, TypeError, KeyError):
            continue                                          # finished: only its outcome is kept there
    out = []
    for repository, (row, data) in newest.items():
        checks = data.get('checks') or {}
        if row['state'] in states and checks:
            out.append({'repository': repository, 'delivery': row['nonce'], 'created': row['created'], 'state': row['state'], 'server_id': data['route']['server_id'], 'service': data['route']['service'],
                        'commit': data['payload']['after'], 'text': checks.get('text'), 'url': checks.get('url'), 'looked': checks.get('at') or 0, 'held': row['state'] == 'held'})
    return out


def release(store, repository, who):
    """"Deploy anyway": the push goes to its server without another look at GitHub."""
    row = next((r for r in rows(store, 'held', 'pending') if r['repository'] == repository.lower()), None)
    if not row:
        raise LookupError('No push of this repository is waiting')
    with store.db() as db:
        db.execute('BEGIN IMMEDIATE')
        now = db.execute("SELECT state,result FROM seen WHERE scope='webhook' AND nonce=? AND state IN ('held','pending')", (row['delivery'],)).fetchone()
        if not now:
            raise LookupError('No push of this repository is waiting')
        data = dict(json.loads(now['result']), go=who)
        db.execute("UPDATE seen SET state='pending',result=? WHERE scope='webhook' AND nonce=?", (json.dumps(data), row['delivery']))
    return row


def look_again(store, now=None):
    """A check that was run again and passed: its push goes on by itself. Every few minutes, for a day."""
    now = now or time.time()
    for row in rows(store, 'held'):
        if now - row['created'] > WATCH or now - row['looked'] < AGAIN:
            continue
        with store.db() as db:                                # pending: the worker asks GitHub again, and holds it again when nothing changed
            db.execute('BEGIN IMMEDIATE')
            held = db.execute("SELECT result FROM seen WHERE scope='webhook' AND nonce=? AND state='held'", (row['delivery'],)).fetchone()
            if held:
                data = json.loads(held['result'])
                data['checks'] = dict(data['checks'], since=now)
                db.execute("UPDATE seen SET state='pending',result=? WHERE scope='webhook' AND nonce=?", (json.dumps(data), row['delivery']))


def newer(store, repository, delivery, created):
    """Whether a later push to this repository arrived."""
    with store.db() as db:
        found = db.execute("SELECT result FROM seen WHERE scope='webhook' AND nonce<>? AND created>?", (delivery, created)).fetchall()
    for row in found:
        try:
            data = json.loads(row['result'])
            if data['route']['repository'].lower() == repository.lower() and data['delivery'] != delivery:
                return True
        except (ValueError, TypeError, KeyError):
            continue
    return False


def over(store, repository, delivery, created):
    """A push went on to its server: the ones before it that still wait for checks, or are held, have nothing left to do. Their names."""
    gone = []
    with store.db() as db:
        db.execute('BEGIN IMMEDIATE')
        for row in db.execute("SELECT nonce,result FROM seen WHERE scope='webhook' AND nonce<>? AND created<=? AND state IN ('held','pending')", (delivery, created)).fetchall():
            try:
                data = json.loads(row['result'])
                mine = data['delivery'] != delivery and data.get('checks') and data['route']['repository'].lower() == repository.lower()
            except (ValueError, TypeError, KeyError):
                continue
            if mine:
                db.execute("UPDATE seen SET state='skipped',result='{}' WHERE scope='webhook' AND nonce=?", (row['nonce'],))
                gone.append(row['nonce'])
    return gone
