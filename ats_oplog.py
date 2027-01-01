"""The ATS log: everything ATS does on this server, who asked for it, how it ended and how long it took.

One small database beside ats.db (oplog.sqlite3, readable by root only). Two kinds of entry share it:

  operation   something ATS ran from start to end: an `app.py --api` operation (the Monitor, ats-ai, an API key), a signed
              request from the Monitor, a push from the Git host, a nightly backup. It is written when it starts
              (state "running") and settled when it ends (ok, failed or denied) with its duration.
  event       a step or a change ATS recorded with audit_log(). When it happens inside an operation it carries that
              operation's id, so the two can be read together.

Who asked is an *actor*: {"kind", "name", "via"}. Kinds: person (someone signed in to the Monitor), key (an API key or a
connected app), ai (an AI session on a server), webhook (a Git push), schedule (ATS's own timers), terminal (someone at
this server's command line) and system. The Monitor says who is behind a request with "_actor" beside the operation's
arguments; ats_headless takes it off before the operation sees them. Only root can start `app.py --api`, and an AI
session's request has any "_actor" of its own removed (ats_ai_access), so nobody can write another name here.

Never written: values of environment variables, tokens, passwords, secrets, file contents, SQL or terminal input. Arguments
are kept only for the names in SAFE_ARGS; for everything else only the argument's name is listed.

Adding a feature: nothing to do for an operation that goes through ats_api.run or for a change recorded with audit_log().
For work ATS starts by itself, wrap it: `with ats_oplog.operation(app, 'thing.done', target, actor=ats_oplog.SCHEDULE):`.
If its target is not in args['name'], add the operation to TARGETS. If the page asks for it every few seconds, add it to
READS, so that only reads by an AI session or an API key are kept.

Logging must never break the work it records: every function here swallows its own failures.
"""
import contextlib
import contextvars
import json
import os
import re
import sqlite3
import threading
import time
import uuid

FILE = 'oplog.sqlite3'
KINDS = ('person', 'key', 'ai', 'webhook', 'schedule', 'terminal', 'system')
STATES = ('running', 'ok', 'failed', 'denied', 'event')
DEFAULTS = {'keep_days': 90, 'keep_rows': 100000}
REPEAT_SECONDS = 600                    # the same failing read within ten minutes is counted on one row, not written again
STALE_SECONDS = 6 * 3600                # still "running" after this: the process died without a result
SCHEDULE = {'kind': 'schedule', 'name': 'ATS', 'via': 'schedule'}
WEBHOOK = {'kind': 'webhook', 'name': 'Git push', 'via': 'webhook'}
SYSTEM = {'kind': 'system', 'name': 'ATS', 'via': 'daemon'}

# Operations that only look. The Monitor's pages ask for these all the time.
READS = {'background.list', 'background.preview', 'preview.list', 'preview.plan', 'preview.logs', 'copy.check', 'copy.room.check', 'copy.reach.check', 'copy.status', 'move.check', 'move.room.check', 'move.status', 'move.read', 'services.list', 'services.get', 'services.status_text', 'services.logs', 'services.resources', 'settings.get', 'system.dependencies',
         'docker.info', 'docker.space.get', 'soon.get', 'domains.check', 'ports.suggest', 'webhook.get', 'push.heads', 'repo.inspect', 'backups.list', 'backups.read', 'backups.tests.list', 'operations.get',
         'cloudflare.status', 'cloudflare.config.get', 'cloudflare.config.backups', 'cloudflare.dns.get', 'cloudflare.dns.check', 'tunnels.list',
         'tunnels.get', 'cloudflare.accounts.list', 'cloudflare.accounts.check', 'databases.list', 'databases.backups', 'databases.backup.read',
         'databases.where', 'balance.status', 'balance.check', 'ats.local_state', 'log.list', 'log.settings', 'log.export', 'operations.collect'}
# Somebody looked at the rows of a database: worth knowing, once for each table and ten minutes, whatever they sorted or searched for.
VIEWS = {'tables.list', 'tables.rows'}
VIEWED = ('database', 'service', 'file', 'schema', 'table')
TARGETS = {'domains.check': 'domain', 'databases.host': 'domain', 'databases.where': 'service', 'databases.where.set': 'service', 'tunnels.get': 'id',
           'tunnels.delete': 'id', 'tunnels.rename': 'id', 'tunnels.default': 'id', 'tunnels.action': 'id', 'tunnels.account': 'id',
           'backups.delete': 'filename', 'databases.backup.delete': 'id', 'databases.backup.test': 'id', 'databases.backup.fetch': 'pg', 'alerts.ack': 'id'}
SAFE_ARGS = {'name', 'new_name', 'service', 'domain', 'port', 'branch', 'runtime', 'workers', 'max_memory_mb', 'cpu_quota', 'container_port', 'action',
             'source', 'filename', 'id', 'backup_id', 'deployment_id', 'commit', 'ref', 'delivery', 'gdrive', 'scheduled', 'auto_update', 'rotate_secret', 'tunnel',
             'delete_files', 'delete_backups', 'backup_first', 'restart', 'default', 'kind', 'engine', 'database', 'access', 'variable', 'on',
             'seconds', 'rows', 'targets', 'tool', 'label', 'entrypoint', 'database_mode', 'remove_orphans', 'repo_url', 'before',
             'app_server', 'build_command', 'start_command', 'static_dir', 'job', 'command', 'schedule', 'timezone', 'timeout_minutes', 'catch_up', 'enabled', 'copy', 'pull', 'data', 'days', 'without', 'at', 'into', 'gigabytes'}
_SECRET_NAME = re.compile(r'secret|token|passw|credential|api_?key|private|env|url$|dsn|content', re.I)
_URL_CREDENTIALS = re.compile(r'([A-Za-z][A-Za-z0-9+.-]*://)[^/@\s]+@')
_LONG_TOKEN = re.compile(r'\b(?:gh[pousr]_|github_pat_|atsk_|sk-|xox[abp]-)[A-Za-z0-9_-]{8,}')
_KEY_VALUE = re.compile(r'(?i)\b(password|passwd|secret|token|api[_-]?key)\b(\s*[=:]\s*)(\S+)')

_current = contextvars.ContextVar('ats_operation', default=None)        # {'uid', 'actor'} of the operation being run here
_process = {'actor': None}                                              # who this whole process works for, when nothing narrower is known
_lock = threading.Lock()
_ready = set()


# ── what may be written ─────────────────────────────────────────────────────
def clean(text, limit=500):
    """Free text (an error, a message) without credentials in URLs, known token shapes or password=... pairs."""
    text = re.sub(r'[\x00-\x1f\x7f]+', ' ', str(text if text is not None else ''))
    text = _URL_CREDENTIALS.sub(r'\1***@', text)
    text = _LONG_TOKEN.sub('***', text)
    return _KEY_VALUE.sub(r'\1\2***', text)[:limit]


def summary(args):
    """The arguments worth reading later. A name that could hold a secret, or that is not known to be harmless, keeps its name only."""
    if not isinstance(args, dict):
        return '{}'
    kept, others = {}, []
    for key, value in args.items():
        key = str(key)[:64]
        if key in SAFE_ARGS and (value is None or isinstance(value, (str, int, float, bool))):
            kept[key] = clean(value, 200) if isinstance(value, str) else value
        else:
            others.append(key)
            if key == 'env' and isinstance(value, dict):
                kept['env_names'] = sorted(clean(k, 64) for k in value)[:50]
    if others:
        kept['also'] = sorted(others)[:30]
    return json.dumps(kept, ensure_ascii=False, sort_keys=True)[:4000]


def _metadata(value):
    """audit_log metadata: short scalar facts and lists of them; anything named like a secret is dropped."""
    if not isinstance(value, dict):
        return '{}'
    out = {}
    for key, item in list(value.items())[:30]:
        key = str(key)[:64]
        if _SECRET_NAME.search(key) and key not in ('repo_url', 'new_repo'):
            continue
        if isinstance(item, str):
            out[key] = clean(item, 300)
        elif isinstance(item, (int, float, bool)) or item is None:
            out[key] = item
        elif isinstance(item, (list, tuple)):
            out[key] = [clean(x, 100) for x in list(item)[:20] if isinstance(x, (str, int, float))]
    return json.dumps(out, ensure_ascii=False, sort_keys=True)[:4000]


def actor(value, fallback=None):
    """A well-formed actor from what a caller sent, or the fallback."""
    if not isinstance(value, dict) or value.get('kind') not in KINDS:
        return dict(fallback or default_actor())
    return {'kind': value['kind'], 'name': clean(value.get('name') or value['kind'], 80), 'via': clean(value.get('via') or '', 40)}


def default_actor():
    running = _current.get()
    if running:
        return running['actor']
    if _process['actor']:
        return _process['actor']
    name = os.environ.get('SUDO_USER')
    if not name:
        try:
            import getpass
            name = getpass.getuser()
        except Exception:
            name = 'root'
    return {'kind': 'terminal', 'name': name, 'via': 'command line'}


def set_process_actor(value):
    """Called once by the daemon: what happens in it without a narrower actor is ATS's own doing."""
    _process['actor'] = value


# ── the file ────────────────────────────────────────────────────────────────
def path(a):
    return os.path.join(a.ATS_HOME, FILE)


@contextlib.contextmanager
def connection(a):
    file = path(a)
    if file not in _ready or not os.path.exists(file):
        fd = os.open(file, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        os.chmod(file, 0o600)
    db = sqlite3.connect(file, timeout=10)
    db.row_factory = sqlite3.Row
    try:
        if file not in _ready:
            db.execute('PRAGMA journal_mode=WAL')
            db.executescript('''
              CREATE TABLE IF NOT EXISTS log(id INTEGER PRIMARY KEY, uid TEXT, parent TEXT, at REAL NOT NULL, ms INTEGER,
                op TEXT NOT NULL, target TEXT NOT NULL DEFAULT '', state TEXT NOT NULL, code TEXT, error TEXT,
                actor_kind TEXT NOT NULL, actor TEXT NOT NULL, via TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '{}',
                repeats INTEGER NOT NULL DEFAULT 0, pid INTEGER);
              CREATE UNIQUE INDEX IF NOT EXISTS log_uid ON log(uid) WHERE uid IS NOT NULL;
              CREATE INDEX IF NOT EXISTS log_parent ON log(parent) WHERE parent IS NOT NULL;
              CREATE INDEX IF NOT EXISTS log_at ON log(at);
              CREATE INDEX IF NOT EXISTS log_target ON log(target, at);
              CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
            ''')
            _ready.add(file)
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def _quiet(a, error, what):
    try:
        a.logger.warning('ATS log: %s could not be written (%s)', what, type(error).__name__)
    except Exception:
        pass


# ── writing ─────────────────────────────────────────────────────────────────
def target_of(op, args):
    value = args.get(TARGETS.get(op, 'name')) if isinstance(args, dict) else None
    if value is None and isinstance(args, dict):
        value = args.get('service') or args.get('name') or (args.get('database') if op in VIEWS else None)
    return clean(value, 120) if isinstance(value, (str, int)) and not isinstance(value, bool) else 'SYSTEM'


def begin(a, op, args=None, who=None, target=None, detail=None):
    """Write the start of an operation; returns its handle for finish()."""
    who = actor(who)
    entry = {'uid': uuid.uuid4().hex, 'op': clean(op, 80), 'actor': who, 'started': time.time(), 'clock': time.monotonic(),
             'target': clean(target, 120) if target else target_of(op, args or {}), 'saved': False,
             'detail': detail or summary(args or {}), 'read': op in READS, 'view': op in VIEWS}
    if entry['view']:
        entry['detail'] = json.dumps({k: clean(args[k], 200) for k in VIEWED if (args or {}).get(k)}, ensure_ascii=False, sort_keys=True)
    # A page asks for the reads every few seconds: keep them only when an AI session or an API key does the reading.
    if entry['view'] or entry['read'] and who['kind'] not in ('ai', 'key'):
        return entry
    try:
        with connection(a) as db:
            _insert(db, entry, 'running')
        entry['saved'] = True
    except Exception as error:
        _quiet(a, error, op)
    return entry


def _insert(db, entry, state, ms=None, code=None, error=None):
    who = entry['actor']
    db.execute('INSERT INTO log(uid,parent,at,ms,op,target,state,code,error,actor_kind,actor,via,detail,pid) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
               (entry['uid'], entry.get('parent'), entry['started'], ms, entry['op'], entry['target'], state, code, error, who['kind'], who['name'], who['via'],
                entry['detail'], os.getpid()))


def finish(a, entry, state='ok', code=None, error=None):
    if state == 'ok' and entry['read'] and not entry['saved']:
        return
    ms = int((time.monotonic() - entry['clock']) * 1000)
    error = clean(error) if error else None
    try:
        with connection(a) as db:
            if entry['saved']:
                db.execute('UPDATE log SET state=?,ms=?,code=?,error=? WHERE uid=?', (state, ms, code, error, entry['uid']))
            else:
                # A read that failed for a page: worth one row, however often the page asks again.
                same = db.execute('SELECT id FROM log WHERE op=? AND target=? AND state=? AND error IS ? AND actor=? AND at>? AND (? OR detail=?) ORDER BY id DESC LIMIT 1',
                                  (entry['op'], entry['target'], state, error, entry['actor']['name'], entry['started'] - REPEAT_SECONDS, not entry['view'], entry['detail'])).fetchone()
                if same:
                    db.execute('UPDATE log SET repeats=repeats+1 WHERE id=?', (same['id'],))
                else:
                    _insert(db, entry, state, ms, code, error)
        _prune_sometimes(a)
    except Exception as problem:
        _quiet(a, problem, entry['op'])


@contextlib.contextmanager
def operation(a, op, target=None, args=None, actor=None):       # noqa: A002 (reads well at the call site)
    """Everything inside is this operation: its duration and result are recorded, and audit_log() entries belong to it."""
    entry = begin(a, op, args, actor, target)
    token = _current.set({'uid': entry['uid'], 'actor': entry['actor']})
    try:
        yield entry
    except BaseException as error:
        code = getattr(error, 'code', None)
        finish(a, entry, 'denied' if code == 'denied' else 'failed', code if isinstance(code, str) else type(error).__name__, _reason(a, error))
        raise
    else:
        finish(a, entry, entry.get('state') or 'ok', entry.get('code'), entry.get('error'))
    finally:
        _current.reset(token)


def _reason(a, error):
    text = str(error) or type(error).__name__
    try:
        return a.redact_repo_url(text)
    except Exception:
        return text


def event(a, action, target='SYSTEM', metadata=None, who=None):
    """One recorded step or change (audit_log calls this for every entry it writes)."""
    running = _current.get()
    who = actor(who) if who else default_actor()
    try:
        with connection(a) as db:
            db.execute('INSERT INTO log(parent,at,op,target,state,actor_kind,actor,via,detail,pid) VALUES(?,?,?,?,?,?,?,?,?,?)',
                       (running['uid'] if running else None, time.time(), clean(action, 80), clean(target or 'SYSTEM', 120), 'event',
                        who['kind'], who['name'], who['via'], _metadata(metadata), os.getpid()))
    except Exception as error:
        _quiet(a, error, action)


def denied(a, op, args, who, reason):
    """A request ATS refused before running anything."""
    entry = begin(a, op, args, who)
    entry['read'] = False
    finish(a, entry, 'denied', 'denied', reason)


# ── reading ─────────────────────────────────────────────────────────────────
def _filters(args):
    where, values = [], []
    states = args.get('state')
    if states not in (None, ''):
        states = [states] if isinstance(states, str) else states
        if not isinstance(states, list) or not states or any(s not in STATES for s in states):
            raise ValueError('state must be one of: ' + ', '.join(STATES))
        where.append('state IN (%s)' % ','.join('?' * len(states)))
        values += states
    if args.get('actor_kind'):
        if args['actor_kind'] not in KINDS:
            raise ValueError('actor_kind must be one of: ' + ', '.join(KINDS))
        where.append('actor_kind=?')
        values.append(args['actor_kind'])
    if args.get('targets') is not None:
        names = args['targets']
        if not isinstance(names, list) or len(names) > 500 or not all(isinstance(n, str) for n in names):
            raise ValueError('targets must be a list of up to 500 names')
        if not names:
            where.append('0')
        else:
            where.append('target IN (%s)' % ','.join('?' * len(names)))
            values += names
    for key, column in (('target', 'target'), ('op', 'op')):
        if args.get(key):
            if not isinstance(args[key], str) or len(args[key]) > 120:
                raise ValueError(f'{key} must be text of at most 120 characters')
            where.append(f'{column}=?')
            values.append(args[key])
    for key, compare in (('since', '>='), ('until', '<=')):
        if args.get(key) is not None:
            if isinstance(args[key], bool) or not isinstance(args[key], (int, float)):
                raise ValueError(f'{key} must be a time in seconds')
            where.append(f'at{compare}?')
            values.append(args[key])
    text = args.get('search')
    if text:
        if not isinstance(text, str) or len(text) > 100:
            raise ValueError('search must be text of at most 100 characters')
        for word in text.split()[:6]:
            like = '%' + word.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'
            where.append("(op LIKE ? ESCAPE '\\' OR target LIKE ? ESCAPE '\\' OR actor LIKE ? ESCAPE '\\' OR error LIKE ? ESCAPE '\\' OR detail LIKE ? ESCAPE '\\')")
            values += [like] * 5
    return where, values


def listing(a, args):
    """Newest first. `before` (an id) continues where the last page ended."""
    limit = args.get('limit', 100)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
        raise ValueError('limit must be between 1 and 1000')
    where, values = _filters(args)
    # Steps inside an operation are shown with it, unless the person looks for steps themselves.
    if not args.get('steps') and not args.get('search') and not args.get('op'):
        where.append('parent IS NULL')
    if args.get('before') is not None:
        if isinstance(args['before'], bool) or not isinstance(args['before'], int):
            raise ValueError('before must be an entry id')
        where.append('id<?')
        values.append(args['before'])
    sql = 'SELECT * FROM log' + (' WHERE ' + ' AND '.join(where) if where else '') + ' ORDER BY id DESC LIMIT ?'
    with connection(a) as db:
        _settle(db)
        rows = [dict(r) for r in db.execute(sql, values + [limit + 1])]
        more = len(rows) > limit
        rows = rows[:limit]
        uids = [r['uid'] for r in rows if r['uid']]
        steps = {}
        for i in range(0, len(uids), 500):
            part = uids[i:i + 500]
            for s in db.execute('SELECT parent,at,op,target,detail FROM log WHERE parent IN (%s) ORDER BY id' % ','.join('?' * len(part)), part):
                steps.setdefault(s['parent'], []).append({'at': s['at'], 'op': s['op'], 'target': s['target'], 'detail': _load(s['detail'])})
        total = db.execute('SELECT count(*),min(at) FROM log').fetchone()
    return {'entries': [_public(r, steps.get(r['uid'], [])) for r in rows], 'more': more, 'total': total[0], 'oldest': total[1], 'settings': settings(a)}


def _load(text):
    try:
        value = json.loads(text or '{}')
        return value if isinstance(value, dict) else {}
    except ValueError:
        return {}


def _public(row, steps):
    out = {k: row[k] for k in ('id', 'at', 'ms', 'op', 'target', 'state', 'code', 'error', 'actor_kind', 'actor', 'via', 'repeats')}
    out['detail'] = _load(row['detail'])
    if steps:
        out['steps'] = steps[:50]
    return out


def _alive(pid):
    try:
        os.kill(int(pid), 0)
        return True
    except (OSError, TypeError, ValueError):
        return False


def _settle(db):
    """An operation whose process is gone (a crash, a reboot) did not succeed; say so instead of "running" for ever."""
    now = time.time()
    for row in db.execute("SELECT id,at,pid FROM log WHERE state='running'").fetchall():
        if now - row['at'] > STALE_SECONDS or (now - row['at'] > 5 and not _alive(row['pid'])):
            db.execute("UPDATE log SET state='failed',code='interrupted',error='ATS stopped before this finished' WHERE id=? AND state='running'", (row['id'],))


# ── keeping it small ────────────────────────────────────────────────────────
def settings(a):
    out = dict(DEFAULTS)
    with connection(a) as db:
        for row in db.execute('SELECT key,value FROM settings'):
            if row['key'] in out and str(row['value']).isdigit():
                out[row['key']] = int(row['value'])
    return out


def set_settings(a, args):
    limits = {'keep_days': (1, 3650), 'keep_rows': (1000, 2000000)}
    unknown = set(args) - set(limits)
    if unknown or not args:
        raise ValueError('Give keep_days and/or keep_rows')
    for key, value in args.items():
        low, high = limits[key]
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise ValueError(f'{key} must be between {low} and {high}')
    with connection(a) as db:
        for key, value in args.items():
            db.execute('INSERT INTO settings VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', (key, str(value)))
    prune(a)
    return settings(a)


def prune(a):
    keep = settings(a)
    with connection(a) as db:
        gone = db.execute("DELETE FROM log WHERE at<? AND state!='running'", (time.time() - keep['keep_days'] * 86400,)).rowcount
        gone += db.execute("DELETE FROM log WHERE id<=(SELECT max(id)-? FROM log) AND state!='running'", (keep['keep_rows'],)).rowcount
    return gone


_pruned = {'at': 0.0}


def _prune_sometimes(a):
    now = time.time()
    with _lock:
        if now - _pruned['at'] < 3600:
            return
        _pruned['at'] = now
    prune(a)


def clear(a, args):
    """Remove entries older than `days` (0: all of them). The clean-up itself is an entry, so it cannot be done unseen."""
    days = args.get('days')
    if set(args) - {'days'} or isinstance(days, bool) or not isinstance(days, int) or not 0 <= days <= 3650:
        raise ValueError('days must be a whole number from 0 to 3650')
    running = _current.get()
    with connection(a) as db:
        gone = db.execute("DELETE FROM log WHERE at<=? AND state!='running'", (time.time() - days * 86400,)).rowcount
    event(a, 'LOG_CLEARED', 'SYSTEM', {'older_than_days': days, 'entries': gone})
    return {'removed': gone, 'recorded': bool(running)}


def run(a, op, args):
    """The log.* operations (ats_api)."""
    if op in ('log.list', 'log.export'):
        return listing(a, args)
    if op == 'log.settings':
        return settings(a)
    if op == 'log.settings.set':
        return set_settings(a, args)
    if op == 'log.clear':
        return clear(a, args)
    raise ValueError('Unknown log operation')
