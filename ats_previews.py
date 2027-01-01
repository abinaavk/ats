"""Test copies: a branch or a pull request of a site, running at an address of its own before it goes live. See docs/test-copies.md.

A test copy is an ordinary service, so building, starting, logs and limits are the same code. What makes it one is its record here. It has
data of its own (a copy of the live data, or none), never a way to the live site's: variables that lead to a live database are left out or
point at the copy, and its unit cannot open the live site's folders. It runs no jobs, makes no backups and raises no alerts. It follows its
branch, and is deleted when its time is up, with its service or by hand.
"""
import asyncio
import contextlib
import json
import os
import re
import secrets
import shutil
import sqlite3
import tempfile
import time
from urllib.parse import urlsplit

import ats_apps
import ats_gate
import ats_manage_runtime as runtime

OPS = {'preview.list', 'preview.plan', 'preview.create', 'preview.update', 'preview.extend', 'preview.delete', 'preview.logs'}
DAYS, MOST_DAYS, MOST = 7, 30, 5
FOLLOW = 120                        # seconds between looks at a branch
DROP_IN = 'ats-test-copy.conf'
SNAPSHOT = '.ats-copy-'             # a folder beside the backups, for the minutes a copy is made
HUNG = 7200                         # seconds after which a copy that is still being made never will be
DATABASE_URL = re.compile(r'(?i)^["\']?(postgres(ql)?|cockroachdb|mysql|mariadb|mongodb|rediss?|valkeys?|amqps?|mssql|sqlserver|oracle|clickhouse|libsql|couchdb|elasticsearch|cassandra|nats|kafka)(\+[\w+]+)?://')
DATABASE_NAME = re.compile(r'(?i)(^|_)(PG(HOST|HOSTADDR|PORT|USER|PASSWORD|DATABASE|SERVICE)|(DB|DATABASE|SQL|MYSQL|MARIADB|POSTGRES|POSTGRESQL|PG|MONGO|MONGODB|REDIS|RABBITMQ|MSSQL|TURSO|SUPABASE)_?'
                           r'(URL|URI|DSN|HOST|HOSTNAME|SERVER|ADDR|ADDRESS|PORT|NAME|USER|USERNAME|PASS|PASSWORD|PWD|AUTH_TOKEN|CONNECTION|CONNECTION_STRING|SERVICE_ROLE_KEY))$')


# ── records ────────────────────────────────────────────────────────────────
@contextlib.contextmanager
def _db(a):
    with contextlib.closing(sqlite3.connect(a.DB_FILE, timeout=30)) as c, c:
        c.row_factory = sqlite3.Row
        c.execute('''CREATE TABLE IF NOT EXISTS previews (name TEXT PRIMARY KEY, parent TEXT NOT NULL, ref TEXT NOT NULL, pull INTEGER, data TEXT NOT NULL, state TEXT NOT NULL, created REAL NOT NULL,
                     expires REAL NOT NULL, head TEXT, checked REAL NOT NULL DEFAULT 0, problem TEXT, databases TEXT NOT NULL DEFAULT '[]', left_out TEXT NOT NULL DEFAULT '[]')''')
        yield c


def copies(a, parent=None):
    """{name: record} of every test copy on this server, or of one service."""
    with _db(a) as c:
        return {r['name']: dict(r) for r in c.execute('SELECT * FROM previews' + (' WHERE parent=?' if parent else '') + ' ORDER BY created', (parent,) if parent else ())}


def find(a, name):
    """The record of a test copy, or None for any other service."""
    return copies(a).get(name)


def _set(a, name, **values):
    with _db(a) as c:
        c.execute('UPDATE previews SET ' + ','.join(k + '=?' for k in values) + ' WHERE name=?', (*values.values(), name))


def refuse(a, name, what):
    if find(a, name):
        raise a.ServiceOpError(f'{name} is a test copy. {what}', 'unsupported')


# ── what it would be ───────────────────────────────────────────────────────
def _reference(a, args):
    """(ref for git, pull request number or None) of what is to be tried."""
    pull, branch = args.get('pull'), args.get('branch')
    if (pull is None) == (branch is None):
        raise ValueError('Give a branch or the number of a pull request')
    if pull is not None:
        if isinstance(pull, bool) or not isinstance(pull, int) or not 1 <= pull < 10 ** 7:
            raise ValueError('pull must be the number of a pull request')
        return f'pull/{pull}/head', pull
    return a.validate_branch(branch), None


def _zone(a, domain):
    """The domain a new address goes directly under: Cloudflare's ordinary certificate covers one level."""
    import ats_api
    saved = [d for d in ats_api.settings(a)['domains'] if domain == d or domain.endswith('.' + d)]
    return max(saved, key=len) if saved else domain.split('.', 1)[1] if domain.count('.') >= 2 else domain


def _variables(a, s, new=None):
    """(variables of a copy, [{name, action, why}]). action: same, changed (led to the live site, now to the copy) or left (leads to live data)."""
    import ats_api
    import ats_compose
    import ats_databases
    env, out, said = ats_api.read_env(a, s), {}, []
    linked = {n for x in ats_databases.links_of(a, s['name']) for n in ats_databases._env_names(x)}
    parts = set((ats_compose.read(a, s) or {}).get('services') or ()) if s['runtime'] == 'compose' else set()
    swaps = list(zip(runtime.paths(a, s), runtime.paths(a, new) if new else (None, None))) + [(s['domain'], new and new['domain'])]
    for key, value in env.items():
        action, why = 'same', ''
        if key in linked:
            action, why = 'changed', 'leads to a database of its own'
        else:
            for live, own in swaps:
                changed = re.sub(r'(?<![\w.-])' + re.escape(live) + r'(?![\w-]|\.\w)', lambda _: own or '', value)
                if changed != value:
                    value, action, why = changed, 'changed', 'led to the live site, now to the copy'
            if action == 'same' and DATABASE_URL.match(value):
                try:
                    host = urlsplit(value.strip('"\'')).hostname
                except ValueError:
                    host = None
                if host not in parts:
                    action, why = 'left', "leads to a database the live site uses"
            elif action == 'same' and not parts and DATABASE_NAME.search(key):
                action, why = 'left', 'looks like access to a database the live site uses'
        said.append({'name': key, 'action': action, 'why': why})
        if action != 'left' and key not in linked:
            out[key] = value
    return out, said


def _data(a, s):
    """(bytes of data a copy would get, [managed databases], sentence for what cannot be copied or None)"""
    import ats_databases
    import ats_datamap
    _, folder = runtime.paths(a, s)
    size = 0
    for root, _, names in os.walk(folder):
        for leaf in names:
            with contextlib.suppress(OSError):
                size += os.lstat(os.path.join(root, leaf)).st_size
    directory, files = ats_datamap.code_files(a, s)
    for leaf in files:
        with contextlib.suppress(OSError):
            size += os.path.getsize(os.path.join(directory, leaf))
    linked = ats_databases.links_of(a, s['name'])
    for x in linked:
        d = ats_databases.find(a, x['database_id'])
        with ats_databases.at(a, d):
            size += ats_databases.size_of(a, d) or 0
    if s['name'] not in ats_datamap.records(a):
        ats_datamap.sync(a, [s['name']])
    found = ats_datamap.records(a).get(s['name']) or {}
    elsewhere = None
    if found.get('kind') in ('server', 'external') or (s.get('database_mode') or 'local') == 'remote':
        elsewhere = 'The live site keeps its data in a database that ATS does not manage, so that cannot be copied. Give the test copy a database of its own in the variables below, or it starts without one.'
    return size, linked, elsewhere


def plan(a, args):
    """What a test copy of this service would be like, without making one."""
    s = runtime.row(a, args.get('name', ''))
    refuse(a, s['name'], 'Make another one from the live service.')
    size, linked, elsewhere = _data(a, s)
    _, said = _variables(a, s)
    import ats_background
    jobs = [j['name'] for j in ats_background.jobs(a, s['name'])]
    problems, notes = [], [elsewhere] if elsewhere else []
    import ats_store
    app = ats_store.about(s)
    if app:
        problems.append(f"{app['name']} comes from the app store, so there is no branch of it to try.")
    elsewhere_now = _asleep(a, s['name'])
    if elsewhere_now:
        problems.append(elsewhere_now)
    if len(copies(a, s['name'])) >= MOST:
        problems.append(f"{s['name']} has {MOST} test copies, which is the most. Delete one first.")
    if s['runtime'] in ats_apps.CONTAINERS and any(True for _ in linked) and not _web_address(a):
        problems.append('Its database has no web address, and a container cannot reach a database on this server without one. Set the address on the Databases page first.')
    if jobs:
        notes.append(f"Its jobs ({', '.join(jobs[:5])}{' and more' if len(jobs) > 5 else ''}) do not run in a test copy.")
    if s['runtime'] == 'compose':
        notes.append('All of its containers run in the copy too, workers included.')
    if s['runtime'] == 'compose' and size:
        notes.append('The live app pauses for some seconds while its data is copied.')
    branches = []
    with contextlib.suppress(a.ServiceOpError, OSError):
        answer = runtime.git_remote(a, ['git', 'ls-remote', '--heads', 'origin'], runtime.paths(a, s)[0], s.get('repo_url'), timeout=30, stream=False)
        branches = [line.split('\trefs/heads/', 1)[1] for line in answer.splitlines() if '\trefs/heads/' in line]
        branches = sorted((b for b in branches if b != (s.get('branch') or 'main')), key=str.lower)[:200]
    return {'name': s['name'], 'branch': s.get('branch') or 'main', 'branches': branches, 'zone': _zone(a, s['domain']), 'variables': said, 'size': size, 'databases': [x['database'] for x in linked],
            'problems': problems, 'notes': notes, 'days': DAYS, 'most_days': MOST_DAYS, 'runtime': s['runtime']}


def _asleep(a, name):
    """Why a site that runs on another server cannot be tried here, or None."""
    import ats_move
    rec = ats_move.asleep(a, name)
    return ats_move.why(rec, name) if rec else None


def _web_address(a):
    import ats_databases
    return ats_databases.engine(a).get('host')


# ── making one ─────────────────────────────────────────────────────────────
class Hook:
    """What deploy() does differently for a test copy."""
    def __init__(self, a, live, ref, archive):
        self.a, self.live, self.ref, self.archive = a, live, ref, archive

    def checkout(self, s, directory):
        runtime.git_remote(self.a, ['git', 'fetch', 'origin', self.ref], directory, s['repo_url'])
        runtime.user(self.a, ['git', 'checkout', '-B', self.ref, 'FETCH_HEAD'], directory)

    def fill(self, s, directory):
        if self.archive:
            import ats_api
            runtime.step(self.a, 'restore', lambda: ats_api.restore_archive(self.a, s, self.archive, os.path.basename(self.archive)))
        fence(self.a, s['name'], self.live)


def fence(a, name, live):
    """The copy's own program cannot open the live site's code and data, whatever it was told to use."""
    folder = a._unit_path(name) + '.d'
    os.makedirs(folder, mode=0o755, exist_ok=True)
    runtime.atomic(os.path.join(folder, DROP_IN), '# A test copy never reaches the live site. Written by ATS.\n[Service]\n' + ''.join(f'InaccessiblePaths=-{runtime.safe_path(p)}\n' for p in runtime.paths(a, live)), 0o644)


def _snapshot(a, s):
    """A backup of the live data, made the way backups are, for the copy alone."""
    with a.service_lock(s['name']):
        path = a.create_local_backup(s, retain_legacy=False)
    if not path:
        raise a.ServiceOpError('The live data could not be copied. Make a backup by hand to see why.')
    folder = tempfile.mkdtemp(prefix=SNAPSHOT, dir=a.BACKUP_DIR)                 # out of the list at once: it is no backup of the site, and nobody is to test or upload it
    own = os.path.join(folder, os.path.basename(path))
    os.rename(path, own)
    runtime.sql(a, 'DELETE FROM backups WHERE local_path=?', (path,))
    return own


def _old_snapshots(a):
    """Left by a server that lost its power while a copy was made."""
    with contextlib.suppress(OSError):
        for leaf in os.listdir(a.BACKUP_DIR):
            path = os.path.join(a.BACKUP_DIR, leaf)
            if leaf.startswith(SNAPSHOT) and time.time() - os.lstat(path).st_mtime > HUNG:
                shutil.rmtree(path, ignore_errors=True)


def _databases(a, s, name, data, linked):
    """A database of its own for each the live site is linked to: (variables, as soon as each is made its id is in the record)."""
    import ats_databases as db
    env, web = {}, s['runtime'] in ats_apps.CONTAINERS
    for x in linked:
        live = db.find(a, x['database_id'])
        own = f"{live['name'][:28]}-test-{secrets.token_hex(2)}"
        row = None
        try:
            with db._lock(a):
                if data == 'copy':
                    with db.at(a, live):
                        row = runtime.step(a, 'backup', lambda: db.dump(a, live, 'test copy'))
                    made = db.revive(a, {'name': own, 'backup_id': row['id']})['id']
                else:
                    made = db._create(a, own)[0]['id']
                with _db(a) as c:
                    held = json.loads(c.execute('SELECT databases FROM previews WHERE name=?', (name,)).fetchone()[0])
                    c.execute('UPDATE previews SET databases=? WHERE name=?', (json.dumps(held + [made]), name))
                if web:
                    db.set_public(a, {'name': own, 'on': True})
                _, values = db.grant(a, db.find(a, made), name, x['access'], x['variable'], web)
                env.update(values)
                db.write_state(a)
                db._write_unit(a, db.POSTGRES, db._postgres_unit(a, db.engine(a)))
        finally:
            if row:
                db._remove_backup(a, row)
    return env


def create(a, args):
    allowed = {'name', 'branch', 'pull', 'data', 'days', 'env', 'without'}
    if set(args) - allowed:
        raise ValueError('Unknown field')
    s = dict(runtime.row(a, args.get('name', '')))
    found = plan(a, {'name': s['name']})
    if found['problems']:
        raise a.ServiceOpError(' '.join(found['problems']), 'conflict')
    ref, pull = _reference(a, args)
    data, days = args.get('data', 'copy'), _days(args.get('days', DAYS))
    if data not in ('copy', 'empty'):
        raise ValueError('data must be copy (of the live data) or empty')
    own, without = args.get('env') or {}, args.get('without') or []
    runtime.environment(own)
    if not isinstance(without, list) or not all(isinstance(x, str) for x in without):
        raise ValueError('without must list names of variables')
    if _newest(a, {'ref': ref, 'pull': pull}, s) is None:
        raise a.ServiceOpError(f'The repository has no pull request {pull}' if pull else f'The repository has no branch named {ref}', 'notfound')
    size, linked, _ = _data(a, s)
    free = a._free_bytes(os.path.dirname(runtime.paths(a, s)[1]))
    if data == 'copy' and free is not None and size * 3 > free:
        raise a.ServiceOpError(f'The live data is {size / 1024 ** 3:.1f} GB and only {free / 1024 ** 3:.1f} GB is free. A copy needs about three times its size while it is made. Start with empty data instead.', 'conflict')
    slug = f'pr{pull}' if pull else re.sub(r'[^a-z0-9]+', '-', ref.lower()).strip('-')[:16].strip('-') or 'branch'
    label = f"{re.sub('[^a-z0-9]+', '-', s['name'].lower()).strip('-')[:24].strip('-') or 'site'}-test-{slug}-{secrets.token_hex(2)}"
    import ats_api
    import ats_balance
    import ats_datamap
    new = {'name': label, 'storage_path': s['storage_path'], 'domain': f"{label}.{_zone(a, s['domain'])}"}
    env, said = _variables(a, s, new)
    env = {k: v for k, v in env.items() if k not in without}
    left = sorted(x['name'] for x in said if (x['action'] == 'left' or x['name'] in without) and x['name'] not in own)
    shared = {t['id'] for t in ats_balance.shared(a).values()}
    wanted = {k: s.get(k) for k in ('runtime', 'workers', 'max_memory_mb', 'cpu_quota', 'container_port', 'entrypoint') + ats_apps.CARRIED if s.get(k) is not None}
    if ats_gate.known(s):
        wanted['private'] = s['private']                      # the copy of a private site is private, for the same people
    wanted.update(name=label, domain=new['domain'], repo_url=s['repo_url'], branch=ref, auto_update=False, database_mode=s.get('database_mode') or 'local', storage_root=runtime.base(s))
    if s.get('tunnel') and s['tunnel'] not in shared:
        wanted['tunnel'] = s['tunnel']
    now, archive = time.time(), None
    with _db(a) as c:
        c.execute('INSERT INTO previews(name,parent,ref,pull,data,state,created,expires,left_out) VALUES (?,?,?,?,?,?,?,?,?)', (label, s['name'], ref, pull, data, 'making', now, now + days * 86400, json.dumps(left)))
    try:
        if data == 'copy' and ats_datamap.has_own_data(a, s):
            runtime.log(a, 'Copying the live data...')
            archive = runtime.step(a, 'backup', lambda: _snapshot(a, s))
        if linked:
            runtime.log(a, 'Making a database of its own...' if data == 'empty' else 'Copying the database...')
            env.update(_databases(a, s, label, data, linked))
        made = runtime.deploy(a, dict(wanted, env=dict(env, **own)), preview=Hook(a, s, ref, archive))
        import ats_operations
        _set(a, label, state='ready', head=ats_operations.commit(a, runtime.row(a, label)), checked=time.time())
    except BaseException:
        cleared(a, label)
        raise
    finally:
        if archive:
            shutil.rmtree(os.path.dirname(archive), ignore_errors=True)
    a.audit_log('TEST_COPY_MADE', label, {'of': s['name'], 'ref': ref, 'data': data})
    return {'name': label, 'of': s['name'], 'url': made['url'], 'expires': now + days * 86400, 'left_out': left}


def _days(value):
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= MOST_DAYS:
        raise ValueError(f'days must be between 1 and {MOST_DAYS}')
    return value


# ── looking after them ─────────────────────────────────────────────────────
def _mine(a, args):
    """The record of one copy, which must belong to the service the request names: who may manage that one may manage its copies."""
    rec = find(a, args.get('copy'))
    if not rec or rec['parent'] != args.get('name'):
        raise a.ServiceOpError('There is no such test copy', 'notfound')
    return rec


def listing(a, args):
    s = runtime.row(a, args.get('name', ''))
    import ats_operations
    out = []
    for name, rec in copies(a, s['name']).items():
        row = a.db.query('SELECT * FROM services WHERE name=?', (name,), fetch_one=True)
        item = {k: rec[k] for k in ('name', 'ref', 'pull', 'data', 'state', 'created', 'expires', 'problem')}
        item.update(left_out=json.loads(rec['left_out']), url='https://' + row['domain'] if row else None, running=bool(row and a.check_systemd_active(name)), commit=None, subject=None)
        if row:
            directory, _ = runtime.paths(a, dict(row))
            with contextlib.suppress(Exception):
                item['commit'], _, item['subject'] = runtime.user(a, ['git', 'log', '-1', '--format=%h %s'], directory, timeout=10).partition(' ')
        out.append(item)
    with contextlib.suppress(Exception):
        ats_operations.init(a)
    return {'name': s['name'], 'copies': out, 'most': MOST, 'copy_of': (find(a, s['name']) or {}).get('parent')}


def update(a, args):
    """The newest version of its branch, also when that was rewritten."""
    rec = _mine(a, args)
    if rec['state'] != 'ready':
        raise a.ServiceOpError('This test copy is still being made', 'conflict')
    return dict(_follow(a, rec), name=rec['name'])


def _follow(a, rec):
    import ats_operations
    s = dict(runtime.row(a, rec['name']))
    wanted = _newest(a, rec, s)
    try:
        done = runtime.update(a, rec['name'], s, getattr(a, 'api_log', None))
    except a.ServiceBusyError:
        raise
    except Exception as error:
        _set(a, rec['name'], head=wanted, problem=a.redact_repo_url(str(error))[:1000], checked=time.time())
        raise
    _set(a, rec['name'], head=ats_operations.commit(a, s), problem=None, checked=time.time())
    return done


def _newest(a, rec, s):
    """The commit its branch or pull request is at now. None when that is gone."""
    full = 'refs/' + ('' if rec['pull'] else 'heads/') + rec['ref']
    answer = runtime.git_remote(a, ['git', 'ls-remote', 'origin', full], runtime.paths(a, s)[0], s.get('repo_url'), timeout=30, stream=False)
    return next((line.split()[0] for line in answer.splitlines() if line.split()[1:] == [full] and re.fullmatch('[0-9a-f]{40,64}', line.split()[0])), None)


def extend(a, args):
    rec, days = _mine(a, args), _days(args.get('days', DAYS))
    _set(a, rec['name'], expires=time.time() + days * 86400)
    a.audit_log('TEST_COPY_KEPT', rec['name'], {'days': days})
    return {'name': rec['name'], 'expires': find(a, rec['name'])['expires']}


def delete(a, args):
    rec = _mine(a, args)
    return dict(remove(a, rec['name']), name=rec['name'])


def remove(a, name):
    """A copy with everything it has. Nothing of the live site is touched."""
    done = {'deleted': True, 'warnings': []}
    if a.db.query('SELECT 1 FROM services WHERE name=?', (name,), fetch_one=True):
        done = runtime.delete(a, {'name': name, 'confirm': name, 'delete_files': True, 'delete_backups': True})
    cleared(a, name)
    return done


def cleared(a, name):
    """What only a test copy has: its databases, the fence in its unit and its record. Also after a deploy that failed."""
    rec = find(a, name)
    if not rec:
        return
    import ats_databases as db
    db.service_deleted(a, name)
    for ident in json.loads(rec['databases']):
        try:
            with db._lock(a):
                d = db.find(a, ident)
                if d['public']:
                    db.set_public(a, {'name': d['name'], 'on': False})
                db._forget(a, d)
        except db.DatabaseError as error:
            if error.code != 'notfound':
                raise
    folder = a._unit_path(name) + '.d'
    with contextlib.suppress(FileNotFoundError):
        os.unlink(os.path.join(folder, DROP_IN))
    with contextlib.suppress(OSError):
        os.rmdir(folder)                                   # left alone when somebody put something else there
    with _db(a) as c:
        c.execute('DELETE FROM previews WHERE name=?', (name,))
    a.audit_log('TEST_COPY_DELETED', name, {'of': rec['parent']})


def logs(a, args):
    rec = _mine(a, args)
    import ats_api
    return ats_api.run(a, 'services.logs', dict({k: v for k, v in args.items() if k not in ('name', 'copy')}, name=rec['name']))


def tick(a):
    """In the daemon: follow the branches, and delete what is over."""
    import ats_operations
    import ats_oplog
    if not copies(a):
        return
    with ats_operations._single(a, '.test-copies.lock') as mine:
        if not mine:
            return
        _old_snapshots(a)
        for name, rec in copies(a).items():
            try:
                gone = not a.db.query('SELECT 1 FROM services WHERE name=?', (rec['parent'],), fetch_one=True)
                if time.time() >= rec['expires'] or gone or rec['state'] == 'making' and time.time() - rec['created'] > HUNG:
                    try:
                        with ats_oplog.operation(a, 'preview.expired', name, actor=ats_oplog.SCHEDULE):
                            remove(a, name)
                    except a.ServiceOpError as error:
                        _set(a, name, problem=f'It could not be deleted: {error}'[:1000])
                        raise
                elif rec['state'] == 'ready' and time.time() - rec['checked'] > FOLLOW:
                    s = dict(runtime.row(a, name))
                    _set(a, name, checked=time.time())
                    head = _newest(a, rec, s)
                    if head is None:
                        _set(a, name, problem=f"{'The pull request' if rec['pull'] else 'The branch ' + rec['ref']} is gone. The copy stays as it is until its time is up.")
                    elif head != rec['head']:
                        with ats_oplog.operation(a, 'preview.follow', name, actor=ats_oplog.SCHEDULE):
                            _follow(a, rec)
            except a.ServiceBusyError:
                pass
            except Exception as error:
                a.logger.warning(f'Test copy {name}: {a.redact_repo_url(str(error))[:300]}')


async def worker(a):
    while True:
        try:
            await asyncio.to_thread(tick, a)
        except Exception:
            a.logger.exception('Looking after test copies failed')
        await asyncio.sleep(20)


def run(a, op, args):
    return {'preview.list': listing, 'preview.plan': plan, 'preview.create': create, 'preview.update': update, 'preview.extend': extend, 'preview.delete': delete, 'preview.logs': logs}[op](a, args)
