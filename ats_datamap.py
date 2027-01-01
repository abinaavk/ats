"""Where each service keeps its data, so backups follow it and the app can look it up.

One record per service: the kind of place, the engine, the files or the server. ATS fills it in by looking (existing services too,
the first time this version runs); what it found is marked "found", and stays a guess until the person confirms or corrects it. A
corrected record is never overwritten by a later look.

  folder    files in ATS's database folder for the service, <storage>/database/<service> (the app sees it as ATS_DATABASE_DIR)
  code      database files in the app's own code folder
  managed   a database ATS made on this server (ats_databases)
  server    another database on this server that ATS does not look after
  external  a database on another server or host
  none      the service keeps no data

What ATS backs up follows the record: folder and code files go into the service's own backup, managed databases have theirs, and
for the last three there is nothing here to back up. Looking changes nothing in a service: no restart, no setting. The record is
also written to .ats.database.json in the service's folder (no secrets in it), so the app and whoever works on it can read it.
"""
import datetime
import json
import os
import re
import socket
import time

import ats_inspect
import ats_manage_runtime as runtime

KINDS = {'folder': "Files in ATS's database folder", 'code': "Files in the app's own folder", 'managed': 'A database ATS manages',
         'server': 'Another database on this server', 'external': 'On another server', 'none': 'Keeps no data'}
ENGINES = ('sqlite', 'postgres', 'mysql', 'mongodb', 'redis', 'other')
FILE = '.ats.database.json'
MAGIC = b'SQLite format 3\0'
SKIP = {'venv', '.venv', 'env', 'node_modules', '.git', '__pycache__', 'site-packages', 'logs'}
LABEL_RE = re.compile(r'[^\x00-\x1f\x7f<>"]{1,100}')
URL_RE = re.compile(r'(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?)(?:\+\w+)?://\S{3,2000}', re.I)
DIRECT = re.compile(r'\bsqlite3\.connect\(|\baiosqlite\b|better-sqlite3|\bnew\s+sqlite3\.Database\(|\bnew\s+DatabaseSync\(')
READS_URL = re.compile(r'\bDATABASE_URL\b')
LOOK_AGAIN = 300


def _store(a):
    import ats_databases
    return ats_databases.records(a)


def _table(c):
    c.execute('''CREATE TABLE IF NOT EXISTS service_data (service TEXT PRIMARY KEY, kind TEXT NOT NULL, engine TEXT, files TEXT NOT NULL DEFAULT '[]',
                 server TEXT, database TEXT, confirmed INTEGER NOT NULL DEFAULT 0, evidence TEXT, found TEXT, move TEXT, checked REAL, updated REAL)''')


def records(a):
    with _store(a) as c:
        _table(c)
        return {r['service']: dict(r, files=json.loads(r['files']), found=json.loads(r['found'] or 'null')) for r in c.execute('SELECT * FROM service_data')}


def _save(a, service, value):
    row = dict(value, service=service, files=json.dumps(value.get('files') or []), found=json.dumps(value.get('found')))
    keys = ('service', 'kind', 'engine', 'files', 'server', 'database', 'confirmed', 'evidence', 'found', 'move', 'checked', 'updated')
    with _store(a) as c:
        _table(c)
        c.execute('INSERT OR REPLACE INTO service_data(%s) VALUES (%s)' % (','.join(keys), ','.join('?' * len(keys))), tuple(row.get(k) for k in keys))


# ── looking ───────────────────────────────────────────────────────────────
def _sqlite_files(root, limit=40):
    """[(relative path, last change)] of SQLite databases under root, told by their first bytes, not their name. Links are skipped."""
    found, seen = [], 0
    for directory, folders, names in os.walk(root):
        depth = os.path.relpath(directory, root).count(os.sep)
        folders[:] = sorted(f for f in folders if f not in SKIP and depth < 5 and not os.path.islink(os.path.join(directory, f)))
        for leaf in sorted(names):
            seen += 1
            if seen > 20000 or len(found) >= limit:
                return found
            path = os.path.join(directory, leaf)
            try:
                info = os.lstat(path)
                if not os.path.isfile(path) or os.path.islink(path) or info.st_size < 512:
                    continue
                with open(path, 'rb') as stream:
                    if stream.read(16) == MAGIC:
                        found.append((os.path.relpath(path, root), max([info.st_mtime] + [os.stat(path + x).st_mtime for x in ('-wal',) if os.path.exists(path + x)])))
            except OSError:
                continue
    return found


def _code(directory):
    """(databases the code names, how hard switching to another database would be) from the inspection used before a deploy."""
    try:
        named = ats_inspect.inspect_tree(directory)['databases']
        direct = reads = False
        for rel, text in ats_inspect._files(directory):
            if rel.endswith(('.py', '.js', '.mjs', '.cjs', '.ts')):
                direct, reads = direct or bool(DIRECT.search(text)), reads or bool(READS_URL.search(text))
    except OSError:
        return [], None
    return named, 'code' if direct else 'ready' if reads else 'unknown'


def look(a, s):
    """What the service seems to use, with the reason in words. Reads files only."""
    import ats_api
    import ats_databases
    directory, folder = runtime.paths(a, s)
    linked = ats_databases.links_of(a, s['name'])
    if s['runtime'] == 'compose' and not linked:
        return {'engine': 'other', 'files': [], 'server': None, 'database': None, 'move': None, 'kind': 'folder', 'evidence': 'The volumes and data folders of its Compose file are in this folder'}
    named, move = _code(directory) if os.path.isdir(directory) else ([], None)
    out = {'engine': None, 'files': [], 'server': None, 'database': None, 'move': move}
    if linked:
        return dict(out, kind='managed', engine='postgres', database=linked[-1]['database'], evidence=f"Linked to {linked[-1]['database']} in ATS")
    for key, value in ats_api.read_env(a, s).items():
        match = ats_inspect.DB_URL.search(value)
        engine = ats_inspect.ENGINES.get(match.group(1).lower()) if match else None
        if engine and engine not in ('sqlite', 'redis'):              # Redis next to a real database is a cache
            host = ats_inspect._host_of(match.group(2))
            here = host in ats_inspect.LOCAL_HOSTS
            return dict(out, kind='server' if here else 'external', engine=engine, server=None if here else host[:100], evidence=f'The variable {key} points at ' + ('this server' if here else host[:100]))
    inside, code = _sqlite_files(folder) if os.path.isdir(folder) else [], _sqlite_files(directory) if os.path.isdir(directory) else []
    newest = lambda found: max((at for _, at in found), default=0)
    if code and newest(code) >= newest(inside):
        more = f'; {folder} also holds {len(inside)}' if inside else ''
        return dict(out, kind='code', engine='sqlite', files=[f for f, _ in code], evidence=f"{code[0][0]} is in the app's folder{more}")
    if inside:
        more = f"; the app's folder also holds {len(code)}" if code else ''
        return dict(out, kind='folder', engine='sqlite', files=[f for f, _ in inside], evidence=f'{inside[0][0]} is in the database folder{more}')
    for d in named:
        if d['engine'] not in ('sqlite', 'redis'):
            here = d.get('local') is not False
            return dict(out, kind='server' if here else 'external', engine=d['engine'], server=(d.get('host') or '')[:100] or None if not here else None, evidence=f"The code names {d['engine']} ({d['source']})")
    if any(os.scandir(folder)) if os.path.isdir(folder) else False:
        return dict(out, kind='folder', engine='other', evidence='The database folder holds files')
    if any(d['engine'] == 'sqlite' for d in named):
        source = next(d['source'] for d in named if d['engine'] == 'sqlite')
        return dict(out, kind='folder', engine='sqlite', evidence=f'The code uses SQLite ({source}), but no database file was found yet')
    return dict(out, kind='none', evidence='No database file, setting or code was found')


def _services(a, names=None):
    rows = [dict(r) for r in a.db.query('SELECT * FROM services ORDER BY name', fetch_all=True) or []]
    return [r for r in rows if names is None or r['name'] in names]


def sync(a, names=None):
    """Look at services again and write their records and files. A record the person confirmed keeps what they said; what was found
    is kept next to it, so a difference can be shown."""
    known, now = records(a), time.time()
    for s in _services(a, names):
        before = known.get(s['name'])
        try:
            found = look(a, s)
        except Exception as error:                        # one odd service must not hide the others
            a.logger.warning(f"[{s['name']}] Looking for its database failed: {type(error).__name__}")
            continue
        # Linking and unlinking are done here, by the person, so they count as their word.
        if before and before['confirmed'] and found['kind'] != 'managed' and before['kind'] != 'managed':
            value = dict(before, found={k: found[k] for k in ('kind', 'engine', 'evidence')}, move=found['move'], checked=now)
            if before['kind'] == found['kind']:
                value['files'] = found['files']
        else:
            value = dict(found, confirmed=int(found['kind'] == 'managed'), found=None, checked=now, updated=now)
            if before and all(before[k] == value[k] for k in ('kind', 'engine', 'files', 'server', 'database')):
                value['updated'] = before['updated']
        _save(a, s['name'], value)
        write_file(a, s, value)
    if names is None:
        gone = set(known) - {s['name'] for s in _services(a)}
        with _store(a) as c:
            c.executemany('DELETE FROM service_data WHERE service=?', [(x,) for x in gone])


def _here(a):
    try:
        import ats_cluster
        node = ats_cluster.Store().node()
        if node:
            return node.get('name') or node['id']
    except Exception:
        pass
    return socket.gethostname()


def write_file(a, s, value):
    """.ats.database.json in the service's folder. Written only when something in it changed."""
    import ats_databases
    directory, folder = runtime.paths(a, s)
    if not os.path.isdir(directory):
        return
    base = directory if value['kind'] == 'code' else folder
    links = ats_databases.links_of(a, s['name'])
    text = {'service': s['name'], 'kind': value['kind'], 'where': KINDS[value['kind']], 'engine': value['engine'], 'confirmed': bool(value['confirmed']),
            'server': _here(a) if value['kind'] not in ('external', 'none') else value['server'], 'database': value['database'], 'database_folder': folder,
            'files': [os.path.join(base, f) for f in value['files']] if value['kind'] in ('folder', 'code') else [],
            'variables': [n for x in links for n in ats_databases._env_names(x)], 'backed_up_by_ats': value['kind'] in ('folder', 'code', 'managed'),
            'updated': datetime.datetime.fromtimestamp(value['updated'] or time.time(), datetime.timezone.utc).isoformat(timespec='seconds')}
    data, path = json.dumps(text, indent=2) + '\n', os.path.join(directory, FILE)
    try:
        if not os.path.islink(path):
            with open(path) as stream:
                if stream.read() == data:
                    return
    except OSError:
        pass
    try:
        runtime.atomic(path, data, 0o644)
        exclude = os.path.join(directory, '.git', 'info', 'exclude')       # ATS's own file is not a change to the app's code
        if os.path.isfile(exclude) and not os.path.islink(exclude):
            with open(exclude) as stream:
                listed = stream.read()
            if FILE not in listed.split():
                with open(exclude, 'a') as stream:
                    stream.write(('' if listed.endswith('\n') or not listed else '\n') + FILE + '\n')
    except OSError as error:
        a.logger.warning(f"[{s['name']}] {FILE} could not be written: {error.strerror}")


# ── what a service's own backup holds ────────────────────────────────────────
def code_files(a, s):
    """Database files in the app's own folder that belong in its backup: (folder, [relative paths])."""
    value = records(a).get(s['name'])
    directory, _ = runtime.paths(a, dict(s))
    # The person said the data is elsewhere: files left here are not data. A link is no such word: the app may still use its files.
    if (value and value['confirmed'] and value['kind'] not in ('code', 'managed')) or not os.path.isdir(directory):
        return directory, []
    return directory, [f for f, _ in _sqlite_files(directory)]


def has_own_data(a, s):
    """Whether the service's own backup would hold anything."""
    if (s.get('database_mode') or 'local') == 'remote':
        return False
    _, folder = runtime.paths(a, s)
    try:
        filled = any(names for _, _, names in os.walk(folder))
    except OSError:
        filled = False
    return filled or bool(code_files(a, s)[1])


# ── for the Monitor ─────────────────────────────────────────────────────────
def _public(a, s, value, last):
    kind = value['kind']
    own = has_own_data(a, s)
    note = None
    if kind in ('server', 'external'):
        note = ('ATS does not back this database up. ' + ('It is on this server, but not one ATS made.' if kind == 'server' else 'Back it up where it runs.'))
    elif kind == 'managed':
        note = _still_on_files(a, s)
    return {'service': s['name'], 'kind': kind, 'label': KINDS[kind], 'engine': value['engine'], 'files': value['files'], 'server': value['server'], 'database': value['database'],
            'confirmed': bool(value['confirmed']), 'evidence': value['evidence'], 'found': value['found'] if value['found'] and value['found']['kind'] != kind else None,
            'move': value['move'], 'checked': value['checked'], 'folder': runtime.paths(a, s)[1], 'own_backup': own, 'last_backup': last.get(s['name']), 'note': note}


def _still_on_files(a, s):
    """A link gives an app an address; only its code can use it. A SQLite file that changed after the link says it does not."""
    import ats_databases
    since = min((x['created'] for x in ats_databases.links_of(a, s['name'])), default=None)
    for root in runtime.paths(a, s):
        for name, at in _sqlite_files(root) if since and os.path.isdir(root) else ():
            if at > since + 60:
                return f'{name} was written after this service was linked, so the app still seems to keep data in that file. It stays in the service\'s own backup.'
    return None


def overview(a, refresh=False):
    services, known = _services(a), records(a)
    stale = [s['name'] for s in services if refresh or s['name'] not in known or time.time() - (known[s['name']]['checked'] or 0) > LOOK_AGAIN]
    if stale:
        sync(a, stale)
        known = records(a)
    last = {r['service_name']: r['at'] for r in a.db.query('SELECT service_name, MAX(timestamp) AS at FROM backups GROUP BY service_name', fetch_all=True) or []}
    return [_public(a, s, known[s['name']], last) for s in services if s['name'] in known]


def get(a, args):
    s = runtime.row(a, args.get('service', ''))
    sync(a, [s['name']])
    return next(x for x in overview(a) if x['service'] == s['name'])


def set_where(a, args):
    """The person says where a service keeps its data. Moves nothing and copies nothing. With `url`, the app is also told, through
    its environment, and restarted (undone if it does not start)."""
    import ats_databases
    if set(args) - {'service', 'kind', 'engine', 'files', 'server', 'database', 'url', 'variable'}:
        raise ValueError('Unknown field')
    s = runtime.row(a, args.get('service', ''))
    kind = args.get('kind')
    if kind == 'managed' or ats_databases.links_of(a, s['name']):
        raise ats_databases.DatabaseError('Link the service to the database (or unlink it) instead: that sets the record, and the app\'s access, together.', 'conflict')
    if kind not in KINDS:
        raise ValueError('kind must be one of: ' + ', '.join(k for k in KINDS if k != 'managed'))
    engine = args.get('engine') or ('sqlite' if kind in ('folder', 'code') else None)
    if engine is not None and engine not in ENGINES:
        raise ValueError('engine must be one of: ' + ', '.join(ENGINES))
    labels = {}
    for key in ('server', 'database'):
        value = (args.get(key) or '').strip() if isinstance(args.get(key) or '', str) else None
        if value is None or (value and not LABEL_RE.fullmatch(value)):
            raise ValueError(f'{key} must be 1 to 100 printable characters')
        labels[key] = value or None
    if kind == 'external' and not labels['server']:
        raise ValueError('Say which server or host the database is on')
    if kind != 'external':
        labels['server'] = None
    found = look(a, s)
    directory, folder = runtime.paths(a, s)
    if kind == 'code' and not _sqlite_files(directory):
        raise ats_databases.DatabaseError(f"No database file was found in the app's folder ({directory})", 'conflict')
    files = [f for f, _ in _sqlite_files(directory if kind == 'code' else folder)] if kind in ('folder', 'code') else []
    if args.get('url'):
        import ats_api
        url, variable = args['url'], args.get('variable') or 'DATABASE_URL'
        if kind not in ('external', 'server') or not isinstance(url, str) or not URL_RE.fullmatch(url):
            raise ValueError('The connection address must look like postgresql://user:password@host/database')
        if not isinstance(variable, str) or not ats_databases.VARIABLE_RE.fullmatch(variable):
            raise ValueError('Choose another variable name, for example DATABASE_URL')
        if ats_api.read_env(a, s).get(variable) != url:
            ats_databases._set_env(a, s['name'], {variable: url})
        engine = args.get('engine') or ats_inspect.ENGINES.get(re.match(r'[a-z]+(?:\+srv)?', url, re.I).group(0).lower(), engine)
    now = time.time()
    value = dict(kind=kind, engine=None if kind == 'none' else engine, files=files, confirmed=1, evidence='You said so', move=found['move'], checked=now, updated=now,
                 found={k: found[k] for k in ('kind', 'engine', 'evidence')}, **labels)
    _save(a, s['name'], value)
    # "remote" is what every backup path already skips. A folder that still holds files (uploads, say) goes on being backed up.
    mode = 'remote' if kind in ('external', 'server', 'none') and not _holds_files(folder) else 'local'
    runtime.sql(a, 'UPDATE services SET database_mode=? WHERE name=?', (mode, s['name']))
    write_file(a, s, value)
    a.audit_log('SERVICE_DATA_LOCATION', s['name'], {'kind': kind, 'address_changed': bool(args.get('url'))})
    return next(x for x in overview(a) if x['service'] == s['name'])


def _holds_files(folder):
    return any(names for _, _, names in os.walk(folder))
