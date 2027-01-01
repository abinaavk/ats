"""Databases page: the databases an ATS server makes and looks after, and where each of its services keeps its data.

Every route checks its input and hands it to the ats CLI (databases.* operations), like manage_api.py, and all of them sit
under /api/manage, so the page works on whichever server is chosen as the target.

New secrets are in the answer of POST /db and POST /db/<name>/secret and nowhere else: those two never run as jobs, because
a job's result is kept on disk for a day.
"""
import re

from flask import Blueprint, request

import manage_api
from manage_api import ApiError, _abs_path, _body, _bool, _host, _int, _job_accepted, _name, _reject_unknown, _sync, _tunnel, start_job

bp = Blueprint('databases', __name__, url_prefix='/api/manage/databases')
bp.before_request(manage_api._guard)
bp.register_error_handler(ApiError, manage_api._on_api_error)

DATABASE_RE = re.compile(r'[a-z][a-z0-9_-]{0,39}')
VARIABLE_RE = re.compile(r'[A-Za-z_][A-Za-z0-9_]{0,63}')
LABEL_RE = re.compile(r'[^\x00-\x1f\x7f<>"]{1,100}')
URL_RE = re.compile(r'[A-Za-z][A-Za-z0-9+.-]{1,30}://[^\s\x00-\x1f\x7f]{3,2000}')
KINDS = ('folder', 'code', 'server', 'external', 'none')
ENGINES = ('sqlite', 'postgres', 'mysql', 'mongodb', 'redis', 'other')
LOCK = 'system:databases'                     # one change to the databases at a time, whatever it is about


def _database(value, field='name'):
    if not isinstance(value, str) or not DATABASE_RE.fullmatch(value):
        raise ApiError(f'{field} must be 1 to 40 lowercase letters, digits, dashes or underscores, and start with a letter')
    return value


def _choice(value, field, options):
    if value not in options or not isinstance(value, str):
        raise ApiError(f'{field} must be one of: ' + ', '.join(options))
    return value


def _variable(value):
    if not isinstance(value, str) or not VARIABLE_RE.fullmatch(value):
        raise ApiError('variable must be a name such as DATABASE_URL')
    return value


def _label(value, field):
    if not isinstance(value, str) or not LABEL_RE.fullmatch(value.strip()):
        raise ApiError(f'{field} must be 1 to 100 printable characters')
    return value.strip()


def _fields(allowed, what):
    src = _body()
    _reject_unknown(src, allowed, what)
    return src


def _job(op, name, args):
    return _job_accepted(start_job(op, name, args, lock=LOCK), op, name)


# ── this server's databases ─────────────────────────────────────────────────
@bp.get('')
def listing():
    return _sync('databases.list', {'refresh': request.args.get('refresh') == '1'}, timeout=120)


@bp.post('/setup')
def setup():
    src = _fields({'storage'}, 'database setup')
    return _job('databases.setup', 'databases', {'storage': _abs_path(src['storage'], 'storage')} if src.get('storage') else {})


@bp.post('/engine')
def engine():
    return _job('databases.engine', 'databases', {'action': _choice(_fields({'action'}, 'engine').get('action'), 'action', ('start', 'restart'))})


@bp.put('/address')
def address():
    src = _fields({'domain', 'tunnel'}, 'address')
    args = {'domain': _host(src.get('domain'))}
    if src.get('tunnel'):
        args['tunnel'] = _tunnel(src['tunnel'])
    return _job('databases.host', args['domain'], args)


# ── one database ────────────────────────────────────────────────────────────
@bp.post('/db')
def create():
    return _sync('databases.create', {'name': _database(_fields({'name'}, 'database').get('name'))}, timeout=120)


@bp.patch('/db/<name>')
def rename(name):
    return _sync('databases.rename', {'name': _database(name), 'new_name': _database(_fields({'name'}, 'database').get('name'))}, timeout=120)


@bp.delete('/db/<name>')
def delete(name):
    return _job('databases.delete', name, {'name': _database(name), 'confirm': _database(_fields({'confirm'}, 'delete').get('confirm'), 'confirm')})


@bp.post('/db/<name>/secret')
def secret(name):
    src = _fields({'access', 'action'}, 'secret')
    return _sync('databases.secret', {'name': _database(name), 'access': _choice(src.get('access'), 'access', ('write', 'read')),
                                      'action': _choice(src.get('action'), 'action', ('reset', 'remove'))}, timeout=120)


@bp.put('/db/<name>/limits')
def limits(name):
    src = _fields({'seconds', 'rows'}, 'limits')
    return _sync('databases.limits', {'name': _database(name), 'seconds': _int(src.get('seconds'), 'seconds', 1, 60), 'rows': _int(src.get('rows'), 'rows', 1, 10000)})


@bp.put('/db/<name>/public')
def public(name):
    return _job('databases.public', name, {'name': _database(name), 'on': _bool(_fields({'on'}, 'outside access').get('on'), 'on')})


@bp.post('/db/<name>/links')
def link(name):
    src = _fields({'service', 'access', 'variable', 'replace'}, 'link')
    args = {'name': _database(name), 'service': _name(src.get('service'), 'service'), 'access': _choice(src.get('access', 'write'), 'access', ('write', 'read'))}
    if src.get('variable'):
        args['variable'] = _variable(src['variable'])
    if 'replace' in src:
        args['replace'] = _bool(src['replace'], 'replace')
    return _job('databases.link', name, args)


@bp.delete('/db/<name>/links/<service>')
def unlink(name, service):
    return _job('databases.unlink', name, {'name': _database(name), 'service': _name(service, 'service')})


@bp.put('/db/<name>/used-by')
def used_by(name):
    """Services on other servers that use this database, as the person lists them: a delete is refused while there are any."""
    others = _fields({'others'}, 'services').get('others')
    if not isinstance(others, list) or len(others) > 50:
        raise ApiError('others must be a list of up to 50 services')
    out = []
    for item in others:
        if not isinstance(item, dict) or set(item) != {'server', 'service'}:
            raise ApiError('Give the server and the service for each')
        out.append({key: _label(item[key], key) for key in ('server', 'service')})
    return _sync('databases.used_by', {'name': _database(name), 'others': out})


# ── backups ─────────────────────────────────────────────────────────────────
@bp.get('/backups')
def backups():
    args = {'drive': request.args.get('drive') == '1'}
    if request.args.get('name'):
        args['name'] = _database(request.args['name'])
    return _sync('databases.backups', args, timeout=150)


@bp.post('/db/<name>/backup')
def backup(name):
    src = _fields({'gdrive', 'scheduled'}, 'backup')
    return _job('databases.backup', name, {'name': _database(name), 'gdrive': _bool(src.get('gdrive', False), 'gdrive'), 'scheduled': _bool(src.get('scheduled', False), 'scheduled')})


@bp.get('/backups/part')
def backup_part():
    """One part of a backup on that server (base64), for the Monitor to copy it off (central_backups.py)."""
    return _sync('databases.backup.read', {'id': _int(request.args.get('id'), 'id', 1, 999999999), 'index': _int(request.args.get('index', '0'), 'index', 0, 20000)}, timeout=120)


@bp.post('/backups/test')
def backup_test():
    """Load one backup into a PostgreSQL of its own and say what came back."""
    ident = _int(_fields({'id'}, 'backup test').get('id'), 'id', 1, 999999999)
    return _job_accepted(start_job('databases.backup.test', 'databases', {'id': ident}, lock=manage_api.TESTS), 'databases.backup.test', 'databases')


@bp.post('/backups/fetch')
def backup_fetch():
    """Take a backup the Monitor is giving back (backup_vault.py)."""
    src = _fields({'pg', 'ticket'}, 'fetch')
    if not isinstance(src.get('pg'), str) or not re.fullmatch(r'[a-z][a-z0-9_]{0,45}', src['pg']):
        raise ApiError('pg is not valid')
    args = {'pg': src['pg'], 'ticket': manage_api._ticket(src.get('ticket'))}
    return _job_accepted(start_job('databases.backup.fetch', src['pg'], args, lock=manage_api.TESTS), 'databases.backup.fetch', src['pg'])


@bp.delete('/backups')
def backup_delete():
    return _sync('databases.backup.delete', {'id': _int(_fields({'id'}, 'backup delete').get('id'), 'id', 1, 999999999)}, timeout=150)


@bp.post('/db/<name>/restore')
def restore(name):
    src = _fields({'backup_id', 'confirm'}, 'restore')
    return _job('databases.restore', name, {'name': _database(name), 'backup_id': _int(src.get('backup_id'), 'backup_id', 1, 999999999), 'confirm': _database(src.get('confirm'), 'confirm')})


@bp.put('/rewind')
def rewind_set():
    """Keep the history of the databases, for how long and in how much space. Off deletes it."""
    src = _fields({'on', 'days', 'gigabytes'}, 'rewind')
    args = {'on': _bool(src.get('on'), 'on')}
    for key, high in (('days', 30), ('gigabytes', 1000)):
        if key in src:
            args[key] = _int(src[key], key, 1, high)
    return _job('databases.rewind.set', 'databases', args)


@bp.post('/db/<name>/rewind')
def rewind(name):
    """The database as it was at a moment: as a new one, or in place of this one."""
    src = _fields({'at', 'into', 'confirm'}, 'rewind')
    at = src.get('at')
    if isinstance(at, bool) or not isinstance(at, (int, float)) or not 0 < at < 4e9:
        raise ApiError('at must be a time, in seconds since 1970')
    if bool(src.get('into')) == bool(src.get('confirm')):
        raise ApiError('Give the name of a new database, or confirm with the name of this one')
    args = {'name': _database(name), 'at': at}
    for key in ('into', 'confirm'):
        if src.get(key):
            args[key] = _database(src[key], key)
    return _job('databases.rewind', name, args)


@bp.post('/revive')
def revive():
    """A backup becomes a new database: of one that was deleted, from Drive, or from a file copied from another server."""
    src = _fields({'name', 'backup_id', 'file'}, 'backup')
    args = {'name': _database(src.get('name'))}
    if bool(src.get('backup_id')) == bool(src.get('file')):
        raise ApiError('Give a backup or a file on the server, not both')
    if src.get('file'):
        args['file'] = _abs_path(src['file'], 'file')
    else:
        args['backup_id'] = _int(src['backup_id'], 'backup_id', 1, 999999999)
    return _job('databases.revive', args['name'], args)


# ── where a service keeps its data ──────────────────────────────────────────
@bp.get('/where/<service>')
def where(service):
    return _sync('databases.where', {'service': _name(service, 'service')}, timeout=60)


@bp.put('/where/<service>')
def where_set(service):
    src = _fields({'kind', 'engine', 'server', 'database', 'url', 'variable'}, 'data location')
    args = {'service': _name(service, 'service'), 'kind': _choice(src.get('kind'), 'kind', KINDS)}
    if src.get('engine'):
        args['engine'] = _choice(src['engine'], 'engine', ENGINES)
    for key in ('server', 'database'):
        if src.get(key):
            args[key] = _label(src[key], key)
    if src.get('url'):
        if not isinstance(src['url'], str) or not URL_RE.fullmatch(src['url']):
            raise ApiError('The connection address must look like postgresql://user:password@host/database')
        args['url'] = src['url']
        if src.get('variable'):
            args['variable'] = _variable(src['variable'])
        return _job('databases.where.set', args['service'], args)          # the service restarts, so this can take a while
    return _sync('databases.where.set', args, timeout=60)
