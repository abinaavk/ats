"""Look at the tables of a database: the PostgreSQL ones ATS manages, and the SQLite files of its services. Read only; ATS does the work
(ats_tables.py, docs/tables.md there), and this checks the question and hands it over.

For people only: an administrator, or an account that was given "Look at the rows". An API key, a connected app or an AI never gets here
(access.py). Both routes are POST although they only look, because what somebody searches for does not belong in an address.
"""
from flask import Blueprint

import manage_api
from databases_api import _database, _fields
from manage_api import ApiError, _bool, _int, _name, ats_call

bp = Blueprint('tables', __name__, url_prefix='/api/manage/tables')
bp.before_request(manage_api._guard)
bp.register_error_handler(ApiError, manage_api._on_api_error)

WHERE = {'database', 'service', 'file'}
FINDS = ('has', 'is', 'empty', 'filled')


def _text(value, field, longest=500):
    if not isinstance(value, str) or not value or len(value) > longest or '\0' in value:
        raise ApiError(f'{field} must be 1 to {longest} characters')
    return value


def _where(src):
    if bool(src.get('database')) == bool(src.get('service')):
        raise ApiError('say which database, or which service')
    args = {'database': _database(src['database'], 'database')} if src.get('database') else {'service': _name(src['service'])}
    if src.get('file'):
        args['file'] = _text(src['file'], 'file')
    return args


def _look(op, args):
    answer = manage_api._ok(ats_call(op, args, 45))
    response = answer[0] if isinstance(answer, tuple) else answer
    response.headers['Cache-Control'] = 'no-store'
    return answer


@bp.post('/list')
def listing():
    return _look('tables.list', _where(_fields(WHERE, 'tables')))


@bp.post('/rows')
def rows():
    src = _fields(WHERE | {'schema', 'table', 'offset', 'limit', 'sort', 'descending', 'column', 'find', 'value', 'whole'}, 'rows')
    args = dict(_where(src), table=_text(src.get('table'), 'table'))
    for key in ('schema', 'sort', 'column'):
        if src.get(key) is not None:
            args[key] = _text(src[key], key)
    for key, low, high in (('offset', 0, 10 ** 9), ('limit', 1, 200)):
        if src.get(key) is not None:
            args[key] = _int(src[key], key, low, high)
    for key in ('descending', 'whole'):
        if src.get(key) is not None:
            args[key] = _bool(src[key], key)
    if src.get('find') is not None:
        if src['find'] not in FINDS or 'column' not in args:
            raise ApiError('find must be one of: ' + ', '.join(FINDS) + ', with a column')
        args['find'] = src['find']
        if src.get('value') not in (None, ''):
            args['value'] = _text(src['value'], 'value')
    return _look('tables.rows', args)
