"""The API: GET /api/v1 lists what a key may do, POST /api/v1/<operation> does it. See docs/api.md.

    curl -H "Authorization: Bearer $KEY" https://monitor.example.com/api/v1
    curl -H "Authorization: Bearer $KEY" --json '{"name": "shop"}' https://monitor.example.com/api/v1/services.restart

Only an API key opens it, never a browser's cookies, so another site cannot make a signed-in browser use it.
"""
from flask import Blueprint, jsonify, request

import access
import ai_limits
import api_keys
import operations

bp = Blueprint('api_v1', __name__, url_prefix='/api/v1')
access.PUBLIC |= {'api_v1.index', 'api_v1.call'}                 # they authorize each request themselves, by its key


def refusal(error):
    response = jsonify(ok=False, error=error.message, code=error.code)
    response.status_code = error.status
    if error.wait:
        response.headers['Retry-After'] = str(error.wait)
    if error.status == 401:
        response.headers['WWW-Authenticate'] = 'Bearer'
    return response


@bp.before_request
def _off():
    if not api_keys.enabled():
        return jsonify(ok=False, error='Not found', code='notfound'), 404


@bp.errorhandler(api_keys.Refused)
def _refused(error):
    return refusal(error)


@bp.get('')
def index():
    import security
    who = api_keys.authenticate('api')
    with security.database() as db:
        waiting = [api_keys.approval_state(db, who.key['id'], r['id']) for r in
                   db.execute("SELECT id FROM api_approvals WHERE key_id=? AND state IN ('waiting','approved','denied') AND created_at>strftime('%s','now')-3600 ORDER BY created_at DESC LIMIT 20", (who.key['id'],))]
    return jsonify(ok=True, data={'key': who.key['name'], 'account': who.account['name'], 'modes': who.key['modes'], 'expires_at': who.key['expires_at'], 'approvals': waiting,
                                  'operations': [{'name': o.name, 'needs': o.needs, 'mode': 'allow' if o.name == 'whoami' else who.key['modes'].get(o.needs), 'description': o.description, 'arguments': o.schema} for o in operations.available(who)],
                                  'whoami': ai_limits.whoami(who)})


@bp.post('/<name>')
def call(name):
    who = api_keys.authenticate('api')
    arguments = request.get_json(silent=True, force=True) if request.data else {}
    if not isinstance(arguments, dict):
        return jsonify(ok=False, error='Send the arguments as a JSON object', code='validation'), 400
    status, payload = operations.call(who, name, arguments)
    return jsonify(payload), status
