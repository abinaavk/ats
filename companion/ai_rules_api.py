"""Settings → AI access → Between servers: which AI requests the Monitor passes from one server to another.

An AI session (Claude Code, Codex...) on a server asks that server's ATS to manage services. When the server has joined
this Monitor, ATS sends every such request here (even one for the same server), the Monitor checks the rule for that
pair of servers and that kind of action, and hands it to the target server, whose own AI access setting still applies.

    GET  /api/ai-rules          every pair of servers with allow/off for each kind of action, and recent requests
    PUT  /api/ai-rules          {"source", "target", "group", "rule": "allow" | "off"}
"""
from flask import Blueprint, jsonify, request

import cluster_support
import security

bp = Blueprint('ai_rules', __name__, url_prefix='/api/ai-rules')


def _store():
    if not cluster_support.CONTROL:
        return None
    store = cluster_support.registry()
    node = store.node()
    return store if node and node.get('role') == 'monitor' else None


@bp.before_request
def _guard():
    if request.method != 'GET' and (request.headers.get('X-Requested-With') != 'ats-monitor' or not security.same_origin()):
        return jsonify(ok=False, error='missing X-Requested-With header', code='forbidden'), 403
    if request.content_length and request.content_length > 4096:
        return jsonify(ok=False, error='request body too large', code='validation'), 413
    if _store() is None:
        return jsonify(ok=False, error='AI rules between servers need the Monitor in control mode', code='unsupported'), 409


@bp.get('')
def get_rules():
    store = _store()
    data = store.ai_rules()
    names = {s['id']: s['name'] for s in store.servers()}
    data['recent'] = [dict(j, source_name=names.get(j['source']), target_name=names.get(j['target'])) for j in store.ai_jobs(50)]
    return jsonify(ok=True, data=data)


@bp.put('')
def set_rule():
    data = request.get_json(silent=True, force=True)
    if not isinstance(data, dict) or set(data) - {'source', 'target', 'group', 'rule'}:
        return jsonify(ok=False, error='Send source, target, group and rule', code='validation'), 400
    store = _store()
    try:
        store.set_ai_rule(data.get('source'), data.get('target'), data.get('group'), data.get('rule'))
    except ValueError as exc:
        return jsonify(ok=False, error=str(exc), code='validation'), 400
    names = {s['id']: s['name'] for s in store.servers()}
    security.record('ai_rule_changed', '%s → %s: %s %s' % (names.get(data['source']), names.get(data['target']), data['group'], data['rule']))
    return jsonify(ok=True, data=store.ai_rules())
