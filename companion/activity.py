"""The Monitor's log: everything done through it, by whom, on what, on which server, how it ended and how long it took.

Entries are written to the same ``security_audit`` table as sign-ins, for people, API keys and connected apps alike, also when
the request was refused. Every request that is not a read is written without a feature doing anything; RULES only gives it a
better name than its endpoint. Reads are written for API keys. The text recorded is only the action, the server's name and the
name of the thing acted on (service, package, hostname). Terminal keystrokes and output, file contents, environment values,
secrets and request bodies are never recorded.

What ATS itself does on a server, also when nobody asked through the Monitor, is in that server's own log (log_api.py shows both).
"""
import re

import security

NAME = r'([A-Za-z0-9_-]{1,64})'
ACTIONS = {'start', 'stop', 'restart', 'update', 'rebuild', 'reinstall_deps'}

# (method, path pattern, action, how to name the target: 'path' group 1, 'body:<field>[,<fallback>...]' or None)
RULES = [
    ('POST', r'/api/manage/services', 'service_deployed', 'body:name'),
    ('PATCH', rf'/api/manage/services/{NAME}', 'service_edited', 'path'),
    ('DELETE', rf'/api/manage/services/{NAME}', 'service_deleted', 'path'),
    ('POST', rf'/api/manage/services/{NAME}/redeploy', 'service_redeployed', 'path'),
    ('POST', rf'/api/manage/services/{NAME}/build', 'service_built', 'path'),
    ('PUT', rf'/api/manage/services/{NAME}/private', 'sign_in_changed', 'path'),
    ('POST', rf'/api/manage/services/{NAME}/tests', 'test_copy_made', 'path'),
    ('PATCH', rf'/api/manage/services/{NAME}/tests/[^/]+', 'test_copy_kept', 'path'),
    ('DELETE', rf'/api/manage/services/{NAME}/tests/[^/]+', 'test_copy_deleted', 'path'),
    ('POST', rf'/api/manage/services/{NAME}/tests/[^/]+/update', 'test_copy_updated', 'path'),
    ('POST', rf'/api/manage/services/{NAME}/background', 'service_job_added', 'path'),
    ('PATCH', rf'/api/manage/services/{NAME}/background/[^/]+', 'service_job_edited', 'path'),
    ('DELETE', rf'/api/manage/services/{NAME}/background/[^/]+', 'service_job_deleted', 'path'),
    ('POST', rf'/api/manage/services/{NAME}/background/[^/]+/action', 'service_job_controlled', 'path'),
    ('POST', rf'/api/manage/services/{NAME}/rollback', 'service_rolled_back', 'path'),
    ('POST', rf'/api/manage/services/{NAME}/webhook', 'service_webhook_secret_changed', 'path'),
    ('POST', rf'/api/manage/services/{NAME}/webhook/test', 'service_webhook_tested', 'path'),
    ('POST', r'/api/manage/backups', 'service_backup_created', 'body:name'),
    ('POST', r'/api/manage/backups/restore', 'service_backup_restored', 'body:name'),
    ('DELETE', r'/api/manage/backups', 'service_backup_deleted', 'body:filename,id'),   # a delete names the backup, not a service
    ('PUT', r'/api/manage/cloudflare/config', 'tunnel_config_edited', None),
    ('POST', r'/api/manage/cloudflare/restore', 'tunnel_config_restored', 'body:name'),
    ('POST', r'/api/manage/cloudflare/sync', 'tunnel_routes_synced', None),
    ('POST', r'/api/manage/cloudflare/restart', 'tunnel_restarted', None),
    ('PUT', r'/api/manage/cloudflare/dns', 'dns_token_saved', None),
    ('DELETE', r'/api/manage/cloudflare/dns', 'dns_token_removed', None),
    ('POST', r'/api/manage/dependencies/install', 'package_installed', 'body:name'),
    ('PUT', r'/api/manage/settings', 'server_settings_changed', None),
    ('POST', r'/api/manage/tunnels', 'tunnel_created', 'body:name'),
    ('POST', r'/api/manage/tunnels/setup', 'tunnel_created', 'body:name'),
    ('POST', r'/api/manage/tunnels/adopt', 'tunnel_added', 'body:name'),
    ('PATCH', r'/api/manage/tunnels/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', 'tunnel_renamed', 'body:name'),
    ('POST', r'/api/manage/tunnels/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}/default', 'tunnel_made_default', None),
    ('POST', r'/api/manage/tunnels/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}/account', 'tunnel_account_changed', None),
    ('POST', r'/api/manage/tunnels/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}/action', 'tunnel_action', None),
    ('POST', r'/api/manage/tunnels/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}/server', 'tunnel_server_link_moved', None),
    ('POST', r'/api/manage/tunnels/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}/move', 'tunnel_routes_moved', None),
    ('DELETE', r'/api/manage/tunnels/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', 'tunnel_deleted', 'body:confirm'),
    ('POST', r'/api/manage/databases/setup', 'databases_set_up', None),
    ('POST', r'/api/manage/databases/engine', 'databases_engine_action', None),
    ('PUT', r'/api/manage/databases/address', 'databases_address_changed', 'body:domain'),
    ('POST', r'/api/manage/databases/db', 'database_created', 'body:name'),
    ('PATCH', rf'/api/manage/databases/db/{NAME}', 'database_renamed', 'path'),
    ('DELETE', rf'/api/manage/databases/db/{NAME}', 'database_deleted', 'path'),
    ('POST', rf'/api/manage/databases/db/{NAME}/secret', 'database_secret_changed', 'path'),
    ('PUT', rf'/api/manage/databases/db/{NAME}/limits', 'database_limits_changed', 'path'),
    ('PUT', rf'/api/manage/databases/db/{NAME}/public', 'database_outside_access_changed', 'path'),
    ('POST', rf'/api/manage/databases/db/{NAME}/links', 'database_linked', 'path'),
    ('DELETE', rf'/api/manage/databases/db/{NAME}/links/[A-Za-z0-9_-]{{1,64}}', 'database_unlinked', 'path'),
    ('PUT', rf'/api/manage/databases/db/{NAME}/used-by', 'database_services_listed', 'path'),
    ('POST', rf'/api/manage/databases/db/{NAME}/backup', 'database_backup_created', 'path'),
    ('POST', rf'/api/manage/databases/db/{NAME}/restore', 'database_restored', 'path'),
    ('POST', r'/api/manage/databases/revive', 'database_brought_back', 'body:name'),
    ('PUT', r'/api/manage/databases/rewind', 'databases_rewind_set', None),
    ('PUT', r'/api/manage/docker/space', 'docker_space_set', None),
    ('PUT', r'/api/manage/soon', 'back_soon_page_set', None),
    ('POST', r'/api/manage/store/apps', 'app_installed', 'body:name'),
    ('POST', rf'/api/manage/store/installed/{NAME}/update', 'app_updated', 'path'),
    ('PUT', rf'/api/manage/store/installed/{NAME}/folders', 'app_folder_changed', 'path'),
    ('POST', r'/api/manage/linux/updates/install', 'linux_updates_installed', None),
    ('POST', r'/api/manage/linux/updates/restart', 'sites_restarted_after_updates', None),
    ('POST', r'/api/manage/docker/space/clear', 'docker_space_cleared', None),
    ('POST', rf'/api/manage/databases/db/{NAME}/rewind', 'database_rewound', 'path'),
    ('POST', r'/api/manage/tables/(?:list|rows)', 'database_viewed', 'body:database,service'),
    ('DELETE', r'/api/manage/databases/backups', 'database_backup_deleted', 'body:id'),
    ('PUT', rf'/api/manage/databases/where/{NAME}', 'service_data_location_set', 'path'),
    ('POST', r'/api/manage/cloudflare/accounts', 'cloudflare_account_added', 'body:label'),
    ('PATCH', r'/api/manage/cloudflare/accounts/[0-9a-f]{8}', 'cloudflare_account_changed', None),
    ('DELETE', r'/api/manage/cloudflare/accounts/[0-9a-f]{8}', 'cloudflare_account_removed', None),
]
COMPILED = [(m, re.compile(p + r'\Z'), a, t) for m, p, a, t in RULES]
SAFE_VALUE = re.compile(r'[A-Za-z0-9._@:/ -]{1,120}\Z')


def server_label(sid):
    """The paired server's name for a target ID (the Local itself when there is no target)."""
    from cluster_support import registry
    import servers_api
    try:
        store = registry(servers_api.Store)
        if store is None:
            return 'this server'
        server = store.server(sid)
        return server['name'] + (' (this server)' if server['local'] else '')
    except Exception:
        return 'unknown server'


def classify(method, path, body, action_hint=None):
    """(action, thing) for a request worth recording, or None. ``thing`` is a bare name or None."""
    for rule_method, pattern, action, target in COMPILED:
        if method != rule_method:
            continue
        found = pattern.match(path)
        if not found:
            continue
        thing = None
        if target == 'path':
            thing = found.group(1)
        elif target and target.startswith('body:') and isinstance(body, dict):
            for field in target[5:].split(','):           # the first of the listed fields that is present
                value = body.get(field)
                if isinstance(value, int) and not isinstance(value, bool):
                    value = str(value)
                if isinstance(value, str) and SAFE_VALUE.fullmatch(value):
                    thing = value
                    break
        return action, thing
    found = re.fullmatch(rf'/api/manage/services/{NAME}/action', path)
    if method == 'POST' and found and isinstance(body, dict) and isinstance(body.get('action'), str) and body['action'] in ACTIONS:
        return 'service_' + body['action'], found.group(1)
    return None


def describe(server, thing=None, status=None):
    text = server + (f' · {thing}' if thing else '')
    return text + (f' · failed (HTTP {status})' if status and status >= 400 else '')


# Requests that change nothing worth reading later, or that write their own entry.
SILENT = {'keepalive', 'fleet.mutes_seen', 'github.route_poll', 'oauth.authorize', 'login'}
REPEATS = 600          # seconds: the same read by the same key is written once in this time, so that polling cannot push out older entries
DENIED_REPEATS = 60


def _action():
    """(action, thing) of any request: its declared name, or one made from its endpoint, so nothing goes by unnamed."""
    from flask import g, request
    hit = classify(request.method, request.path, request.get_json(silent=True))
    if hit:
        return hit
    args = request.view_args or {}
    thing = next((n[2] for n in getattr(g, 'needs', []) if isinstance(n[2], str)), None) or next((v for k, v in args.items() if isinstance(v, str) and k != 'sid'), None)
    name = (request.endpoint or 'unknown').split('.')
    words = '_'.join([name[0].replace('_api', '')] + [n.replace('route_', '').replace('api_', '') for n in name[1:]])
    if request.method in ('GET', 'HEAD'):
        words = 'read_' + words
    return words, thing if isinstance(thing, str) and SAFE_VALUE.fullmatch(thing) else None


def _outcome(response):
    from flask import g
    if getattr(g, 'refused', None):
        return 'waiting' if response.status_code == 202 else 'denied'
    if response.status_code in (401, 403):
        return 'denied'
    return 'ok' if response.status_code < 400 else 'failed'


def record_request(app, response):
    """Write down how a request of a signed-in person or a key ended: who, what, on what, where, the result and how long it took."""
    import time

    from flask import g, request
    who = getattr(g, 'who', None)
    reading = request.method in ('GET', 'HEAD', 'OPTIONS')
    if who is None or request.endpoint in SILENT or (reading and not who.key and not getattr(g, 'refused', None)):
        return
    action, thing = _action()
    reading = reading or action == 'database_viewed' and not who.key            # each page of a table is a request; once in a while is enough
    outcome = _outcome(response)
    body = response.get_json(silent=True) if response.is_json else None
    body = body if isinstance(body, dict) else {}
    data = body.get('data') if isinstance(body.get('data'), dict) else {}
    ask = getattr(g, 'ask', None)
    sid = (request.view_args or {}).get('sid') or request.headers.get('X-ATS-Target') or None
    label = server_label(sid) if sid or ask else 'this server'
    end = {'status': response.status_code, 'outcome': outcome, 'ms': int((time.monotonic() - g.started) * 1000), 'server_id': sid, 'server': label,
           'job_id': str(data['job_id'])[:64] if data.get('job_id') else None,
           'error': str(getattr(g, 'refused', None) or body.get('error') or '')[:300] or None if outcome != 'ok' else None}
    with security.database() as db:
        written = getattr(g, 'audited', [])
        if written:
            # The feature wrote its own entry, with better words. Add how it ended.
            for ident in written:
                db.execute('UPDATE security_audit SET ' + ','.join(f'{k}=coalesce({k},?)' for k in end) + ' WHERE id=?', (*end.values(), ident))
            return
        if reading or outcome in ('denied', 'waiting'):
            same = db.execute('SELECT 1 FROM security_audit WHERE at>? AND action=? AND account_id=? AND key_id IS ? AND target IS ? AND server_id IS ? AND outcome=? LIMIT 1',
                              (time.time() - (REPEATS if reading and outcome == 'ok' else DENIED_REPEATS), action, who.account['id'], who.key['id'] if who.key else None,
                               thing, sid, outcome)).fetchone()
            if same:
                return
        security.audit(db, action, (g.auth or {}).get('device_id'), describe(label, thing, response.status_code), target=thing, **end)


def install(app):
    @app.after_request
    def record_actions(response):
        try:
            record_request(app, response)
        except Exception:
            # The log must never be able to break the request it records.
            from flask import request
            app.logger.warning('audit hook failed for %s %s', request.method, request.path)
        return response
