"""One Local webhook receiver; explicit repository/server/service routing only."""
import asyncio
import hashlib
import hmac
import json
import re
import time
import urllib.parse
from ats_cluster import Store, TransportError, github_repository, remote


RETAIN_SECONDS = 30 * 86400          # delivery records are kept this long for duplicate protection (GitHub redelivers within days)


class Ignored(Exception):
    """A correctly signed delivery that needs no action: another branch, a tag, a branch deletion, an event ATS does not use.

    It is answered with 200, not an error: GitHub shows every non-2xx reply as a failed delivery, so replying 400 to a perfectly
    normal push to a feature branch made a healthy webhook look broken.
    """
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def decode_payload(headers, body):
    """The JSON payload of a delivery, whichever of GitHub's two content types was chosen.

    GitHub's default is application/x-www-form-urlencoded (`payload=<urlencoded json>`); the signature is always over the raw body.
    """
    if headers.get('content-type', '').split(';')[0].strip().lower() == 'application/x-www-form-urlencoded':
        values = urllib.parse.parse_qs(body.decode('utf-8'), keep_blank_values=True, max_num_fields=10).get('payload') or []
        if len(values) != 1:
            raise ValueError('No payload field')
        return json.loads(values[0])
    return json.loads(body)


def clean_path(target):
    """The request path without a query string, fragment or trailing slash ('/webhook/' is how many people type it into GitHub)."""
    return urllib.parse.urlsplit(target).path.rstrip('/') or '/'


def route(store, target, headers, body):
    node = store.node()
    if not node or node['role'] != 'local':
        raise ValueError('Only a configured primary Local accepts webhooks')
    payload = decode_payload(headers, body)
    if not isinstance(payload, dict) or not isinstance(payload.get('repository'), dict):
        raise ValueError('Repository required')
    repository = payload['repository'].get('full_name')
    if not isinstance(repository, str):
        raise ValueError('Full repository identity required')
    with store.db() as db:
        row = db.execute('SELECT * FROM routes WHERE repository=? COLLATE NOCASE', (repository,)).fetchone()
    if not row:
        raise ValueError('No explicit mapping')
    row = dict(row)
    if clean_path(target) not in ('/webhook', '/webhook/'+row['service']):
        raise ValueError('Destination does not match explicit mapping')
    sig = headers.get('x-hub-signature-256', '')
    expected = 'sha256='+hmac.new(row['secret'].encode(), body, hashlib.sha256).hexdigest()
    if not re.fullmatch('sha256=[0-9a-f]{64}', sig) or not hmac.compare_digest(sig, expected):
        raise PermissionError('Invalid GitHub signature')
    event = headers.get('x-github-event')
    if event == 'ping':
        return row, payload, None
    if event != 'push':
        if not event:
            raise ValueError('Event type required')
        raise Ignored('event type not used')
    if payload.get('deleted') is True:
        raise Ignored('branch deleted')
    if payload.get('ref') != 'refs/heads/'+row['branch']:
        raise Ignored('not the tracked branch')
    if not isinstance(payload.get('after'), str) or not re.fullmatch('[0-9a-f]{40,64}', payload.get('after', '')):
        raise ValueError('Invalid commit identity')
    delivery = headers.get('x-github-delivery', '')
    if not re.fullmatch('[A-Za-z0-9_-]{1,100}', delivery):
        raise ValueError('Delivery identity required')
    server = store.server(row['server_id'])
    if not server['connected']:
        raise ConnectionError('Destination disconnected')
    # Atomic delivery AND content deduplication: changing a delivery header cannot replay a push.
    fingerprint = hashlib.sha256(body).hexdigest()
    with store.db() as db:
        db.execute('BEGIN IMMEDIATE')
        if db.execute('SELECT 1 FROM seen WHERE scope=? AND nonce IN (?,?)', ('webhook', delivery, fingerprint)).fetchone():
            return row, payload, False
        db.execute("DELETE FROM seen WHERE scope='webhook' AND created<?", (time.time()-RETAIN_SECONDS,))
        # Only what processing needs: the whole push payload can be 100 KB, and this table lives in the registry that is backed up and
        # copied off-host. The mapping's secret is not copied either.
        slim = {'ref': payload.get('ref'), 'after': payload.get('after'), 'repository': {'full_name': repository}}
        data = json.dumps(dict(route={k: v for k, v in row.items() if k != 'secret'}, payload=slim, delivery=delivery, fingerprint=fingerprint))
        for nonce in (delivery, fingerprint):
            db.execute('INSERT INTO seen VALUES(?,?,?,\'pending\',?)', ('webhook', nonce, time.time(), data))
    return row, payload, delivery


def failure_reason(a, exc):
    """Why a delivery failed, in words an operator can act on, without credentials.

    ATS validators and the signed transport write their own messages; anything else
    (git, filesystem, database) is shown as its type plus a redacted, bounded message.
    The retry advice stays: a failed delivery may have partly run.
    """
    text = a.redact_repo_url(str(exc))[:240] if str(exc) else ''
    own = isinstance(exc, (TransportError, ValueError))
    reason = text if own and text else (type(exc).__name__ + (': ' + text if text else ''))
    return reason + ' (inspect the destination before a manual retry)'


async def receive(a, target, headers, body):
    store = Store()
    try:
        mapping, payload, delivery = route(store, target, headers, body)
    except PermissionError:
        return 401, 'Unauthorized'
    except Ignored as ignored:
        a.logger.info('Webhook delivery ignored: %s', ignored.reason)
        return 200, 'Ignored: ' + ignored.reason
    except (ValueError, TypeError):
        return 400, 'Invalid or unmapped delivery'
    except ConnectionError:
        return 503, 'Mapped server disconnected'
    if delivery is None:
        return 200, 'OK'
    if delivery is False:
        return 200, 'Duplicate delivery; inspect recorded status before retrying'
    # The delivery is durable before acknowledgement. The daemon worker owns execution.
    task = asyncio.create_task(process(a, store, delivery))
    a._WEBHOOK_TASKS.add(task)
    task.add_done_callback(a._WEBHOOK_TASKS.discard)
    return 202, 'Accepted'


class Skipped(Exception):
    """A delivery that was valid but deliberately not acted on (the operator turned auto update off)."""


async def process(a, store, delivery):
    with store.db() as db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT * FROM seen WHERE scope=\'webhook\' AND nonce=? AND state=\'pending\'', (delivery,)).fetchone()
        if not row:
            return
        db.execute('UPDATE seen SET state=\'running\' WHERE scope=\'webhook\' AND nonce=?', (delivery,))
    data = json.loads(row['result']); mapping = data['route']
    status = 'failed'
    try:
        server = store.server(mapping['server_id'])
        if server['local']:
            service = a.get_service_by_name(mapping['service'])
            try:
                actual = github_repository((service or {}).get('repo_url') or '')
            except ValueError:
                actual = None
            if not service or service['branch'] != mapping['branch'] or (actual or '').lower() != mapping['repository'].lower():
                raise ValueError('Local service/branch no longer matches mapping')
            if not service.get('auto_update', 1):
                raise Skipped('auto update is turned off for this service')
            await asyncio.to_thread(a.service_git_update, mapping['service'], service, a._logger_log)
            result = {'updated': True}
        else:
            result = await asyncio.to_thread(remote, server, {'kind': 'http', 'method': 'POST',
                'path': '/api/manage/services/'+mapping['service']+'/action',
                'body': {'action': 'update'}, 'delivery': delivery,
                'repository': mapping['repository'], 'branch': mapping['branch']})
            if result.get('status', 500) >= 400:
                raise ValueError('Global deployment request failed')
        status = 'updated' if server['local'] else 'dispatched'
    except Skipped as skipped:
        status, result = 'skipped', {'skipped': str(skipped)}
    except Exception as exc:
        # Do not blindly retry an operation whose result may be ambiguous.
        result = {'error': failure_reason(a, exc)}
        a.logger.warning('Webhook delivery %s for %s failed: %s', delivery, mapping.get('service'), result['error'])
    nonces = [delivery] + ([data['fingerprint']] if data.get('fingerprint') else [])        # the delivery row and its content-fingerprint twin
    with store.db() as db:
        db.execute('UPDATE seen SET state=?,result=? WHERE scope=\'webhook\' AND nonce IN (%s)' % ','.join('?' * len(nonces)), (status, json.dumps(result), *nonces))
    a.record_webhook_event(mapping['service'], 'push', data['payload']['ref'], data['payload']['after'],
                           status, json.dumps(result)[:500], delivery=delivery, signature='verified')


async def recover(a):
    store = Store()
    # An interrupted running delivery has an uncertain outcome and requires operator inspection.
    with store.db() as db:
        db.execute('UPDATE seen SET state=\'interrupted\' WHERE scope=\'webhook\' AND state=\'running\'')
        rows = db.execute('SELECT nonce,result FROM seen WHERE scope=\'webhook\' AND state=\'pending\'').fetchall()
    for row in rows:
        try:
            data = json.loads(row['result'])
            if row['nonce'] != data['delivery']:
                continue                       # the content-fingerprint twin of a delivery, not a delivery of its own
            await process(a, store, row['nonce'])
        except Exception as exc:
            # This runs while the daemon starts: one unreadable or failing delivery must not stop it from starting or
            # leave the deliveries after it unrecovered. It is marked failed so an operator can see and retry it.
            a.logger.warning('Webhook delivery %s could not be recovered: %s', str(row['nonce'])[:40], type(exc).__name__)
            with store.db() as db:
                db.execute("UPDATE seen SET state='failed', result=? WHERE scope='webhook' AND nonce=?",
                           (json.dumps({'error': 'could not be recovered after a restart: ' + type(exc).__name__}), row['nonce']))
