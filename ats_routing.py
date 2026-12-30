"""One Local webhook receiver; explicit repository/server/service routing only."""
import asyncio
import hashlib
import hmac
import json
import re
import time
import urllib.parse
from ats_cluster import Store, TransportError, clone_repository, remote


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


def _sender_repository(body, headers):
    """The repository a (possibly unauthenticated) delivery claims to come from, made safe for one log line."""
    try:
        name = decode_payload(headers, body)['repository']['full_name']
    except Exception:
        return 'an unreadable payload'
    return name if isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}', name) else 'an invalid repository name'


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
        # A legacy "owner/repo.git" row (renamed at start-up when possible) still matches.
        row = db.execute('SELECT * FROM routes WHERE repository IN (?,?) COLLATE NOCASE ORDER BY length(repository)',
                         (repository, repository + '.git')).fetchone()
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
        a.logger.warning("Webhook delivery rejected (401) for %s: its signature does not match the mapping's secret "
                         "(the GitHub webhook secret and the central mapping secret differ)", _sender_repository(body, headers))
        return 401, 'Unauthorized'
    except Ignored as ignored:
        a.logger.info('Webhook delivery ignored: %s', ignored.reason)
        return 200, 'Ignored: ' + ignored.reason
    except (ValueError, TypeError) as exc:
        # The reply stays generic (the sender is not authenticated yet), but the operator must be able to see WHY GitHub got a
        # 400: an unmapped repository, a payload URL whose path does not match the mapping, a malformed payload.
        a.logger.warning('Webhook delivery rejected (400) for %s at %s: %s', _sender_repository(body, headers),
                         clean_path(target)[:80], str(exc)[:160] or type(exc).__name__)
        return 400, 'Invalid or unmapped delivery'
    except ConnectionError:
        a.logger.warning('Webhook delivery for %s refused (503): the mapped server is disconnected', _sender_repository(body, headers))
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


FOLLOW_INTERVAL = 4                  # seconds between checks of a Global's update job
FOLLOW_LIMIT = 45 * 60               # an update (install + build) that runs longer is left to the Global's own history


def _remote_error(result):
    body = result.get('body') if isinstance(result.get('body'), dict) else {}
    text = body.get('error') if isinstance(body.get('error'), str) else ''
    return text[:240]


async def follow_remote_job(server, job_id, call=None, sleep=None, clock=time.monotonic):
    """Wait for a Global's update job and return (result, message) for the Local's delivery record.

    The Local only knew "dispatched" before, so a deploy that failed on the Global looked like a success here."""
    call = call or (lambda payload: asyncio.to_thread(remote, server, payload))
    sleep = sleep or asyncio.sleep
    deadline, failures = clock() + FOLLOW_LIMIT, 0
    while clock() < deadline:
        await sleep(FOLLOW_INTERVAL)
        try:
            # The largest offset the job route accepts: status only, no log lines.
            reply = await call({'kind': 'http', 'method': 'GET', 'path': '/api/manage/jobs/' + job_id + '?since=999999999'})
        except (TransportError, ValueError, OSError):
            reply = None
        if isinstance(reply, dict) and reply.get('status') == 404:
            return 'dispatched', 'Forwarded to ' + server['name'] + '; its job record is gone (check its webhook history)'
        body = reply.get('body') if isinstance(reply, dict) and isinstance(reply.get('body'), dict) else {}
        data = body.get('data') if isinstance(body.get('data'), dict) else {}
        status, outcome = data.get('status'), data.get('result') or {}
        if not isinstance(reply, dict) or reply.get('status') != 200 or status not in ('running', 'done', 'failed'):
            # Unreachable, or an answer that is not a job status: never wait on it for the whole limit.
            failures += 1
            if failures >= 5:
                return 'dispatched', 'Forwarded to ' + server['name'] + '; its result could not be read (check its webhook history)'
            continue
        failures = 0
        if status == 'running':
            continue
        if status == 'done':
            info = outcome.get('data') or {}
            if info.get('skipped'):
                return 'skipped', 'On ' + server['name'] + ': ' + str(info.get('message') or 'auto update is off')[:200]
            return 'updated', 'On ' + server['name'] + ': ' + str(info.get('message') or 'updated')[:200]
        if status == 'failed':
            return ('busy' if outcome.get('code') == 'busy' else 'failed'), 'On ' + server['name'] + ': ' + str(outcome.get('error') or 'the update failed')[:220]
    return 'dispatched', 'Forwarded to ' + server['name'] + '; still running after 45 minutes (check its webhook history)'


_TASKS = set()
RETRY_LIMIT = 3600                   # how long a push waits for a busy service or a server that cannot be reached
BUSY_INTERVAL, OFFLINE_INTERVAL = 10, 30
OFFLINE = {'unavailable', 'refused', 'dns', 'network', 'timeout'}        # the destination runs a delivery once, however often it arrives


def retry_after(exc):
    """Seconds until a delivery that failed with `exc` is worth another try, or None when trying again cannot help."""
    if type(exc).__name__ == 'ServiceBusyError':
        return BUSY_INTERVAL
    if isinstance(exc, TransportError) and getattr(exc, 'code', '') in OFFLINE:
        return OFFLINE_INTERVAL
    return None


async def process(a, store, delivery, sleep=None, clock=time.monotonic):
    """Run one accepted delivery. A push that arrives while its service is being updated, or while its server is offline for a
    moment, waits and is run then: dropping it left the site on the previous code until somebody pushed again."""
    sleep = sleep or asyncio.sleep
    give_up, event = clock() + RETRY_LIMIT, None
    while True:
        with store.db() as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT * FROM seen WHERE scope=\'webhook\' AND nonce=? AND state=\'pending\'', (delivery,)).fetchone()
            if not row:
                return
            db.execute('UPDATE seen SET state=\'running\' WHERE scope=\'webhook\' AND nonce=?', (delivery,))
        data = json.loads(row['result']); mapping = data['route']
        ref, commit = (data.get('payload') or {}).get('ref'), (data.get('payload') or {}).get('after')
        job_id = server = None
        try:
            server = store.server(mapping['server_id'])
            if server['local']:
                service = a.get_service_by_name(mapping['service'])
                try:
                    actual = clone_repository((service or {}).get('repo_url') or '')
                except ValueError:
                    actual = None
                if not service or service['branch'] != mapping['branch'] or (actual or '').lower() != mapping['repository'].lower():
                    raise ValueError('Local service/branch no longer matches mapping')
                if not service.get('auto_update', 1):
                    raise Skipped('auto update is turned off for this service')
                import ats_oplog
                with ats_oplog.operation(a, 'webhook.deliver', mapping['service'], {'ref': ref, 'commit': commit, 'delivery': delivery, 'branch': mapping['branch']},
                                         dict(ats_oplog.WEBHOOK, name='Push to ' + mapping['repository'])):
                    await asyncio.to_thread(a.service_git_update, mapping['service'], service, a._logger_log)
                result = {'updated': True}
            else:
                result = await asyncio.to_thread(remote, server, {'kind': 'http', 'method': 'POST',
                    'path': '/api/manage/services/'+mapping['service']+'/action',
                    'body': {'action': 'update'}, 'delivery': delivery, 'actor': {'kind': 'webhook', 'name': 'Push to ' + mapping['repository'], 'via': 'webhook'},
                    'repository': mapping['repository'], 'branch': mapping['branch'],
                    'ref': ref, 'commit': commit})
                if result.get('status', 500) >= 400:
                    reason = _remote_error(result)
                    raise ValueError(server['name'] + ' refused the update' + (': ' + reason if reason else f" (HTTP {result.get('status')})"))
                body = result.get('body') if isinstance(result.get('body'), dict) else {}
                job_id = (body.get('data') or {}).get('job_id') if isinstance(body.get('data'), dict) else None
                result = {'dispatched': True, 'job_id': job_id}
            status = 'updated' if server['local'] else 'dispatched'
        except Skipped as skipped:
            status, result = 'skipped', {'skipped': str(skipped)}
        except Exception as exc:
            wait = retry_after(exc)
            if wait and clock() < give_up:
                if event is None:
                    where = 'its server is reachable again' if wait == OFFLINE_INTERVAL else 'the update already running has finished'
                    event = a.record_webhook_event(mapping['service'], 'push', ref, commit, 'accepted',
                                                   'Waiting until ' + where, delivery=delivery, signature='verified')
                with store.db() as db:                     # pending again: a restart while waiting picks it up too
                    db.execute("UPDATE seen SET state='pending' WHERE scope='webhook' AND nonce=? AND state='running'", (delivery,))
                await sleep(wait)
                continue
            status = 'busy' if type(exc).__name__ == 'ServiceBusyError' else 'failed'
            # Do not blindly retry an operation whose result may be ambiguous.
            result = {'error': failure_reason(a, exc)}
            a.logger.warning('Webhook delivery %s for %s failed: %s', delivery, mapping.get('service'), result['error'])
        break
    nonces = [delivery] + ([data['fingerprint']] if data.get('fingerprint') else [])        # the delivery row and its content-fingerprint twin
    with store.db() as db:
        db.execute('UPDATE seen SET state=?,result=? WHERE scope=\'webhook\' AND nonce IN (%s)' % ','.join('?' * len(nonces)), (status, json.dumps(result), *nonces))
    message = ('Forwarded to ' + server['name'] + '; waiting for its update to finish') if status == 'dispatched' and job_id else json.dumps(result)[:500]
    if event is None:
        event = a.record_webhook_event(mapping['service'], 'push', ref, commit, status, message, delivery=delivery, signature='verified')
    else:
        a.update_webhook_event(event, status, message)
    if status == 'dispatched' and job_id and isinstance(job_id, str) and re.fullmatch('[0-9a-f]{16}', job_id):
        final, text = await follow_remote_job(server, job_id)
        a.update_webhook_event(event, final, text)
        with store.db() as db:
            db.execute('UPDATE seen SET state=? WHERE scope=\'webhook\' AND nonce IN (%s)' % ','.join('?' * len(nonces)), (final, *nonces))


async def recover(a):
    """Run deliveries that were accepted but not started before a restart. Each runs as its own task: a delivery that
    waits for a Global's update must never hold up the daemon (and its webhook listener) while it starts."""
    store = Store()
    # An interrupted running delivery has an uncertain outcome and requires operator inspection.
    with store.db() as db:
        db.execute('UPDATE seen SET state=\'interrupted\' WHERE scope=\'webhook\' AND state=\'running\'')
        rows = db.execute('SELECT nonce,result FROM seen WHERE scope=\'webhook\' AND state=\'pending\'').fetchall()

    async def one(nonce):
        try:
            await process(a, store, nonce)
        except Exception as exc:
            # One unreadable or failing delivery must not affect the others. It is marked failed so an operator can see and retry it.
            a.logger.warning('Webhook delivery %s could not be recovered: %s', str(nonce)[:40], type(exc).__name__)
            with store.db() as db:
                db.execute("UPDATE seen SET state='failed', result=? WHERE scope='webhook' AND nonce=?",
                           (json.dumps({'error': 'could not be recovered after a restart: ' + type(exc).__name__}), nonce))

    tasks = getattr(a, '_WEBHOOK_TASKS', None)
    if tasks is None:
        tasks = _TASKS                              # asyncio itself keeps only a weak reference to a running task
    for row in rows:
        try:
            data = json.loads(row['result'])
            if row['nonce'] != data['delivery']:
                continue                       # the content-fingerprint twin of a delivery, not a delivery of its own
        except (ValueError, TypeError, KeyError) as exc:
            a.logger.warning('Webhook delivery %s could not be recovered: %s', str(row['nonce'])[:40], type(exc).__name__)
            with store.db() as db:
                db.execute("UPDATE seen SET state='failed', result=? WHERE scope='webhook' AND nonce=?",
                           (json.dumps({'error': 'could not be recovered after a restart: ' + type(exc).__name__}), row['nonce']))
            continue
        task = asyncio.create_task(one(row['nonce']))
        tasks.add(task)
        task.add_done_callback(tasks.discard)
