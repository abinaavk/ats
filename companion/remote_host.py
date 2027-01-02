"""Private stdin adapter invoked only by the authenticated ATS Global API.

No network listener, session or credential bypass is exposed by this executable.
The allowlist excludes authentication, device settings, registry, and arbitrary URLs.
"""
import json
import os
import re
import sys
import time
from urllib.parse import urlsplit
import warm

RAW = None                      # the request, when it was read below
if __name__ == '__main__' and sys.argv[1:] != ['--check']:
    # A question is answered by the program that is ready, if there is one (warm.py), before anything else is loaded here.
    RAW = sys.stdin.buffer.read(warm.LIMIT + 1)
    try:
        asked = json.loads(RAW)
        asked = isinstance(asked, dict) and asked.get('method') == 'GET' and not asked.get('job') and not asked.get('delivery') and asked
    except ValueError:
        asked = None
    if asked:
        try:
            said = warm.ask('adapter', [sys.executable, os.path.abspath(__file__)], asked, 55)
        except TimeoutError:
            sys.exit('adapter-error: TimeoutError')
        if said:
            sys.stdout.buffer.write(said)
            sys.exit(0)
        warm.ready('adapter', [sys.executable, os.path.abspath(__file__)])
import cluster_support


def allowed(path):
    return (path in ('/api/overview', '/api/host', '/api/logs', '/api/database', '/api/stats', '/api/audit') or
            path.startswith('/api/manage/') or path.startswith('/api/docker/'))


def dispatch(value):
    path = value.get('path', '')
    method = value.get('method')
    u = urlsplit(path)
    if u.scheme or u.netloc or u.fragment or not allowed(u.path) or method not in ('GET','POST','PUT','PATCH','DELETE'):
        raise ValueError('Unsupported remote route')
    import app as host
    job = value.get('job') if method != 'GET' and not value.get('delivery') else None
    if job is None:
        return _answer(host, value, u, path, method, None)
    # A change asked for by a Monitor that knows jobs (docs/jobs.md). The same id is never carried out twice.
    until = value.get('until')
    if not isinstance(job, str) or not host.manage_api.JOB_ID_RE.fullmatch(job) or not isinstance(until, (int, float)):
        raise ValueError('Invalid job')
    known = _known(host.manage_api, job)
    if known:
        return dict(known, job=job)
    if time.time() > until:
        return {'status': 410, 'job': job, 'body': {'ok': False, 'code': 'expired', 'error': 'This was asked for too long ago, so it was not done. Ask again.'}}
    answer = _answer(host, value, u, path, method, job)
    _remember(host.manage_api, job, answer)
    return dict(answer, job=job)


def _known(manage, job):
    """What was answered to this job before, or that it is running, or None if it never arrived."""
    meta = manage._read_meta(job)
    if not meta:
        return None
    try:
        with open(manage._job_path(job, 'reply.json')) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {'status': 202, 'body': {'ok': True, 'data': {'job_id': job, 'op': meta['op'], 'name': meta['name'], 'pending': True}}}


def _remember(manage, job, answer):
    meta = manage._read_meta(job)
    if meta and answer['status'] != 202 and meta['op'] not in manage.SHOWN_ONCE:
        manage._write_json(manage._job_path(job, 'reply.json'), answer)


def _answer(host, value, u, path, method, job):
    from werkzeug.exceptions import HTTPException
    with host.app.test_request_context(path, method=method, json=value.get('body'),
                                       headers={'X-Requested-With':'ats-monitor'}):
        import access
        access.g.job = job                                   # taken by manage_api.start_job
        access.g.actor = _actor(value.get('actor'))          # who the Monitor says is asking, for this server's own log
        adapter = host.app.url_map.bind('localhost')
        try:
            endpoint, arguments = adapter.match(u.path, method=method)
        except HTTPException:
            # A newer Monitor asks for something this version does not have. Said as an answer, so the page can say "update ATS".
            return {'status': 422, 'body': {'ok': False, 'code': 'unsupported', 'error': 'ATS on this server is too old for this. Update it in Settings, Servers.'}}
        if endpoint.startswith(('security.', 'cluster.')):
            raise ValueError('Forbidden remote route')
        if value.get('delivery'):
            return deliver(host, value, u.path, method, arguments)
        # Route validators remain in use; browser authentication is deliberately outside
        # this private subprocess and is enforced at the signed HTTPS boundary.
        for guard in host.app.before_request_funcs.get(endpoint.split('.')[0], []):
            error = guard()
            if error:
                response = host.app.make_response(error)
                return {'status':response.status_code, 'body':response.get_json()}
        try:
            returned = host.app.view_functions[endpoint](**arguments)
        except Exception as error:
            try:
                # A blueprint error handler returns a (body, status) tuple, not a Response.
                returned = host.app.handle_user_exception(error)
            except Exception:
                returned = ({'ok': False, 'error': 'Operation failed on this server'}, 500)
        response = host.app.make_response(returned)
        if not response.is_json:
            raise ValueError('Only JSON remote routes are supported')
        return {'status':response.status_code, 'body':response.get_json()}


def _actor(value):
    """The person, key or push the Monitor named in its signed request. An older Monitor names nobody."""
    if not isinstance(value, dict) or not all(isinstance(value.get(k), str) for k in ('kind', 'name')):
        return {'kind': 'system', 'name': 'Monitor', 'via': 'monitor'}
    return {'kind': value['kind'][:20], 'name': value['name'][:80], 'via': str(value.get('via') or '')[:40]}


def _repository(url):
    """owner/name of a repository URL on any Git host, including one with a token or a redacted one (https://***@github.com/...)."""
    try:
        return cluster_support.clone_repository(url)
    except ValueError:
        return None


def _refusal(status, message):
    return {'status': status, 'body': {'ok': False, 'error': message}}


def deliver(host, value, path, method, arguments):
    """A push the Local or the Monitor verified and forwarded: check it still matches this server's service, then start a
    `webhook.deliver` job (it records the delivery here and runs the normal update). Replays return the first answer."""
    if method != 'POST' or not re.fullmatch(r'/api/manage/services/[A-Za-z0-9_-]{1,64}/action', path) or value.get('body') != {'action': 'update'}:
        raise ValueError('Invalid deployment request')
    delivery = value['delivery']
    if not isinstance(delivery, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,100}', delivery):
        raise ValueError('Invalid deployment request')
    name = arguments['name']
    manage = host.manage_api
    try:
        service = manage.ats_call('services.get', {'name': name})
    except manage.ApiError as error:
        if error.code == 'notfound':
            return _refusal(404, f'This server has no service named {name}; fix the webhook mapping on the Local')
        return _refusal(manage.HTTP_STATUS.get(error.code, 500), 'ATS on this server could not read the service: ' + str(error.error)[:200])
    actual = _repository(service.get('repo_url', ''))
    wanted = str(value.get('repository') or '')
    if not actual or actual.lower() != wanted.lower():
        return _refusal(409, f'The mapping is for {wanted}, but {name} on this server deploys {actual or "a repository without an owner/name address"}')
    if service.get('branch') != value.get('branch'):
        return _refusal(409, f"The mapping tracks branch {value.get('branch')}, but {name} on this server deploys {service.get('branch')}")
    commit, ref = value.get('commit'), value.get('ref')
    args = {'name': name, 'delivery': delivery}
    if isinstance(commit, str) and re.fullmatch(r'[0-9a-f]{40,64}', commit):
        args['commit'] = commit
        if value.get('exact') is True:
            args['exact'] = True            # the checks of this commit passed, not of what was pushed after it
    if isinstance(ref, str) and len(ref) <= 200:
        args['ref'] = ref
    store = cluster_support.Store()
    with store.db() as db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute("SELECT result FROM seen WHERE scope='deployment' AND nonce=?", (delivery,)).fetchone()
        if row:
            return json.loads(row['result']) if row['result'] else _refusal(409, 'Delivery outcome unknown; inspect Global jobs')
        db.execute("INSERT INTO seen VALUES(?,?,0,'running',NULL)", ('deployment', delivery))
    try:
        # A lock of its own: a push that arrives while another job runs for this service is queued (ATS waits for the running
        # update, then runs it), not refused.
        job = manage.start_job('webhook.deliver', name, args, lock='push:' + delivery)
        result = {'status': 202, 'body': {'ok': True, 'data': {'job_id': job, 'op': 'webhook.deliver', 'name': name}}}
    except manage.ApiError as error:
        result = _refusal(manage.HTTP_STATUS.get(error.code, 500), str(error.error)[:300])
    except Exception:
        # The job never started (disk full, permissions...): drop the 'running' marker so a redelivery can try again,
        # instead of answering "outcome unknown" to that delivery for good.
        with store.db() as db:
            db.execute("DELETE FROM seen WHERE scope='deployment' AND nonce=? AND state='running'", (delivery,))
        raise
    with store.db() as db:
        db.execute("UPDATE seen SET state='done',result=? WHERE scope='deployment' AND nonce=?", (json.dumps(result), delivery))
    return result


def check():
    """Self-test the adapter exactly as the Global daemon runs it; print one JSON report.

    Messages here are written by this program and name only modules, paths and
    settings. They never include a key, a signature or a remote response.
    """
    problems, notes = [], []
    try:
        import flask  # noqa: F401
    except ImportError:
        problems.append(f"Python module 'flask' is missing for {sys.executable}; install it "
                        "(apt-get install python3-flask, or pip install -r requirements-adapter.txt)")
    else:
        try:
            import psutil  # noqa: F401
        except ImportError:
            notes.append("optional module 'psutil' is not installed; host metrics will be limited")
    if not problems:
        try:
            import app as host
        except ImportError as exc:
            missing = getattr(exc, 'name', None) or 'unknown'
            problems.append(f"Monitor could not start: Python module '{missing}' is missing for {sys.executable}")
        except Exception as exc:
            problems.append(f'Monitor could not start: {type(exc).__name__} while importing app.py; check ATS_SECURITY_DB and ATS_MODULE_DIR')
        else:
            try:
                host.manage_api.jobs_dir()
            except Exception as exc:
                problems.append('ATS_MONITOR_JOBS_DIR is not usable: ' + str(getattr(exc, 'error', None) or type(exc).__name__)[:160])
            try:
                host.manage_api.ats_call('services.list', {}, timeout=40)
            except Exception as exc:
                problems.append('The ATS CLI could not list services (check ATS_CLI, ATS_CONFIG_FILE and ATS_HOME): '
                                + str(getattr(exc, 'error', None) or type(exc).__name__)[:160])
    return {'ok': not problems, 'python': sys.executable, 'problems': problems, 'notes': notes}


if __name__ == '__main__':
    # Only this subprocess is headless; importing remote_host elsewhere changes nothing.
    os.environ['ATS_MONITOR_HEADLESS'] = '1'
    result_fd = os.dup(sys.stdout.fileno())
    os.dup2(sys.stderr.fileno(), sys.stdout.fileno())
    if sys.argv[1:] == ['--check']:
        report = check()
        with os.fdopen(result_fd, 'w') as output:
            output.write(json.dumps(report))
        sys.exit(0 if report['ok'] else 2)
    try:
        if len(RAW)>cluster_support.MAX_BODY:
            raise ValueError('Request too large')
        result = dispatch(json.loads(RAW))
        with os.fdopen(result_fd, 'w') as output:
            output.write(json.dumps(result))
    except Exception as exc:
        # One safe line for the Global's diagnostics: never the message of an arbitrary error.
        name = getattr(exc, 'name', None)
        detail = f": No module named '{name}'" if isinstance(exc, ImportError) and isinstance(name, str) else ''
        sys.stderr.write(f'adapter-error: {type(exc).__name__}{detail}\n')
        sys.exit(1)
