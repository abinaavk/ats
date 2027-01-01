"""What a site does besides answering visitors: workers (programs that always run beside it, such as a queue worker) and scheduled
tasks (commands that run at set times). See docs/background.md.

A worker is a systemd unit of its own, SERVICE.JOB.service, bound to the site's unit: it starts, stops and restarts with it, so whatever
switches a site off (a move, a live copy, Stop) switches its workers off too. Its unit is made from the site's unit as it is on the disk, with
the same user, environment and limits.

A task is a unit too, started by the ATS daemon when its time comes, never by systemd: only ATS knows whether this server is the one that
serves the site. Its next time is moved on before it starts, so a time runs at most once. When a site changes servers, a time that falls into
the change is left out rather than run twice.
"""
import asyncio
import contextlib
import datetime
import functools
import json
import os
import re
import shlex
import shutil
import subprocess
import time
import zoneinfo

import ats_apps
import ats_manage_runtime as runtime

JOB_RE = re.compile(r'[a-z0-9][a-z0-9-]{0,30}')
MAX_JOBS = 20
LATE = 15 * 60                      # a time that passed while ATS restarted still runs; an older one is missed
KEEP = 50                           # runs remembered per task
MAX_MINUTES = 24 * 60
BEAT = 2
OPS = {'background.list', 'background.save', 'background.delete', 'background.action', 'background.preview'}
ACTIONS = {'worker': ('start', 'stop', 'restart'), 'task': ('run', 'cancel', 'pause', 'resume')}
OURS = {'ExecStart', 'ExecStartPre', 'ExecStartPost', 'ExecStop', 'ExecStopPost', 'ExecReload', 'Type', 'StandardOutput', 'StandardError', 'SyslogIdentifier', 'Restart', 'RestartSec',
        'StartLimitInterval', 'StartLimitBurst', 'TimeoutStartSec', 'KillSignal', 'PIDFile'}
FIELDS = ('kind', 'command', 'enabled', 'schedule', 'timezone', 'timeout_minutes', 'catch_up', 'next_run')


# ── times: five fields as in cron, in a time zone ──────────────────────────
RANGES = (('minute', 0, 59), ('hour', 0, 23), ('day of the month', 1, 31), ('month', 1, 12), ('day of the week', 0, 7))
NAMES = {3: 'jan feb mar apr may jun jul aug sep oct nov dec'.split(), 4: 'sun mon tue wed thu fri sat'.split()}
SHORT = {'@hourly': '0 * * * *', '@daily': '0 0 * * *', '@midnight': '0 0 * * *', '@weekly': '0 0 * * 0', '@monthly': '0 0 1 * *', '@yearly': '0 0 1 1 *'}


def cron(text):
    """'30 6 * * 1-5' as (five sets, day of the month is free, day of the week is free)."""
    if not isinstance(text, str) or len(text) > 200:
        raise ValueError('A schedule has five fields, such as 30 6 * * *')
    fields = SHORT.get(text.strip().lower(), text).split()
    if len(fields) != 5:
        raise ValueError('A schedule has five fields: minute, hour, day of the month, month and day of the week, such as 30 6 * * *')
    out = []
    for i, (field, (label, low, high)) in enumerate(zip(fields, RANGES)):
        found = set()
        for part in field.lower().split(','):
            match = re.fullmatch(r'(\*|\w+)(?:-(\w+))?(?:/(\d{1,2}))?', part)
            if not match:
                raise ValueError(f'"{part}" is not a {label}')
            first, last, step = match.groups()

            def number(value):
                if value in NAMES.get(i, ()):
                    return NAMES[i].index(value) + (1 if i == 3 else 0)
                if not value.isdigit() or not low <= int(value) <= high:
                    raise ValueError(f'"{value}" is not a {label} ({low} to {high})')
                return int(value)
            if first == '*':
                if last:
                    raise ValueError(f'"{part}" is not a {label}')
                start, end = low, high
            else:
                start = number(first)
                end = number(last) if last else high if step else start
            if step == '0' or end < start:
                raise ValueError(f'"{part}" is not a {label}')
            found |= set(range(start, end + 1, int(step or 1)))
        out.append(found)
    if 7 in out[4]:
        out[4] = (out[4] | {0}) - {7}
    return out, fields[2].startswith('*'), fields[4].startswith('*')


@functools.lru_cache(maxsize=256)
def _canonical(name):
    """Browsers still say Asia/Calcutta. Ubuntu 24.04 keeps such older names in a package of their own, but lists what they stand for."""
    for folder in zoneinfo.TZPATH:
        if os.path.isfile(os.path.join(folder, name)):
            return name
    for folder in zoneinfo.TZPATH:
        with contextlib.suppress(OSError), open(os.path.join(folder, 'tzdata.zi'), encoding='utf-8') as stream:
            for line in stream:
                if line.startswith('L ') and line.split()[2:] == [name]:
                    return line.split()[1]
    return {'Asia/Calcutta': 'Asia/Kolkata', 'Asia/Katmandu': 'Asia/Kathmandu', 'Asia/Rangoon': 'Asia/Yangon', 'Asia/Saigon': 'Asia/Ho_Chi_Minh', 'Europe/Kiev': 'Europe/Kyiv'}.get(name, name)


def zone(name):
    if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_+/-]{0,63}', name):
        raise ValueError('Unknown time zone')
    try:
        return zoneinfo.ZoneInfo(_canonical(name))
    except (zoneinfo.ZoneInfoNotFoundError, ValueError, OSError):
        raise ValueError(f'This server does not know the time zone {name}') from None


def next_after(text, tz, after):
    """The first time after `after` (seconds) that fits, or None when there is none in five years (30 February).
    A time that the clock skips in spring runs when the clock has jumped; one it repeats in autumn runs once, unless it is an hourly one."""
    (minutes, hours, days, months, weekdays), any_day, any_weekday = cron(text)
    where = zone(tz)
    at = lambda t: datetime.datetime.fromtimestamp(t, where)
    hourly = len(hours) == 24

    def day_fits(day):
        in_month, in_week = day.day in days, (day.weekday() + 1) % 7 in weekdays
        return day.month in months and ((in_month or in_week) if not any_day and not any_weekday else in_month and in_week)
    t = (int(after) // 60 + 1) * 60
    end = t + 5 * 366 * 86400
    before = at(t - 60)
    while t < end:
        now = at(t)
        jumped = now.replace(tzinfo=None) - before.replace(tzinfo=None) - datetime.timedelta(seconds=t - before.timestamp())
        if jumped > datetime.timedelta(0) and not hourly:                      # what fell into the hour that was skipped
            gone = now.replace(tzinfo=None) - jumped
            while gone < now.replace(tzinfo=None):
                if day_fits(gone) and gone.hour in hours and gone.minute in minutes:
                    return t
                gone += datetime.timedelta(minutes=1)
        before = now
        if not day_fits(now) or now.hour not in hours or (now.fold and not hourly):
            t += (60 - now.minute) * 60                                       # to the next full hour there, wherever that is here
        elif now.minute not in minutes:
            t += 60
        else:
            return t
    return None


def preview(a, args):
    times, t = [], time.time()
    for _ in range(5):
        t = next_after(args.get('schedule'), args.get('timezone') or 'UTC', t)
        if t is None:
            break
        times.append(t)
    if not times:
        raise ValueError('This schedule never comes')
    return {'next': times}


# ── the records ────────────────────────────────────────────────────────────
@contextlib.contextmanager
def _db(a):
    import ats_operations
    with ats_operations.connection(a) as c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS background_jobs (service TEXT, name TEXT, kind TEXT, command TEXT, enabled INTEGER DEFAULT 1, schedule TEXT, timezone TEXT,
          timeout_minutes INTEGER, catch_up INTEGER DEFAULT 0, next_run REAL, created REAL, PRIMARY KEY(service, name));
        CREATE TABLE IF NOT EXISTS background_runs (id INTEGER PRIMARY KEY, service TEXT, name TEXT, started REAL, finished REAL, status TEXT, code INTEGER, how TEXT, note TEXT, boot TEXT);
        CREATE INDEX IF NOT EXISTS background_runs_job ON background_runs(service, name, id);''')
        yield c


def jobs(a, service=None):
    with _db(a) as c:
        return [dict(r) for r in c.execute('SELECT * FROM background_jobs' + (' WHERE service=?' if service else '') + ' ORDER BY service, kind DESC, name', (service,) if service else ())]


def _job(a, service, name):
    found = next((j for j in jobs(a, service) if j['name'] == name), None)
    if not found:
        raise a.ServiceOpError('There is no such job', 'notfound')
    return found


def _run(a, job, status, how, note=None):
    """Write a run down. Returns its id."""
    now = time.time()
    with _db(a) as c:
        ident = c.execute('INSERT INTO background_runs(service,name,started,finished,status,how,note,boot) VALUES (?,?,?,?,?,?,?,?)',
                          (job['service'], job['name'], now, None if status == 'running' else now, status, how, note, _boot())).lastrowid
        c.execute('DELETE FROM background_runs WHERE service=? AND name=? AND id NOT IN (SELECT id FROM background_runs WHERE service=? AND name=? ORDER BY id DESC LIMIT ?)',
                  (job['service'], job['name']) * 2 + (KEEP,))
    return ident


def _finish(a, ident, status, code=None, note=None, at=None):
    with _db(a) as c:
        return c.execute("UPDATE background_runs SET status=?,code=?,note=COALESCE(?,note),finished=? WHERE id=? AND status='running'", (status, code, note, at or time.time(), ident)).rowcount == 1


def _running(a, service=None, name=None):
    with _db(a) as c:
        return [dict(r) for r in c.execute("SELECT * FROM background_runs WHERE status='running'" + (' AND service=?' if service else '') + (' AND name=?' if name else ''),
                                           tuple(x for x in (service, name) if x))]


# ── the units ──────────────────────────────────────────────────────────────
def outcome(unit):
    """Where a task's unit writes how it ended. systemd itself forgets that as soon as a unit has ended well."""
    return os.path.join(os.environ.get('ATS_JOBS_RUN') or '/run/ats-jobs', unit)


def unit_name(job):
    return f"{job['service']}.{job['name']}"


def log_name(name):
    return f'job-{name}.log'


def _directives(text):
    """[(section, line)] of a unit file, a line and its continuations as one."""
    section, out, held = '', [], ''
    for line in text.splitlines():
        if held or line.rstrip().endswith('\\'):
            held += line.rstrip().removesuffix('\\') + ' '
            if line.rstrip().endswith('\\'):
                continue
            line, held = held.strip(), ''
        if re.fullmatch(r'\s*\[\w+\]\s*', line):
            section = line.strip()[1:-1]
        elif line.strip() and not line.lstrip().startswith(('#', ';')):
            out.append((section, line.strip()))
    return out


def unit_text(a, s, job, main):
    """The unit of a job, from the text of the site's own unit."""
    directory, _ = runtime.paths(a, s)
    words, unit, service = ats_apps.command(job['command']), s['name'] + '.service', unit_name(job)
    keep, start = [], ''
    for section, line in _directives(main):
        key, _, value = line.partition('=')
        if section != 'Service':
            continue
        if key.strip() == 'ExecStart':
            start = value.strip()
        elif key.strip() not in OURS and not re.match(r'Environment="?(PORT|PATH)=', line):
            keep.append(line)
    before = []
    if s['runtime'] in ats_apps.CONTAINERS:
        given = shlex.split(start)
        docker = given[0]
        for option in ('--publish', '--name'):
            if option in given:
                at = given.index(option)
                del given[at:at + 2]
        if s['runtime'] == 'compose':                          # the part that answers visitors, once more, with another command
            import ats_compose
            given = given[:given.index('up')] + ['run', '--rm', '--no-deps', '-T', '--name', 'ats-' + service, (ats_compose.read(a, s) or {'x-ats': {'web': 'web'}})['x-ats']['web']]
        else:
            given[2:2] = ['--name', 'ats-' + service]
        command = ats_apps.quoted(given + words)
        quiet = lambda words: f'-/bin/sh -c "{docker} {words} ats-{service} >/dev/null 2>&1"'       # what docker says here does not belong in the job's log
        before = ['ExecStartPre=' + quiet('rm -f')]
        # systemd runs no ExecStop for a task that has not ended. There its docker client goes at once, and then the container is stopped properly.
        before += ['ExecStop=' + quiet('stop -t 20')] if job['kind'] == 'worker' else ['KillSignal=SIGKILL', 'ExecStopPost=' + quiet('stop -t 20')]
    else:
        command = '/usr/bin/env ' + ats_apps.quoted(words)
        keep.append(f'Environment="PATH={ats_apps.search_path(s, directory)}"')
    log = os.path.join(directory, 'logs', log_name(job['name']))
    out = ['[Unit]', f"Description={s['name']}: {job['name']} [ATS]", f'After={unit}']
    if job['kind'] == 'worker':
        out += [f'BindsTo={unit}', 'StartLimitIntervalSec=0']
        how = ['Type=simple', 'Restart=always', 'RestartSec=5']
    else:
        # Bound to nothing: every tie systemd has would also start a running task over when the site restarts, so it would run twice.
        # ATS starts it only while the site is up here, and stops it when it stops the site (cancel).
        how = ['Type=oneshot', f"TimeoutStartSec={job['timeout_minutes'] * 60 if job['timeout_minutes'] else 'infinity'}"]
        before.append("ExecStopPost=+/bin/sh -c 'echo $$SERVICE_RESULT $$EXIT_CODE $$EXIT_STATUS > " + outcome(service) + "'")
    out += ['', '[Service]'] + how + keep + before + ['ExecStart=' + command, f'StandardOutput=append:{log}', f'StandardError=append:{log}', f'SyslogIdentifier={service}']
    if job['kind'] == 'worker':
        out += ['', '[Install]', f'WantedBy={unit}']
    return '\n'.join(out) + '\n'


def sync(a, name):
    """Bring the units of a service's jobs in line with its own unit. ATS calls this whenever it starts or restarts a service."""
    mine = jobs(a, name)
    if not mine:
        return False
    s = runtime.row(a, name)
    try:
        with open(a._unit_path(name)) as stream:
            main = stream.read()
    except OSError:
        return False
    changed = False
    for job in mine:
        path, text = a._unit_path(unit_name(job)), unit_text(a, s, job, main)
        try:
            with open(path) as stream:
                same = stream.read() == text
        except OSError:
            same = False
        if not same:
            runtime.atomic(path, text, 0o644)
            changed = True
    if changed:
        a.run_root(['systemctl', 'daemon-reload'])
    for job in mine:
        link = os.path.join(os.path.dirname(a._unit_path(name)), f"{name}.service.wants", unit_name(job) + '.service')
        if job['kind'] == 'worker' and bool(job['enabled']) != os.path.islink(link):
            a.run_root(['systemctl', 'enable' if job['enabled'] else 'disable', unit_name(job) + '.service'])
    return changed


def _remove(a, job):
    unit = unit_name(job) + '.service'
    problem = runtime.tolerant(['systemctl', 'disable', '--now', unit], 'Stopping ' + unit, 120)
    if problem and problem is not runtime.MISSING:
        raise a.ServiceOpError(problem)
    with contextlib.suppress(FileNotFoundError):
        os.unlink(a._unit_path(unit_name(job)))


def forget(a, name):
    """The service is being deleted."""
    for job in jobs(a, name):
        _remove(a, job)
        if shutil.which('docker'):
            runtime.tolerant(['docker', 'rm', '-f', 'ats-' + unit_name(job)], 'Removing a container', 60)
    with _db(a) as c:
        c.execute('DELETE FROM background_jobs WHERE service=?', (name,))
        c.execute('DELETE FROM background_runs WHERE service=?', (name,))


def show(units):
    """{unit: {property: value}} from systemd, for units that may not exist."""
    if not units:
        return {}
    from ats_api import command
    names = [u + '.service' for u in units]
    done = command(['systemctl', 'show', '--property=Id,ActiveState,SubState,ExecMainStatus,NRestarts,MemoryCurrent'] + names, timeout=20)
    out = {}
    for block in done.stdout.split('\n\n'):
        fields = dict(line.split('=', 1) for line in block.splitlines() if '=' in line)
        if fields.get('Id'):
            out[fields['Id'].removesuffix('.service')] = fields
    return out


# ── running tasks ──────────────────────────────────────────────────────────
def elsewhere(a, name):
    """Why this server does not run the jobs of a service, or None when it does."""
    import ats_balance
    import ats_copies
    import ats_move
    away = ats_move.asleep(a, name)
    if away:
        return ats_move.why(away, name)
    mine = ats_balance.shared(a).get(name)
    if mine and mine.get('role') != 'owner':
        return 'This is a load-balanced copy. Jobs run on the main server only, so that nothing is done twice.'
    copy = ats_copies.of(a, name)
    if copy and not ats_copies.allowed(copy):
        return 'This server was away and waits to hear that the live copy did not take over. The jobs go on after that.'
    return None


def _log(a, s, job, text):
    path = os.path.join(runtime.paths(a, s)[0], 'logs', log_name(job['name']))
    with contextlib.suppress(OSError):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o640)
        with os.fdopen(fd, 'a') as stream:
            stream.write(f"── {time.strftime('%Y-%m-%d %H:%M:%S')} {text}\n")
        shutil.chown(path, user=a.SERVICE_USER, group=a.SERVICE_GROUP)


def start(a, s, job, how):
    """Start a task now. Returns the id of its run."""
    sync(a, s['name'])
    unit = unit_name(job)
    os.makedirs(os.path.dirname(outcome(unit)), mode=0o700, exist_ok=True)
    with contextlib.suppress(FileNotFoundError):
        os.unlink(outcome(unit))                                              # of the run before
    ident = _run(a, job, 'running', how)
    _log(a, s, job, 'Started by ' + {'schedule': 'its schedule', 'late': 'its schedule, late'}.get(how, how))
    subprocess.run(['systemctl', 'reset-failed', unit + '.service'], capture_output=True, timeout=30)
    done = subprocess.run(['systemctl', 'start', '--no-block', unit + '.service'], capture_output=True, text=True, timeout=30)
    if done.returncode:
        _finish(a, ident, 'failed', note=(done.stderr or done.stdout or 'systemd did not start it').strip()[-300:])
    return ident


def _boot():
    """Which start of the server this is. Not its time: that moves when a clock that was wrong at the start is set right."""
    try:
        with open('/proc/sys/kernel/random/boot_id') as stream:
            return stream.read().strip()
    except OSError:
        return ''


def settle(a):
    """See which runs have ended. The daemon does this all the time, and so does everything that shows runs."""
    running = _running(a)
    seen = show(sorted({f"{r['service']}.{r['name']}" for r in running}))
    for r in running:
        unit = f"{r['service']}.{r['name']}"
        try:
            with open(outcome(unit)) as stream:
                result, how, code = (stream.read().split() + [''] * 3)[:3]
                at = os.fstat(stream.fileno()).st_mtime
        except OSError:
            result = None
        if result is None:
            if r['boot'] != _boot():
                ended = _finish(a, r['id'], 'interrupted', note='The server restarted')
            elif seen.get(unit, {}).get('ActiveState') in ('activating', 'reloading', 'deactivating', 'active') or time.time() - r['started'] < 30:
                continue                                                      # it runs, or systemd has not come to it yet
            else:
                ended = _finish(a, r['id'], 'failed', note='systemd did not start it')
        elif result == 'success':
            ended = _finish(a, r['id'], 'ok', 0, at=at)
        else:
            ended = _finish(a, r['id'], 'failed', int(code) if how == 'exited' and code.isdigit() else None,
                            {'timeout': 'It took longer than allowed and was stopped', 'oom-kill': 'It was killed: out of memory'}.get(result) or (f'It was ended by the signal {code}' if how in ('killed', 'dumped') else None), at)
        if ended:
            _ended(a, r)


def _ended(a, r):
    import ats_operations
    with _db(a) as c:
        run = dict(c.execute('SELECT * FROM background_runs WHERE id=?', (r['id'],)).fetchone())
    with contextlib.suppress(a.ServiceOpError):
        _log(a, runtime.row(a, r['service']), r, {'ok': 'Finished', 'failed': 'Failed', 'cancelled': 'Cancelled', 'interrupted': 'Interrupted'}.get(run['status'], run['status']) +
             (f" with exit code {run['code']}" if run['code'] else '') + (f". {run['note']}" if run['note'] else ''))
    if run['status'] in ('ok', 'failed', 'interrupted'):
        # The run is on the site's page and raises its own alert below. Left as failed in systemd, it was announced a second time as
        # "1 failed service", also on a server that the site had moved away from.
        subprocess.run(['systemctl', 'reset-failed', f"{r['service']}.{r['name']}.service"], capture_output=True, timeout=30)
        words = f"The task {r['name']} failed" + (f" with exit code {run['code']}" if run['code'] else '') + (f". {run['note']}" if run['note'] else '')
        ats_operations.alert(a, f"{r['service']}:task:{r['name']}", r['service'], 'task', words, run['status'] != 'ok')


def cancel(a, name, job=None, note='Stopped by hand'):
    """Stop tasks that run now."""
    for r in _running(a, name, job):
        if _finish(a, r['id'], 'cancelled', note=note):
            runtime.tolerant(['systemctl', 'stop', f"{r['service']}.{r['name']}.service"], 'Stopping ' + r['name'], 120)
            _ended(a, r)


def wait(a, name, patience=30):
    """Before new code goes live: give a task that is running a moment to finish. It is not cut off if it takes longer."""
    end, told = time.monotonic() + patience, False
    while _running(a, name) and time.monotonic() < end:
        settle(a)
        if not told and _running(a, name):
            told = True
            runtime.log(a, 'A scheduled task is running. Giving it a moment to finish...')
        time.sleep(1)


def tick(a, now=None):
    """Start what is due. Each time is moved on before it runs, in one statement, so two daemons cannot both have it."""
    import ats_operations
    now = now or time.time()
    settle(a)
    for job in jobs(a):
        if job['kind'] != 'task' or not job['enabled']:
            continue
        name, due = job['service'], job['next_run']
        if due is not None and due > now:
            continue
        s = a.db.query('SELECT * FROM services WHERE name=?', (name,), fetch_one=True)
        if not s or elsewhere(a, name):
            continue
        with _db(a) as c:
            mine = c.execute('UPDATE background_jobs SET next_run=? WHERE service=? AND name=? AND next_run IS ? AND enabled=1',
                             (next_after(job['schedule'], job['timezone'], now), name, job['name'], due)).rowcount == 1
        if not mine or due is None:
            continue
        late = now - due > LATE
        if late and not job['catch_up']:
            _run(a, job, 'missed', 'schedule', 'ATS or the server was off at that time')
        elif not a.check_systemd_active(name):
            _run(a, job, 'skipped', 'schedule', 'The service was not running')
        elif _running(a, name, job['name']):
            _run(a, job, 'skipped', 'schedule', 'The run before it was still going')
        else:
            try:
                start(a, dict(s), job, 'late' if late else 'schedule')
            except Exception as error:
                _run(a, job, 'failed', 'schedule', a.redact_repo_url(str(error))[:300])
                ats_operations.alert(a, f"{name}:task:{job['name']}", name, 'task', f"The task {job['name']} could not be started: {str(error)[:200]}", True)


async def worker(a):
    while True:
        try:
            await asyncio.to_thread(tick, a)
        except Exception as error:
            a.logger.warning(f'Scheduled tasks: {type(error).__name__}: {str(error)[:200]}')
        await asyncio.sleep(BEAT)


def sample(a, name):
    """Once a minute, with the site's own health: is every worker up?"""
    import ats_operations
    mine = [j for j in jobs(a, name) if j['kind'] == 'worker']
    if not mine:
        return
    here = not elsewhere(a, name) and a.check_systemd_active(name)
    seen = show([unit_name(j) for j in mine])
    for j in mine:
        now = seen.get(unit_name(j), {})
        down = bool(here and j['enabled'] and now.get('ActiveState') != 'active')
        ats_operations.alert(a, f"{name}:worker:{j['name']}", name, 'worker', f"The worker {j['name']} is not running" + (f" (it ended with exit code {now['ExecMainStatus']})" if now.get('ExecMainStatus', '0') != '0' else ''), down)


# ── changing places ────────────────────────────────────────────────────────
def features(a, name):
    return {'jobs'} if jobs(a, name) else set()


def carried(a, name):
    """What another server needs to take the jobs over."""
    return [dict({k: j[k] for k in FIELDS}, name=j['name']) for j in jobs(a, name)]


def take(a, name, listed):
    """The jobs as the server that ran the site until now has them. Nothing is started: that comes with the site."""
    before = {j['name']: j for j in jobs(a, name)}
    if carried(a, name) == listed:
        return
    checked = [_check(a, dict(j)) for j in listed]
    for gone in set(before) - {j['name'] for j in checked}:
        _remove(a, before[gone])
    with _db(a) as c:
        c.execute('DELETE FROM background_jobs WHERE service=?', (name,))
        for j, given in zip(checked, listed):
            _store(c, name, dict(j, next_run=given.get('next_run') if isinstance(given.get('next_run'), (int, float)) else None))


def renew(a, names):
    """This server takes over a live copy and cannot know what the other one still ran: begin with the next time of every task."""
    now = time.time()
    for name in names:
        for j in jobs(a, name):
            if j['kind'] != 'task':
                continue
            if j['enabled'] and j['next_run'] and j['next_run'] <= now:
                _run(a, j, 'missed', 'schedule', 'The site changed servers at that time, so it was left out rather than run twice')
            with _db(a) as c:
                c.execute('UPDATE background_jobs SET next_run=? WHERE service=? AND name=?', (next_after(j['schedule'], j['timezone'], now), name, j['name']))


# ── operations ─────────────────────────────────────────────────────────────
def _check(a, args):
    """A job as it may be saved."""
    name, kind = args.get('name'), args.get('kind')
    if not isinstance(name, str) or not JOB_RE.fullmatch(name):
        raise ValueError('Name it with small letters, digits and dashes, up to 31')
    if kind not in ACTIONS:
        raise ValueError('kind must be worker or task')
    job = {'name': name, 'kind': kind, 'command': args.get('command'), 'enabled': args.get('enabled', True), 'schedule': None, 'timezone': None, 'timeout_minutes': None, 'catch_up': False}
    ats_apps.command(job['command'])
    job['command'] = job['command'].strip()
    if kind == 'task':
        job.update(schedule=args.get('schedule'), timezone=args.get('timezone') or 'UTC', timeout_minutes=60 if args.get('timeout_minutes') is None else args['timeout_minutes'], catch_up=args.get('catch_up') or False)
        if next_after(job['schedule'], job['timezone'], time.time()) is None:
            raise ValueError('This schedule never comes')
        job['schedule'] = ' '.join(job['schedule'].split())
        limit = job['timeout_minutes']
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_MINUTES:
            raise ValueError(f'timeout_minutes must be between 1 and {MAX_MINUTES}')
    for key in ('enabled', 'catch_up'):
        if job[key] not in (True, False, 0, 1):
            raise ValueError(key + ' must be true or false')
        job[key] = bool(job[key])
    return job


def _store(c, service, job):
    c.execute('''INSERT INTO background_jobs(service,name,kind,command,enabled,schedule,timezone,timeout_minutes,catch_up,next_run,created) VALUES (?,?,?,?,?,?,?,?,?,?,?)
                 ON CONFLICT(service,name) DO UPDATE SET kind=excluded.kind,command=excluded.command,enabled=excluded.enabled,schedule=excluded.schedule,timezone=excluded.timezone,
                 timeout_minutes=excluded.timeout_minutes,catch_up=excluded.catch_up,next_run=excluded.next_run''',
              (service, job['name'], job['kind'], job['command'], int(job['enabled']), job['schedule'], job['timezone'], job['timeout_minutes'], int(job['catch_up']), job.get('next_run'), time.time()))


def _tail(a, s, job, lines=15):
    try:
        with open(os.path.join(runtime.paths(a, s)[0], 'logs', log_name(job['name'])), 'rb') as stream:
            stream.seek(max(0, os.fstat(stream.fileno()).st_size - 8192))
            return a.redact_repo_url('\n'.join(stream.read().decode('utf-8', 'replace').splitlines()[-lines:]))
    except OSError:
        return ''


def _up(a, s, job):
    """Start or restart a worker and see whether it stays up. Returns a warning or None."""
    unit = unit_name(job)
    a._systemctl('restart', unit + '.service')
    time.sleep(getattr(a, 'RESTART_SETTLE_SECONDS', 2))
    if show([unit]).get(unit, {}).get('ActiveState') == 'active':
        return None
    tail = _tail(a, s, job, 6)
    return f"{job['name']} did not stay up. ATS keeps trying every few seconds." + (f' The last lines of its log:\n{tail}' if tail else '')


def listing(a, args):
    s = runtime.row(a, args.get('name', ''))
    settle(a)
    mine = jobs(a, s['name'])
    seen = show([unit_name(j) for j in mine])
    with _db(a) as c:
        runs = {j['name']: [dict(r) for r in c.execute('SELECT id,started,finished,status,code,how,note FROM background_runs WHERE service=? AND name=? ORDER BY id DESC LIMIT 20', (s['name'], j['name']))] for j in mine}
    out = []
    for j in mine:
        now = seen.get(unit_name(j), {})
        item = {k: j[k] for k in ('name', 'kind', 'command', 'schedule', 'timezone', 'timeout_minutes', 'next_run')}
        item.update(enabled=bool(j['enabled']), catch_up=bool(j['catch_up']), log='job:' + j['name'])
        if j['kind'] == 'worker':
            state = now.get('ActiveState')
            item.update(state='running' if state == 'active' else 'stopped' if not j['enabled'] or state in (None, 'inactive') else 'failing', restarts=int(now.get('NRestarts') or 0),
                        code=int(now['ExecMainStatus']) if state != 'active' and (now.get('ExecMainStatus') or '').isdigit() else None,
                        memory_mb=round(int(now['MemoryCurrent']) / 1048576, 1) if state == 'active' and (now.get('MemoryCurrent') or '').isdigit() else None)
        else:
            item.update(state='running' if any(r['status'] == 'running' for r in runs[j['name']]) else 'waiting' if j['enabled'] else 'paused', runs=runs[j['name']])
        out.append(item)
    return {'name': s['name'], 'jobs': out, 'elsewhere': elsewhere(a, s['name']), 'active': a.check_systemd_active(s['name']), 'runtime': s['runtime'], 'limit': MAX_JOBS}


def save(a, args):
    s = runtime.row(a, args.get('name', ''))
    if set(args) - {'name', 'job', 'new', 'kind', 'command', 'enabled', 'schedule', 'timezone', 'timeout_minutes', 'catch_up'}:
        raise ValueError('Unknown field')
    with a.service_lock(s['name']):
        reason = elsewhere(a, s['name'])
        if reason:
            raise a.ServiceOpError(reason, 'conflict')
        import ats_previews
        ats_previews.refuse(a, s['name'], 'It runs no jobs, so that nothing happens twice.')
        mine = {j['name']: j for j in jobs(a, s['name'])}
        old = mine.get(args.get('job'))
        if args.get('new') and old:
            raise a.ServiceOpError(f"There is already a job named {args['job']}", 'conflict')
        if old and args.get('kind') not in (None, old['kind']):
            raise ValueError('A worker cannot become a task. Make a new job instead.')
        if s['runtime'] == 'static':
            raise a.ServiceOpError('A static site has no program of its own, so it has no jobs. Give them to a Python or Node service.', 'unsupported')
        if not old and len(mine) >= MAX_JOBS:
            raise a.ServiceOpError(f'A service can have {MAX_JOBS} jobs', 'conflict')
        given = {k: v for k, v in args.items() if k not in ('name', 'job', 'new')}
        job = _check(a, dict({k: old[k] for k in ('kind', 'command', 'enabled', 'schedule', 'timezone', 'timeout_minutes', 'catch_up')} if old else {}, **given, name=args.get('job')))
        if job['kind'] == 'task':
            same = old and (old['schedule'], old['timezone'], bool(old['enabled'])) == (job['schedule'], job['timezone'], job['enabled'])
            job['next_run'] = old['next_run'] if same else next_after(job['schedule'], job['timezone'], time.time()) if job['enabled'] else None
        with _db(a) as c:
            _store(c, s['name'], job)
        a.audit_log('BACKGROUND_SAVE', s['name'], {'job': job['name'], 'kind': job['kind']})
        job['service'], warnings = s['name'], []
        sync(a, s['name'])
        if job['kind'] == 'worker' and job['enabled'] and a.check_systemd_active(s['name']) and (not old or old['command'] != job['command'] or not old['enabled']):
            warnings = [w for w in [_up(a, s, job)] if w]
        elif job['kind'] == 'worker' and not job['enabled']:
            runtime.tolerant(['systemctl', 'stop', unit_name(job) + '.service'], 'Stopping ' + job['name'], 120)
        return dict(listing(a, {'name': s['name']}), warnings=warnings)


def remove(a, args):
    import ats_operations
    s = runtime.row(a, args.get('name', ''))
    with a.service_lock(s['name']):
        job = _job(a, s['name'], args.get('job'))
        cancel(a, s['name'], job['name'], 'The task was deleted')
        _remove(a, job)
        with _db(a) as c:
            c.execute('DELETE FROM background_jobs WHERE service=? AND name=?', (s['name'], job['name']))
            c.execute('DELETE FROM background_runs WHERE service=? AND name=?', (s['name'], job['name']))
        with contextlib.suppress(OSError):
            os.unlink(os.path.join(runtime.paths(a, s)[0], 'logs', log_name(job['name'])))
        a.run_root(['systemctl', 'daemon-reload'])
        ats_operations.alert(a, f"{s['name']}:{job['kind']}:{job['name']}", s['name'], job['kind'], '', False)
        a.audit_log('BACKGROUND_DELETE', s['name'], {'job': job['name']})
    return listing(a, {'name': s['name']})


def action(a, args):
    s = runtime.row(a, args.get('name', ''))
    job, act = _job(a, s['name'], args.get('job')), args.get('action')
    if act not in ACTIONS[job['kind']]:
        raise ValueError(f"action must be one of: {', '.join(ACTIONS[job['kind']])}")
    reason, warnings = elsewhere(a, s['name']), []
    if reason and act in ('start', 'restart', 'run', 'resume'):
        raise a.ServiceOpError(reason, 'conflict')

    def enabled(on, **more):
        values = dict(more, enabled=int(on))
        with _db(a) as c:
            c.execute('UPDATE background_jobs SET ' + ','.join(k + '=?' for k in values) + ' WHERE service=? AND name=?', (*values.values(), s['name'], job['name']))
        job['enabled'] = on
    with a.service_lock(s['name']):
        if act in ('start', 'restart'):
            enabled(True)
            sync(a, s['name'])
            if a.check_systemd_active(s['name']):
                warnings = [w for w in [_up(a, s, job)] if w]
            else:
                warnings = [f"{s['name']} is stopped. {job['name']} starts with it."]
        elif act == 'stop':
            enabled(False)
            sync(a, s['name'])
            a._systemctl('stop', unit_name(job) + '.service')
        elif act == 'run':
            if not a.check_systemd_active(s['name']):
                raise a.ServiceOpError(f"{s['name']} is stopped. Start it first: its tasks only run beside it.", 'conflict')
            settle(a)
            if _running(a, s['name'], job['name']):
                raise a.ServiceOpError(f"{job['name']} is running already", 'conflict')
            start(a, s, job, 'hand')
        elif act == 'cancel':
            cancel(a, s['name'], job['name'])
        elif act == 'pause':
            enabled(False, next_run=None)
        else:
            enabled(True, next_run=next_after(job['schedule'], job['timezone'], time.time()))
    a.audit_log('BACKGROUND_' + act.upper(), s['name'], {'job': job['name']})
    return dict(listing(a, {'name': s['name']}), warnings=warnings)


def run(a, op, args):
    return {'background.list': listing, 'background.save': save, 'background.delete': remove, 'background.action': action, 'background.preview': preview}[op](a, args)
