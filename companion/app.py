# Run this ONLY if you are using Gunicorn with the -k gevent worker
import os
try:
    if os.environ.get('GUNICORN_WORKER') == 'gevent' or 'gevent' in os.environ.get('WORKER_CLASS', ''):
        from gevent import monkey
        monkey.patch_all()
except ImportError:
    pass

import json, re, sqlite3, subprocess, time, datetime, socket, threading, select, signal, pty, fcntl, termios, struct
from flask import Flask, g, has_app_context, render_template, session, redirect, request, jsonify, url_for, send_from_directory
from functools import wraps
from concurrent.futures import ThreadPoolExecutor

# The private Global adapter (remote_host.py) serves no browser or WebSocket, so it
# runs headless and needs only Flask. The browser-facing Monitor is unaffected.
if os.environ.get('ATS_MONITOR_HEADLESS') == '1':
    class SocketIO:
        def __init__(self, *args, **kwargs):
            pass

        def on(self, *args, **kwargs):
            return lambda function: function
else:
    from flask_socketio import SocketIO, emit

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False

app = Flask(__name__)
import security
import ptyutil
import delivery
delivery.init_app(app)
security.init_app(app, None)

@app.route('/sw.js')
def pwa_worker():
    response = send_from_directory(app.static_folder, 'sw.js', mimetype='application/javascript')
    response.headers['Cache-Control'] = 'no-cache'
    return response

# FORCE async_mode to gevent for stability
socketio = SocketIO(app, async_mode='gevent', cors_allowed_origins=None)

# Docker management (REST blueprint + authenticated `docker exec` shell namespace)
import docker_api
app.register_blueprint(docker_api.bp)
docker_api.register_shell(socketio, app=app)

# Manage tab: bridge to the ats headless CLI (see docs/manage.md)
import manage_api
app.register_blueprint(manage_api.bp)
import databases_api
app.register_blueprint(databases_api.bp)
import tables_api
app.register_blueprint(tables_api.bp)
# Accounts, what they may use (access.py checks every request), API keys, and the log of everything done here
import accounts
app.register_blueprint(accounts.bp)
import api_keys
app.register_blueprint(api_keys.bp)
import ai_limits
app.register_blueprint(ai_limits.bp)
import log_api
app.register_blueprint(log_api.bp)
app.register_blueprint(log_api.server_bp)
# For other programs: the API (a key), and the MCP server for Claude and other AI apps (which a person connects)
import api_v1
app.register_blueprint(api_v1.bp)
import oauth
app.register_blueprint(oauth.bp)
import mcp_server
app.register_blueprint(mcp_server.bp)
import github_api
app.register_blueprint(github_api.bp)
import push_api          # pushes from GitHub, Forgejo and Gitea arrive here
app.register_blueprint(push_api.bp)
import git_hosts
app.register_blueprint(git_hosts.bp)
import cloudflare_central
app.register_blueprint(cloudflare_central.bp)
import ai_rules_api
app.register_blueprint(ai_rules_api.bp)
import central_backups
app.register_blueprint(central_backups.bp)
import outside_check     # asks Cloudflare to say when this Monitor and the servers are all silent
app.register_blueprint(outside_check.bp)
import versions          # published versions of ATS and this Monitor, and what changed in them
app.register_blueprint(versions.bp)
import phone_alerts      # alerts on the phones with the app, which ask for them here
app.register_blueprint(phone_alerts.bp)
import visits            # visits and errors of every site, as Cloudflare counted them
app.register_blueprint(visits.bp)
import error_alerts      # a site is up, and its pages fail: from the same counts
app.register_blueprint(error_alerts.bp)
import balance
import copies
import moves
app.register_blueprint(balance.bp)
app.register_blueprint(balance.remote_bp)      # answers only the Monitor's signed requests, never a browser
app.register_blueprint(moves.bp)
app.register_blueprint(copies.bp)
app.register_blueprint(copies.remote_bp)       # for the Monitor's signed requests to a server only
app.register_blueprint(moves.remote_bp)        # the same
import servers_api
servers_api.initialize(app)
import agent_api
app.register_blueprint(agent_api.bp)
import fleet_api
fleet_api.initialize(app)
# AI Sessions tab: every server's Claude Code, Codex and Antigravity sessions, read and started by that server's ATS (see ai_sessions.py)
import ai_sessions
app.register_blueprint(ai_sessions.bp)

# sid → {fd, pid}
_term_sessions = {}
_term_opened: dict = {}         # sid → when and where, for the log's line about its end

# ══════════════════════════════════════════════════════
#   CONFIG (Optimized for Linux)
# ══════════════════════════════════════════════════════
import ats_config
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
# ATS's own settings decide where its data lives (ats_config.py); nothing here assumes a user name or a folder.
ATS_HOME = ats_config.ats_home() or BASE_DIR

def get_path(filename):
    # priority: 1. Same folder as app.py (a development checkout), 2. ATS home, 3. ATS home/ats
    for d in [BASE_DIR, ATS_HOME, os.path.join(ATS_HOME, 'ats')]:
        p = os.path.join(d, filename)
        if os.path.exists(p): return p
    return os.path.join(ATS_HOME, filename)

DB_FILE      = get_path('ats.db')
LOG_FILE     = get_path('ats.log')
SEC_FILE     = get_path('security.log')
AUDIT_FILE   = get_path('audit.trace')
METRICS_FILE = get_path('metrics.prom')
BACKUP_DIR   = ats_config.backup_dir()


# ══════════════════════════════════════════════════════
#   AUTH
# ══════════════════════════════════════════════════════

@app.route('/')
def index():
    manage_api.get_ready()
    return render_template('index.html', server_name=ats_config.server_name(),
                           device_trusted=security.current_device_is_trusted(), me=security.g.who.public())

@app.route('/api/audit')

def api_audit():
    try:
        n = max(1, min(int(request.args.get('n', 200)), 1000))      # 0 or a negative number would slice the WHOLE file
    except ValueError:
        n = 200
    entries = []
    if os.path.exists(AUDIT_FILE):
        try:
            for line in tail_file(AUDIT_FILE, n).splitlines():
                line = line.strip()
                if not line: continue
                try:
                    entry = json.loads(line)
                    if isinstance(entry, dict):
                        entry['timestamp'] = zoned(entry.get('timestamp'))
                    entries.append(entry)
                except ValueError:
                    entries.append({
                        'target': line,
                        'action': 'LOG',
                        'user': 'system',
                        'timestamp': None,           # a plain line carries no time of its own (it used to get "now" as HH:MM)
                        'details': 'Plain entry'
                    })
        except: pass
    entries.reverse()
    return jsonify({'entries': entries})

# ══════════════════════════════════════════════════════
#   DB HELPER
# ══════════════════════════════════════════════════════
def dbq(sql, args=(), fetch_all=False, fetch_one=False):
    if not os.path.exists(DB_FILE):
        return None
    try:
        # One connection for all the questions of a request: the pages ask five for each service.
        conn = g.get('ats_db') if has_app_context() else None
        if conn is None:
            # Linux standard: three slashes for absolute paths in file URIs
            path = os.path.abspath(DB_FILE)
            uri = f'file://{path}?mode=ro'
            conn = sqlite3.connect(uri, uri=True, timeout=15)
            conn.row_factory = sqlite3.Row
            if has_app_context():
                g.ats_db = conn
        cur = conn.cursor()
        cur.execute(sql, args)
        if fetch_all: res = [dict(r) for r in cur.fetchall()]
        elif fetch_one:
            row = cur.fetchone()
            res = dict(row) if row else None
        else: res = None
        cur.close()
        if not has_app_context():
            conn.close()
        return res
    except Exception as e:
        print(f"DATABASE ERROR: {e}")
        return None


@app.teardown_appcontext
def _close_ats_db(error=None):
    conn = g.pop('ats_db', None)
    if conn is not None:
        conn.close()

# ══════════════════════════════════════════════════════
#   UTILITIES
# ══════════════════════════════════════════════════════
def table_exists(table_name):
    res = dbq("SELECT name FROM sqlite_master WHERE type='table' AND name=?", (table_name,), fetch_one=True)
    return bool(res)

def systemd_states(names):
    """What systemd says of each unit: active, inactive (stopped on purpose, or never started), failed, activating…; '' when it does not
    answer. All of them in one question: a program started for each took longer than everything else on the page."""
    def ask(units):
        try:
            r = subprocess.run(['systemctl', 'is-active', '--', *units], capture_output=True, text=True, timeout=10)
            return [x.strip() for x in r.stdout.splitlines()]
        except (OSError, subprocess.SubprocessError):
            return []
    names = list(dict.fromkeys(names))
    said = ask(names) if names else []
    if len(said) != len(names):                                 # it refuses the whole question for one name it cannot read
        said = [(ask([name]) or [''])[0] for name in names] if len(names) > 1 else ['']
    return dict(zip(names, said))


_NAIVE_LOCAL = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?$')
_LOG_STAMP = re.compile(r'^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})(?:[,.]\d+)?\s')

def zoned(value):
    """A time this server wrote in its local time without a zone ("2026-12-11T15:58:00", Python's datetime.now()) gets this
    server's UTC offset, so a browser in another time zone shows the real moment. Anything else is returned unchanged, in
    particular SQLite CURRENT_TIMESTAMP ("2026-12-11 15:58:00", with a space): that is UTC, and the browser reads it as UTC."""
    if isinstance(value, str) and _NAIVE_LOCAL.match(value):
        try:
            return datetime.datetime.fromisoformat(value).astimezone().isoformat(timespec='seconds')
        except ValueError:
            return value
    return value

def log_stamp(line):
    """The zoned time of a log line ("2026-12-11 15:58:00 - ATS - INFO - ..."; Python logging writes local time), or None."""
    found = _LOG_STAMP.match(line)
    if not found:
        return None
    try:
        return datetime.datetime.strptime(found.group(1) + ' ' + found.group(2), '%Y-%m-%d %H:%M:%S').astimezone().isoformat(timespec='seconds')
    except ValueError:
        return None

def tail_file(path, n=300):
    if not os.path.exists(path): return ""
    try:
        # Fast native tail
        r = subprocess.run(['tail', '-n', str(n), path], capture_output=True, text=True, timeout=1)
        if r.returncode == 0: return r.stdout
    except: pass
    return ""

_cpu_seen = {'at': 0.0}

def host_cpu_percent():
    """Busy CPU averaged since the previous reading (the page asks every few seconds), as the fleet view measures it.
    A first or long-delayed reading takes a short sample instead of returning psutil's meaningless first value."""
    now = datetime.datetime.now().timestamp()
    # psutil measures "since the last call" for the whole process, so a second tab polling a moment after the first would
    # get an average over a few milliseconds. Readings closer together than this share the last one.
    if now - _cpu_seen['at'] < 2 and _cpu_seen.get('value') is not None:
        return _cpu_seen['value']
    if HEADLESS:
        value = _cpu_since_last_process()
    else:
        recent = now - _cpu_seen['at'] < 120
        value = psutil.cpu_percent(interval=None if recent else 0.25)
    _cpu_seen.update(at=now, value=value)
    return value

def _cpu_since_last_process():
    """The same for a process that answers one request and is gone: the reading before this one is in a file. Without it every answer of
    a joined server waited a quarter of a second for a sample."""
    def times():
        t = psutil.cpu_times()
        return sum(t) - getattr(t, 'guest', 0) - getattr(t, 'guest_nice', 0), t.idle + getattr(t, 'iowait', 0)
    path, now = os.path.join(manage_api.jobs_dir(), '.host-cpu.json'), time.time()
    total, idle = times()
    try:
        with open(path) as stream:
            kept = json.load(stream)
        if 0 <= now - kept['at'] < 2:
            return kept['value']
        before = (kept['total'], kept['idle']) if now - kept['at'] < 120 and kept['total'] < total else None
    except (OSError, ValueError, KeyError, TypeError):
        before = None
    if before is None:
        before = total, idle
        time.sleep(0.25)
        total, idle = times()
    value = round(min(100.0, max(0.0, 100 * (1 - (idle - before[1]) / max(total - before[0], 0.01)))), 1)
    try:
        with open(f'{path}.{os.getpid()}', 'w') as stream:
            json.dump({'at': now, 'total': total, 'idle': idle, 'value': value}, stream)
        os.replace(f'{path}.{os.getpid()}', path)
    except OSError:
        pass                                                    # the next answer takes its own sample
    return value


def _internet():
    """Can this server reach the internet? A ping answers fastest. Where ping is missing (minimal servers, containers) or blocked,
    a connection to the same address on port 443 decides, so that alone never reads as "no internet"."""
    try:
        if subprocess.run(['ping', '-c', '1', '-W', '1', '1.1.1.1'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3).returncode == 0:
            return True
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        with socket.create_connection(('1.1.1.1', 443), timeout=2):
            return True
    except OSError:
        return False


def _dns():
    """Does this server resolve names? Asked in a process of its own, because a lookup cannot be given a time limit here."""
    try:
        return subprocess.run(['getent', 'hosts', 'github.com'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False

def disk_info_linux(path):
    try:
        # The same figure as df and the fleet view: used / (used + available). Blocks reserved for root are neither.
        u = os.statvfs(path)
        total = (u.f_frsize * u.f_blocks) / 1024**3
        used  = (u.f_frsize * (u.f_blocks - u.f_bfree)) / 1024**3
        avail = (u.f_frsize * u.f_bavail) / 1024**3
        pct   = round(used / (used + avail) * 100, 1) if used + avail > 0 else 0
        return {'path': path, 'used': round(used, 1), 'total': round(total, 1), 'pct': pct}
    except: return None

_cache = {}
HEADLESS = os.environ.get('ATS_MONITOR_HEADLESS') == '1'


def _kept():
    """On a server that joined a Monitor every request runs in a process of its own (remote_host.py), so what is remembered
    between two of them is in a file, beside the jobs."""
    return os.path.join(manage_api.jobs_dir(), '.host-checks.json')


def cached(key, seconds, compute):
    """Slow host checks (the network, the database integrity check) run at most every `seconds`, not on every 5-second poll."""
    now = datetime.datetime.now().timestamp()
    kept = _cache
    if HEADLESS:
        try:
            with open(_kept()) as stream:
                kept = json.load(stream)
        except Exception:
            kept = {}
    hit = kept.get(key) if isinstance(kept, dict) else None
    if isinstance(hit, (list, tuple)) and len(hit) == 2 and isinstance(hit[0], (int, float)) and 0 <= now - hit[0] < seconds:
        return hit[1]
    value = compute()
    if not HEADLESS:
        _cache[key] = (now, value)
        return value
    try:
        path = _kept()
        temporary = f'{path}.{os.getpid()}'
        with open(temporary, 'w') as stream:
            json.dump(dict(kept if isinstance(kept, dict) else {}, **{key: [now, value]}), stream)
        os.replace(temporary, path)
    except Exception:
        pass                                                   # a convenience: without it the check only runs again
    return value


def _network_checks():
    with ThreadPoolExecutor(max_workers=2) as pool:            # in parallel: the page waits for one timeout, not two
        internet, dns = pool.submit(_internet), pool.submit(_dns)
        return internet.result(), dns.result()


def host_tunnels():
    """This server's Cloudflare tunnels and whether each runs. [] when it has none."""
    listed = ats_config.tunnels()
    if listed is None:
        # ATS's settings are private to root and this Monitor is not: every cloudflared service there is on this machine.
        try:
            r = subprocess.run(['systemctl', 'list-unit-files', 'cloudflared*.service', '--no-legend', '--no-pager'], capture_output=True, text=True, timeout=5)
            listed = [{'name': n, 'service': n} for n in (line.split()[0].removesuffix('.service') for line in r.stdout.splitlines() if line.split())
                      if not n.endswith(('@', '-update'))]
        except (OSError, subprocess.SubprocessError):
            listed = []
    states = systemd_states(t['service'] for t in listed)
    return [{'name': t['name'], 'active': states[t['service']] == 'active'} for t in listed]

_PSEUDO_FS = {'tmpfs', 'devtmpfs', 'squashfs', 'overlay', 'proc', 'sysfs', 'cgroup', 'cgroup2', 'autofs', 'devpts', 'mqueue',
              'debugfs', 'tracefs', 'securityfs', 'pstore', 'bpf', 'fusectl', 'configfs', 'hugetlbfs', 'ramfs', 'nsfs', 'efivarfs'}

def _mounted_disks():
    """Mount points of the real filesystems on this machine (not tmpfs, snaps, containers or kernel filesystems)."""
    if not HAS_PSUTIL:
        return []
    try:
        parts = psutil.disk_partitions(all=False)
    except Exception:
        return []
    return [p.mountpoint for p in parts if p.fstype and p.fstype not in _PSEUDO_FS and not p.mountpoint.startswith(('/snap/', '/boot/efi', '/var/lib/docker'))]

def host_disks():
    """Every distinct filesystem that matters here: the root, where services and backups live (from ATS's settings), and every
    other real disk that is mounted. Nothing is assumed about this machine's folders."""
    found, seen = [], set()
    storage = ats_config.storage_root()
    try:      # where the services really live, as ATS recorded them
        used = [r['storage_path'] for r in (dbq('SELECT DISTINCT storage_path FROM services', fetch_all=True) or []) if r.get('storage_path')]
    except Exception:
        used = []
    for path in ['/', storage, *used, os.path.dirname(BACKUP_DIR.rstrip('/')) or '/', *_mounted_disks()]:
        try:
            device = os.stat(path).st_dev
        except OSError:
            continue
        if device in seen:
            continue
        seen.add(device)
        info = disk_info_linux(path)
        if info and info['total'] > 0:
            found.append(info)
    return found

def host_mounts():
    """Every disk /etc/fstab expects and whether it is mounted, read by ATS's own collector so ATS, its alerts and this page
    agree on what counts as a disk. An ATS that predates the check reports none."""
    try:
        import cluster_support  # noqa: F401  (puts the ATS checkout on the import path)
        import ats_status
        return ats_status.expected_mounts() if hasattr(ats_status, 'expected_mounts') else []
    except Exception:
        return []

def host_cpu_temp():
    """The CPU temperature as ATS reads it (its own sensor, with the chip's limits), or None: no sensor, or an older ATS."""
    try:
        import cluster_support  # noqa: F401  (puts the ATS checkout on the import path)
        import ats_status
        return ats_status.cpu_temperature() if hasattr(ats_status, 'cpu_temperature') else None
    except Exception:
        return None


def host_smart():
    """(supported, disks): each disk's SMART health as ATS reads it (cached there for ten minutes), or None for disks when
    smartmontools is missing. Not supported when ATS predates the check, so the page shows nothing rather than a warning."""
    try:
        import cluster_support  # noqa: F401  (puts the ATS checkout on the import path)
        import ats_status
        if not hasattr(ats_status, 'smart_health'):
            return False, None
        return True, ats_status.smart_health()
    except Exception:
        return False, None

# ══════════════════════════════════════════════════════
#   API
# ══════════════════════════════════════════════════════
def host_snapshot():
    """CPU, memory, swap, load, uptime, disks and connectivity of this server: shared by Overview and the
    "This server" panel shown on every page, so both always show the same figures."""
    cpu = ram = swap = None
    cores = os.cpu_count() or 1
    if HAS_PSUTIL:
        cpu = host_cpu_percent()
        mem = psutil.virtual_memory()
        # Used = total - available, for the percentage AND the GB (psutil's "used" leaves out reclaimable memory differently).
        ram = {'pct': round((mem.total - mem.available) / mem.total * 100, 1), 'used': round((mem.total - mem.available)/1024**3, 2), 'total': round(mem.total/1024**3, 2)}
        swp = psutil.swap_memory()
        swap = {'pct': swp.percent, 'used': round(swp.used/1024**2), 'total': round(swp.total/1024**2)}
    try: load = [round(x, 2) for x in os.getloadavg()]
    except OSError: load = [0, 0, 0]
    try:
        uptime_secs = int(datetime.datetime.now().timestamp() - psutil.boot_time()) if HAS_PSUTIL else 0
        days, rem = divmod(uptime_secs, 86400)
        hours, rem2 = divmod(rem, 3600)
        mins, _ = divmod(rem2, 60)
        uptime = f"{days}d {hours}h {mins}m" if days > 0 else f"{hours}h {mins}m"
    except Exception: uptime = "N/A"
    network = cached('network', 30, _network_checks)
    smart_supported, smart = host_smart()
    tunnels = host_tunnels()
    snapshot = {'cpu': cpu, 'ram': ram, 'swap': swap, 'load': load, 'uptime': uptime, 'cores': cores,
            'disk_root': disk_info_linux('/'), 'disk_storage': disk_info_linux(ats_config.storage_root()), 'disks': host_disks(), 'mounts': host_mounts(), 'cpu_temp': host_cpu_temp(),
            'internet': network[0], 'dns': network[1], 'tunnels': tunnels,
            'cloudflare': all(t['active'] for t in tunnels) if tunnels else None}          # None: no tunnel here, so nothing is broken
    if smart_supported:
        snapshot['smart'] = smart
    return snapshot


@app.route('/api/host')
def api_host():
    return jsonify(dict(host_snapshot(), timestamp=datetime.datetime.now().strftime('%H:%M:%S')))


def live_services():
    """Every service, without the test copies: one that does not start is no reason to report trouble."""
    copies = {r['name'] for r in dbq('SELECT name FROM previews', fetch_all=True) or []} if table_exists('previews') else ()
    return [s for s in dbq('SELECT * FROM services ORDER BY name', fetch_all=True) or [] if s['name'] not in copies]


@app.route('/api/overview')
def api_overview():
    svcs = live_services()
    svc_list, states = [], systemd_states(s['name'] for s in svcs)
    for s in svcs:
        state = states[s['name']]
        svc_list.append({
            'name': s['name'], 'port': s['port'], 'status': 'online' if state == 'active' else 'offline', 'state': state,
            'runtime': s.get('runtime', 'python'), 'domain': s.get('domain', 'localhost')
        })

    # Database Health
    db_exists = os.path.exists(DB_FILE)
    db_status = "ok"
    integrity_ok = False
    db_stats = {}

    if db_exists:
        try:
            # A full integrity check reads the whole database: once every 5 minutes is plenty.
            integrity = cached('integrity:' + DB_FILE, 300, lambda: dbq('PRAGMA integrity_check', fetch_one=True))
            if integrity:
                res_val = list(integrity.values())[0]
                integrity_ok = (res_val == 'ok')
                if not integrity_ok: db_status = f"Corrupt: {res_val}"
            else: db_status = "Check failed"
        except Exception as e: db_status = f"Error: {str(e)}"

        for t in ['services', 'backups', 'deployments', 'metrics_history']:
            if table_exists(t):
                r = dbq(f'SELECT COUNT(*) as c FROM {t}', fetch_one=True)
                db_stats[t] = r['c'] if r else 0
            else: db_stats[t] = 0
    else: db_status = "Database not found"

    return jsonify(dict(host_snapshot(),
        services=svc_list, online=sum(1 for s in svc_list if s['status'] == 'online'), total=len(svc_list),
        db_integrity=integrity_ok, db_status=db_status, db_exists=db_exists, db_stats=db_stats, db_path=DB_FILE,
        timestamp=datetime.datetime.now().strftime('%H:%M:%S')))

@app.route('/api/logs')

def api_logs():
    t = request.args.get('type', 'ats')
    paths = {'ats': LOG_FILE, 'security': SEC_FILE, 'metrics': METRICS_FILE}
    lines = tail_file(paths.get(t, LOG_FILE), 400).splitlines()
    # Each line's own time with this server's offset, so the viewer can show it in the reader's time zone.
    return jsonify({'lines': lines, 'type': t, 'stamps': [log_stamp(l) for l in lines] if t != 'metrics' else []})

_SECRET_COLUMN = re.compile(r'secret|token|password|passwd|credential|api_?key', re.I)
_URL_CREDENTIALS = re.compile(r'(https?://)[^/@\s]+@')


def _hide_secrets(row):
    """A raw table view must not print what ATS itself never shows: secrets, and credentials embedded in repository URLs."""
    clean = {}
    for column, value in row.items():
        if _SECRET_COLUMN.search(column) and value not in (None, ''):
            clean[column] = '********'                      # still tells you that one is set
        elif isinstance(value, str):
            clean[column] = _URL_CREDENTIALS.sub(r'\1***@', value)
        else:
            clean[column] = value
    return clean


@app.route('/api/database')

def api_database():
    table = request.args.get('table', 'services')
    allowed = ['services', 'backups', 'deployments', 'metrics_history', 'remote_configs']
    if table not in allowed: return jsonify({'error': 'denied'}), 400
    rows = dbq(f'SELECT * FROM {table} ORDER BY rowid DESC LIMIT 100', fetch_all=True) or []
    rows = [{k: zoned(v) for k, v in _hide_secrets(row).items()} for row in rows]
    cols = list(rows[0].keys()) if rows else []
    counts = {}
    for name in allowed:
        found = dbq(f'SELECT COUNT(*) AS c FROM {name}', fetch_one=True) if table_exists(name) else None
        counts[name] = found['c'] if found else 0
    return jsonify({'table': table, 'columns': cols, 'rows': rows, 'total': counts.get(table, len(rows)), 'counts': counts})

@app.route('/api/stats')

def api_stats():
    svcs = live_services()
    out = []
    total_deploys = total_success = total_backups = 0
    has_dep, has_bk, has_metrics = table_exists('deployments'), table_exists('backups'), table_exists('metrics_history')
    has_ops = table_exists('ops_samples')
    total_mb = psutil.virtual_memory().total / 1024**2 if HAS_PSUTIL else 0
    fresh_after = datetime.datetime.now().timestamp() - 15 * 60
    states = systemd_states(s['name'] for s in svcs)

    for s in svcs:
        nm = s['name']
        dep = {'total': 0, 'ok': 0}
        last_dep = None
        if has_dep:
            r = dbq("SELECT COUNT(*) as total, SUM(CASE WHEN status='success' THEN 1 ELSE 0 END) as ok FROM deployments WHERE service_name=?", (nm,), fetch_one=True)
            if r:
                dep = {'total': r['total'] or 0, 'ok': r['ok'] or 0}
                total_deploys += dep['total']; total_success += dep['ok']
            last_dep = dbq("SELECT status, timestamp, duration_seconds, error_message FROM deployments WHERE service_name=? ORDER BY timestamp DESC, id DESC LIMIT 1", (nm,), fetch_one=True)
        bk_count, last_backup = 0, None
        if has_bk:
            r = dbq("SELECT COUNT(*) as c, MAX(timestamp) as last FROM backups WHERE service_name=?", (nm,), fetch_one=True)
            if r:
                bk_count, last_backup = r['c'] or 0, r['last']
                total_backups += bk_count

        # One source for every page: the ATS operations collector samples each service's systemd accounting every minute
        # (all of its processes, the figure its CPU and memory limits apply to). The service panel uses the same samples.
        trend, trend_mem, sampled_at = [], [], None
        current_metrics = {'cpu': 0, 'ram': 0, 'ram_mb': 0}
        if has_ops:
            rows = dbq("SELECT at, cpu_percent, memory_mb FROM ops_samples WHERE name=? AND at>? ORDER BY id DESC LIMIT 30", (nm, fresh_after - 30 * 60), fetch_all=True) or []
            rows = [r for r in rows if r['cpu_percent'] is not None or r['memory_mb'] is not None]
            if rows and rows[0]['at'] >= fresh_after:
                trend = [round(r['cpu_percent'] or 0, 1) for r in rows][::-1]
                trend_mem = [round(r['memory_mb'] or 0, 1) for r in rows][::-1]
                ram_mb = rows[0]['memory_mb'] or 0
                sampled_at = datetime.datetime.fromtimestamp(rows[0]['at'], datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
                current_metrics = {'cpu': round(rows[0]['cpu_percent'] or 0, 1), 'ram': round(ram_mb / total_mb * 100, 1) if total_mb else 0, 'ram_mb': round(ram_mb, 1)}
        if not trend and has_metrics:
            rows = dbq("SELECT cpu_percent, memory_mb, timestamp FROM metrics_history WHERE service_name=? ORDER BY timestamp DESC, id DESC LIMIT 30", (nm,), fetch_all=True)
            if rows:
                trend = [r['cpu_percent'] or 0 for r in rows][::-1]
                trend_mem = [round(r['memory_mb'] or 0, 1) for r in rows][::-1]
                ram_mb = rows[0]['memory_mb'] or 0
                sampled_at = rows[0]['timestamp']
                current_metrics = {'cpu': rows[0]['cpu_percent'] or 0, 'ram': round(ram_mb / total_mb * 100, 1) if total_mb else 0,
                                   'ram_mb': round(ram_mb, 1)}

        out.append({
            'name': nm, 'port': s['port'], 'domain': s.get('domain', 'localhost'), 'runtime': s.get('runtime') or 'python',
            'workers': s.get('workers'),
            'status': 'online' if states[nm] == 'active' else 'offline',
            'deploy_total': dep['total'], 'deploy_ok': dep['ok'], 'last_deploy': last_dep,
            'backup_count': bk_count, 'last_backup': last_backup,
            'trend': trend, 'trend_mem': trend_mem, 'sampled_at': sampled_at, 'live': False,
            'current_metrics': current_metrics, 'created_at': s.get('created_at', '—')
        })

    return jsonify({
        'services': out,
        'global': {
            'total_services': len(svcs),
            'total_deployments': total_deploys,
            'deployment_success_rate': round(total_success / total_deploys * 100, 1) if total_deploys > 0 else 0,
            'total_backups': total_backups,
            'active_workers': sum(s['workers'] or 0 for s in out if s['status'] == 'online')
        }
    })

# ══════════════════════════════════════════════════════
#   TERMINAL
# ══════════════════════════════════════════════════════
def _close_terminal(sid):
    sess = _term_sessions.pop(sid, None)
    if not sess:
        return
    if sess.get('relay'):
        sess['relay'].close()
        return
    try:
        os.close(sess['fd'])
    except OSError:
        pass
    ptyutil.hangup(sess['pid'], sleep=socketio.sleep)
    if sess.get('stop'):
        socketio.start_background_task(sess['stop'])


def _terminal_authorized(auth_id, limited=None):
    """May this terminal stay open? `limited`: the server of a limited one, which is asked again too, so that taking it away ends it."""
    with app.app_context():
        return bool(security.limited_terminal_of(auth_id, limited)) if limited else security.socket_authorized(auth_id)


def _terminal_closed(sid):
    """One line in the log for how long a terminal was open. What was typed is never written down."""
    opened = _term_opened.pop(sid, None)
    if opened:
        seconds = int(time.monotonic() - opened['at'])
        with app.app_context():
            security.record_for_session(opened['auth_id'], 'terminal_closed', f"{opened['where']} · open for {seconds // 60} min {seconds % 60} s")


def _read_pty(sid, fd):
    # The app also runs directly without monkey-patching. A native reader
    # thread cannot reliably wake gevent's Socket.IO transport queue.
    import codecs
    from gevent.select import select as cooperative_select
    decoder = codecs.getincrementaldecoder('utf-8')(errors='replace')
    checked = float('-inf')
    try:
        while sid in _term_sessions:
            # A revoked sign-in ends the terminal within two seconds. Asking the database on every pass of this loop (ten times a
            # second, and once per chunk of output) kept a Raspberry Pi busy for as long as a terminal was open.
            if time.monotonic() - checked >= 2:
                checked = time.monotonic()
                if not _terminal_authorized(_term_sessions[sid].get('auth_id'), _term_sessions[sid].get('limited')):
                    socketio.server.disconnect(sid, namespace='/terminal')
                    break
            ready, _, _ = cooperative_select([fd], [], [], 0.1)
            if sid not in _term_sessions:
                break
            if not ready:
                continue
            try:
                data = os.read(fd, 8192)
            except BlockingIOError:
                continue                    # the PTY is non-blocking so writes can never stall the server; a spurious wake-up is not an end
            if not data:
                break
            text = decoder.decode(data)
            if text:
                socketio.emit('terminal_output', text, namespace='/terminal', to=sid)
            socketio.sleep(0)
    except OSError:
        pass  # PTYs report EIO when the child exits.
    finally:
        if sid in _term_sessions:
            tail = decoder.decode(b'', final=True)
            if tail:
                socketio.emit('terminal_output', tail, namespace='/terminal', to=sid)
            ended = 'Session view closed' if _term_sessions[sid].get('ai') else 'Session ended'
            socketio.emit('terminal_output', f'\r\n[{ended}]\r\n', namespace='/terminal', to=sid)
            socketio.emit('terminal_exit', {}, namespace='/terminal', to=sid)
            _close_terminal(sid)


PRIVATE_ENVIRONMENT = {'ATS_ACCESS_PASSWORD', 'SECRET_KEY'}


@socketio.on('connect', namespace='/terminal')
def on_term_connect(auth=None):
    from cluster_support import NO_SHELL_HERE, configured_node, own_machine
    node = configured_node()
    if node and node['role'] not in ('local', 'monitor'):
        return False
    limited, account = None, None
    if not security.socket_authorized(session.get('auth_id')):
        # Not an administrator: only the limited shell, and only where it was turned on for them. What else the page asks for
        # (a container, an AI session) is not looked at.
        import access
        limited = request.args.get('server') or (node['id'] if node else access.THIS)
        account = security.limited_terminal_of(session.get('auth_id'), limited)
        if not account:
            return False
    sid = request.sid
    if own_machine(node, request.args.get('server')):
        def refuse():
            socketio.emit('terminal_output', f'\r\n[{NO_SHELL_HERE}]\r\n', namespace='/terminal', to=sid)
            socketio.emit('terminal_exit', {}, namespace='/terminal', to=sid)
        socketio.start_background_task(refuse)
        return
    import activity
    label = activity.describe(activity.server_label(request.args.get('server') if node else None)) + (' · limited' if limited else '')
    security.record_for_session(session.get('auth_id'), 'terminal_opened', label)
    _term_opened[sid] = {'at': time.monotonic(), 'auth_id': session.get('auth_id'), 'where': label}
    if limited:
        return _open_limited(sid, node, limited, account)
    ai_name = request.args.get('name') if request.args.get('target') == 'ai' else None
    if node and request.args.get('server') != node['id']:
        # A Global: relay this browser terminal to a session on that server over the signed channel.
        import remote_terminal
        auth_id = session.get('auth_id')
        remote_terminal.attach(socketio, _term_sessions, sid, request.args.get('server'), auth_id,
                               namespace='/terminal', output_event='terminal_output', exit_event='terminal_exit',
                               authorized=lambda: _terminal_authorized(auth_id), info_event='terminal_info',
                               target='ai' if ai_name else 'shell', name=ai_name)
        return
    if request.args.get('target') == 'ai':
        return _attach_ai_locally(sid, ai_name)
    # An absent legacy default must not kill an otherwise usable shell.
    cwd = ATS_HOME if os.path.isdir(ATS_HOME) and os.access(ATS_HOME, os.X_OK) else os.path.expanduser('~')
    if not os.path.isdir(cwd):
        cwd = '/'
    try:
        pid, fd = pty.fork()
    except OSError as exc:
        app.logger.warning('Terminal PTY allocation failed: %s', exc)
        return False
    if pid == 0:
        try:
            os.chdir(cwd)
            # The shell belongs to the Monitor's account, but the Monitor's own secrets do not belong in every program started there.
            env = {k: v for k, v in os.environ.items() if k not in PRIVATE_ENVIRONMENT}
            env.update(TERM='xterm-256color', COLORTERM='truecolor', FORCE_COLOR='1')
            os.execvpe('/bin/bash', ['/bin/bash', '--login'], env)
        except OSError:
            os.write(2, b'Unable to start terminal shell.\r\n')
            os._exit(1)
    ptyutil.set_nonblocking(fd)
    _term_sessions[sid] = {'fd': fd, 'pid': pid, 'auth_id': session.get('auth_id')}
    socketio.start_background_task(_read_pty, sid, fd)
    try:
        import pwd
        user = pwd.getpwuid(os.geteuid()).pw_name
    except (ImportError, KeyError):
        user = ''
    # The toolbar says which account the shell runs as (sent once the connection is up, not from inside connect).
    socketio.start_background_task(lambda: socketio.emit('terminal_info', {'user': user}, namespace='/terminal', to=sid))


def _open_limited(sid, node, server, account):
    """The powerless shell of someone who is not an administrator. ATS on that server makes the sandbox; when it cannot, that is
    said here and nothing else is opened instead."""
    import limited_terminal
    auth_id = session.get('auth_id')
    if node and server != node['id']:
        import remote_terminal
        remote_terminal.attach(socketio, _term_sessions, sid, server, auth_id, namespace='/terminal', output_event='terminal_output', exit_event='terminal_exit',
                               authorized=lambda: _terminal_authorized(auth_id, server), info_event='terminal_info', target='limited', account=limited_terminal.account_of(account))
        if sid in _term_sessions:
            _term_sessions[sid]['limited'] = server
        return

    def refuse(message):
        def tell():
            socketio.emit('terminal_output', f'\r\n[{message}]\r\n', namespace='/terminal', to=sid)
            socketio.emit('terminal_exit', {}, namespace='/terminal', to=sid)
        socketio.start_background_task(tell)
    try:
        argv, env, unit, module = limited_terminal.local_command(server, account)
        pid, fd = pty.fork()
    except (limited_terminal.Unavailable, OSError) as exc:
        return refuse('Could not open a terminal: ' + str(exc)[:300])
    if pid == 0:
        try:
            os.chdir('/')
            os.execvpe(argv[0], argv, env)
        except OSError:
            os.write(2, b'Unable to open the limited terminal.\r\n')
        os._exit(1)
    ptyutil.set_nonblocking(fd)
    _term_sessions[sid] = {'fd': fd, 'pid': pid, 'auth_id': auth_id, 'limited': server, 'stop': lambda: module.stop(unit)}
    socketio.start_background_task(_read_pty, sid, fd)
    user = unit.rsplit('-', 1)[0]
    socketio.start_background_task(lambda: socketio.emit('terminal_info', {'user': user}, namespace='/terminal', to=sid))


def _attach_ai_locally(sid, name):
    """Show a Claude Code, Codex or Antigravity session that ATS keeps in tmux on this server: the terminal runs `tmux attach` as the
    AI sessions account, so closing it only detaches and the session keeps running."""
    import ai_sessions

    def refuse(message):
        def tell():
            socketio.emit('terminal_output', f'\r\n[{message}]\r\n', namespace='/terminal', to=sid)
            socketio.emit('terminal_exit', {}, namespace='/terminal', to=sid)
        socketio.start_background_task(tell)
    try:
        argv, entry, env = ai_sessions.attach_local(name)
    except ValueError as exc:
        return refuse('Could not open the session: ' + str(exc)[:300])
    try:
        pid, fd = pty.fork()
    except OSError as exc:
        app.logger.warning('Terminal PTY allocation failed: %s', exc)
        return False
    if pid == 0:
        try:
            if os.geteuid() == 0 and entry.pw_uid != 0:
                os.initgroups(entry.pw_name, entry.pw_gid)
                os.setgid(entry.pw_gid)
                os.setuid(entry.pw_uid)
            os.chdir(entry.pw_dir if os.path.isdir(entry.pw_dir) else '/')
            os.execvpe(argv[0], argv, env)
        except OSError:
            os.write(2, b'Unable to open the session.\r\n')
        os._exit(1)
    ptyutil.set_nonblocking(fd)
    _term_sessions[sid] = {'fd': fd, 'pid': pid, 'auth_id': session.get('auth_id'), 'ai': True}
    socketio.start_background_task(_read_pty, sid, fd)
    socketio.start_background_task(lambda: socketio.emit('terminal_info', {'user': entry.pw_name}, namespace='/terminal', to=sid))


@socketio.on('terminal_input', namespace='/terminal')
def on_term_input(data=None):
    sess = _term_sessions.get(request.sid)
    if sess and not _terminal_authorized(sess.get('auth_id'), sess.get('limited')):
        socketio.server.disconnect(request.sid, namespace='/terminal')
        return
    value = data.get('input') if isinstance(data, dict) else None
    if sess and sess.get('relay'):
        sess['relay'].write(value)
        return
    if sess and isinstance(value, str):
        try:
            if ptyutil.write_all(sess['fd'], value.encode()) < len(value.encode()):
                emit('terminal_output', '\r\n[input dropped: the program is not reading its input]\r\n')
        except OSError:
            pass


@socketio.on('terminal_resize', namespace='/terminal')
def on_term_resize(data=None):
    sess = _term_sessions.get(request.sid)
    if sess and not _terminal_authorized(sess.get('auth_id'), sess.get('limited')):
        socketio.server.disconnect(request.sid, namespace='/terminal')
        return
    if sess and isinstance(data, dict):
        try:
            rows = max(1, min(1000, int(data.get('rows', 24))))
            cols = max(1, min(1000, int(data.get('cols', 80))))
            if sess.get('relay'):
                sess['relay'].resize(rows, cols)
                return
            fcntl.ioctl(sess['fd'], termios.TIOCSWINSZ, struct.pack('HHHH', rows, cols, 0, 0))
        except (OSError, ValueError, TypeError, OverflowError):
            pass


@socketio.on('disconnect', namespace='/terminal')
def on_term_disconnect(reason=None):
    _close_terminal(request.sid)
    _terminal_closed(request.sid)

if __name__ == '__main__':
    from launch import direct_bind
    _host, _port = direct_bind()
    socketio.run(app, host=_host, port=_port, allow_unsafe_werkzeug=True)
