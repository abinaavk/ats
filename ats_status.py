"""Light host status for fleet views: code versions and CPU, memory, disks (and whether every disk /etc/fstab expects is
mounted), SMART disk health, CPU temperature, load, uptime.

Standard library only, read from /proc and git, cheap enough to ask every few seconds without starting
the Monitor adapter. Nothing here is secret: no keys, paths of credentials, environment or service data.
"""
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import subprocess
import sys
import time

_cache = {}
_cpu_last = None


def _git(directory, *args, timeout=5):
    try:
        # safe.directory: the daemon runs as root over a checkout its operator owns; git >= 2.35.2 refuses that ("dubious
        # ownership") and every version then read as unknown. This is ATS's own code, which root runs anyway.
        result = subprocess.run(['git', '-c', 'safe.directory=' + str(directory), '-C', str(directory), *args], capture_output=True, text=True, timeout=timeout,
                                stdin=subprocess.DEVNULL, env={'PATH': '/usr/local/bin:/usr/bin:/bin', 'GIT_TERMINAL_PROMPT': '0',
                                                              'HOME': os.environ.get('HOME', '/root'), 'LC_ALL': 'C'})
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout.strip() if result.returncode == 0 else None


RELEASE = re.compile(r'v\d{1,4}\.\d{1,4}\.\d{1,4}')


def repo_info(directory, ttl=30):
    """Commit, branch and subject of a checkout; cached briefly because git is the slow part."""
    key = str(directory)
    cached = _cache.get(key)
    if cached and time.monotonic() - cached[0] < ttl:
        return cached[1]
    commit = _git(directory, 'rev-parse', 'HEAD')
    if not commit:
        # Set up by the installer: no git, each version in its own folder named after the release (see ats_update).
        folder = Path(directory).resolve()
        info = {'available': True, 'short': folder.name, 'version': folder.name, 'release': True} if folder.parent.name == 'releases' and RELEASE.fullmatch(folder.name) else {'available': False}
    else:
        branch = _git(directory, 'rev-parse', '--abbrev-ref', 'HEAD')
        tags = [t for t in (_git(directory, 'tag', '--points-at', 'HEAD') or '').split() if RELEASE.fullmatch(t)]
        version = max(tags, key=lambda t: [int(x) for x in t[1:].split('.')]) if tags else None
        info = {'available': True, 'commit': commit, 'short': version or commit[:7], 'version': version, 'detached': branch == 'HEAD',
                'branch': None if branch in (None, 'HEAD') else branch,
                'subject': (_git(directory, 'log', '-1', '--format=%s') or '')[:120],
                'date': _git(directory, 'log', '-1', '--format=%cI') or ''}
    _cache[key] = (time.monotonic(), info)
    return info


def forget():
    """Drop cached git facts (after an update)."""
    _cache.clear()


def _cpu_times():
    try:
        with open('/proc/stat') as stream:
            fields = [int(x) for x in stream.readline().split()[1:]]
    except (OSError, ValueError):
        return None
    idle = fields[3] + (fields[4] if len(fields) > 4 else 0)       # idle + iowait
    return idle, sum(fields[:8])


def cpu_percent():
    """Busy percentage since the previous call; with no recent previous call, over a short 0.25 s sample."""
    global _cpu_last
    now = _cpu_times()
    if now is None:
        return None
    if _cpu_last and 0.5 <= time.monotonic() - _cpu_last[2] <= 120:
        base = _cpu_last[:2]
    else:
        base = now
        time.sleep(0.25)
        now = _cpu_times() or now
    _cpu_last = (now[0], now[1], time.monotonic())
    total = now[1] - base[1]
    return round(100.0 * (1 - (now[0] - base[0]) / total), 1) if total > 0 else 0.0


def memory():
    try:
        values = {}
        with open('/proc/meminfo') as stream:
            for line in stream:
                key, _, rest = line.partition(':')
                values[key] = int(rest.split()[0]) * 1024
        total, available = values['MemTotal'], values.get('MemAvailable', values.get('MemFree', 0))
        return {'total': total, 'available': available, 'used_percent': round(100.0 * (total - available) / total, 1),
                'swap_total': values.get('SwapTotal', 0), 'swap_free': values.get('SwapFree', 0)}
    except (OSError, KeyError, ValueError, ZeroDivisionError):
        return None


def disks(extra=()):
    seen, result = set(), []
    for path in ('/', *extra):
        try:
            device = os.stat(path).st_dev
            if device in seen:
                continue
            seen.add(device)
            usage = shutil.disk_usage(path)
            # Same as df and the Monitor's Overview: used / (used + available); blocks reserved for root count as neither.
            result.append({'path': path, 'total': usage.total, 'free': usage.free, 'used_percent': round(100.0 * usage.used / (usage.used + usage.free), 1)})
        except (OSError, ZeroDivisionError):
            continue
    return result


# Filesystems in /etc/fstab that are not disks someone plugged in: never reported as missing.
# Network filesystems: a dead server can block stat/statvfs forever, so their space is never measured (mounted-or-not still is).
NETWORK_FS = {'nfs', 'nfs4', 'cifs', 'smb3', 'smbfs', 'sshfs', 'fuse.sshfs', 'glusterfs', 'fuse.glusterfs', 'ceph', 'fuse.ceph', '9p', 'davfs', 'fuse.rclone', 'afs'}
NOT_DISKS = {'swap', 'none', 'ignore', 'proc', 'sysfs', 'tmpfs', 'devtmpfs', 'devpts', 'cgroup', 'cgroup2', 'efivarfs', 'securityfs',
             'debugfs', 'tracefs', 'pstore', 'bpf', 'configfs', 'fusectl', 'hugetlbfs', 'mqueue', 'ramfs', 'squashfs', 'overlay', 'autofs'}
_SOURCE = re.compile(r'(UUID|LABEL|PARTUUID|PARTLABEL)=[A-Za-z0-9._ -]{1,64}|/dev/[A-Za-z0-9/._-]{1,80}')


def _unescape(field):
    """fstab and /proc/mounts write a space in a path as \\040 (and tab, newline, backslash the same way)."""
    return re.sub(r'\\([0-7]{3})', lambda m: chr(int(m.group(1), 8)), field)


def expected_mounts(fstab='/etc/fstab', mounts='/proc/self/mounts', limit=30):
    """Every disk /etc/fstab mounts at boot, and whether it is mounted now: a disk that was unplugged, died or failed to
    mount shows as mounted=False. Swap, kernel filesystems, bind mounts and noauto entries are not expected to be there.
    The source is shown only as a UUID, LABEL or /dev name (never a network share, which can carry a user name)."""
    try:
        table = Path(fstab).read_text(errors='replace')
        live = {os.path.normpath(_unescape(f[1])) for f in (line.split() for line in Path(mounts).read_text(errors='replace').splitlines()) if len(f) > 1}
    except OSError:
        return []                                       # cannot tell, so claim nothing
    result, seen = [], set()
    for line in table.splitlines():
        fields = line.split()
        if len(fields) < 3 or fields[0].startswith('#'):
            continue
        target, fstype = os.path.normpath(_unescape(fields[1])), fields[2]
        options = fields[3].split(',') if len(fields) > 3 else []
        if (fstype in NOT_DISKS or {'noauto', 'bind', 'rbind'} & set(options) or not target.startswith('/') or target == '/'
                or target in seen):
            continue
        seen.add(target)
        source = _unescape(fields[0])
        result.append({'path': target[:200], 'source': source if _SOURCE.fullmatch(source) else '', 'fstype': fstype[:20],
                       'mounted': target in live})
    return result[:limit]


# ── Disk health (SMART) ────────────────────────────────────────────────────────────────────────────────────────────────
SMART_TTL = 600                     # a disk's SMART data changes slowly: read it at most every ten minutes
# The ATA attributes that predict a dying disk: any of them above zero means sectors are already going bad.
WEAR = {5: 'reallocated', 187: 'reported_uncorrect', 197: 'pending', 198: 'uncorrectable'}
WEAR_TEXT = {'reallocated': 'reallocated sectors', 'pending': 'sectors waiting to be reallocated (unreadable)',
             'uncorrectable': 'sectors that could not be read', 'reported_uncorrect': 'read errors it could not correct',
             'media_errors': 'media errors'}
HOT = {True: 55, False: 70}         # °C: spinning disks, then SSDs
_SBIN = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
_smart_cache = None


def smart_available():
    """smartctl is installed (smartmontools); reading disks also needs root, which the ATS daemon and Monitor have."""
    return shutil.which('smartctl', path=_SBIN) is not None


def _smartctl(args, runner=subprocess.run, timeout=30):
    try:
        result = runner(['smartctl', '--json=c', *args], capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL,
                        env={'PATH': _SBIN, 'LC_ALL': 'C'})
    except (OSError, subprocess.TimeoutExpired):
        return None, None
    try:
        data = json.loads(result.stdout or '')
    except ValueError:
        data = None
    return result.returncode, data if isinstance(data, dict) else None


def _number(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _dict(value):
    return value if isinstance(value, dict) else {}


def _list(value):
    return value if isinstance(value, list) else []


def smart_disk(name, kind, runner=subprocess.run):
    """One disk's health: identity, temperature, hours, the counters that predict failure, and `problems`, each
    {key, level (bad|warn), value, text}. `available` is False when the disk is asleep (never woken for this) or has no
    SMART (most USB sticks)."""
    code, data = _smartctl(['-n', 'standby', '-i', '-H', '-A', '-l', 'selftest', '-d', kind, name], runner)
    if data is None:
        return None
    rotation = _number(data.get('rotation_rate'))
    info = {'device': name, 'model': str(data.get('model_name') or data.get('model_family') or '')[:60],
            'serial': str(data.get('serial_number') or '')[:40], 'rotational': bool(rotation and rotation > 0),
            'passed': _dict(data.get('smart_status')).get('passed'), 'temperature': _number(_dict(data.get('temperature')).get('current')),
            'power_on_hours': _number(_dict(data.get('power_on_time')).get('hours')), 'counters': {}, 'problems': [], 'available': True}
    if not isinstance(info['passed'], bool):
        messages = ' '.join(str(m.get('string', '')) for m in _list(_dict(data.get('smartctl')).get('messages')) if isinstance(m, dict))
        info.update(passed=None, available=False, reason='asleep' if 'STANDBY' in messages.upper() else 'no SMART data')
        return info
    problems = info['problems']
    if info['passed'] is False:
        problems.append({'key': 'failing', 'level': 'bad', 'value': None, 'text': 'SMART says the disk is FAILING'})
    for row in _list(_dict(data.get('ata_smart_attributes')).get('table')):
        key = WEAR.get(row.get('id')) if isinstance(row, dict) else None
        raw = _number(_dict(row.get('raw')).get('value')) if key else None
        if key and raw is not None:
            info['counters'][key] = int(raw) & 0xFFFFFFFF       # some firmware packs extra data into the high bytes
    nvme = _dict(data.get('nvme_smart_health_information_log'))
    if nvme:
        info['counters']['media_errors'] = int(_number(nvme.get('media_errors')) or 0)
        info['wear_percent'] = _number(nvme.get('percentage_used'))
        if nvme.get('critical_warning'):
            problems.append({'key': 'critical', 'level': 'bad', 'value': None, 'text': 'the disk reports a critical warning'})
        if (info['wear_percent'] or 0) >= 90:
            problems.append({'key': 'worn', 'level': 'warn', 'value': info['wear_percent'], 'text': f"{info['wear_percent']}% of its rated life is used"})
    for key, value in info['counters'].items():
        if value > 0:
            problems.append({'key': key, 'level': 'bad', 'value': value, 'text': f'{value} {WEAR_TEXT[key]}'})
    tests = _list(_dict(_dict(data.get('ata_smart_self_test_log')).get('standard')).get('table'))
    if tests and _dict(_dict(tests[0]).get('status')).get('passed') is False:
        problems.append({'key': 'selftest', 'level': 'bad', 'value': None,
                         'text': 'its last self-test failed: ' + str(_dict(tests[0].get('status')).get('string') or '')[:60]})
    if info['temperature'] is not None and info['temperature'] >= HOT[info['rotational']]:
        problems.append({'key': 'hot', 'level': 'warn', 'value': info['temperature'], 'text': f"is running hot ({info['temperature']} °C)"})
    return info


def smart_health(runner=subprocess.run, ttl=SMART_TTL):
    """SMART health of every disk on this host, or None when smartmontools is not installed. Cached for ten minutes,
    so a page refresh never runs smartctl, and a disk that has spun down is left asleep."""
    global _smart_cache
    if _smart_cache and time.monotonic() - _smart_cache[0] < ttl:
        return _smart_cache[1]
    if runner is subprocess.run and not smart_available():
        return None
    _, scan = _smartctl(['--scan-open'], runner)
    disks = []
    for device in _list(_dict(scan).get('devices')):
        name, kind = (device.get('name'), device.get('type') or 'auto') if isinstance(device, dict) else (None, None)
        if not isinstance(name, str) or not re.fullmatch(r'/dev/[A-Za-z0-9/_-]{1,40}', name) or not isinstance(kind, str) \
                or not re.fullmatch(r'[A-Za-z0-9_,+-]{1,30}', kind):
            continue
        disk = smart_disk(name, kind, runner)
        if disk:
            disks.append(disk)
    _smart_cache = (time.monotonic(), disks[:16])
    return _smart_cache[1]


# CPU temperature sensors (hwmon driver names): Intel, AMD, and the CPU zones of ARM boards such as a Raspberry Pi.
CPU_HWMON = ('coretemp', 'k10temp', 'zenpower', 'cpu_thermal', 'cpu-thermal', 'soc_thermal')
CPU_ZONES = ('x86_pkg_temp', 'cpu-thermal', 'cpu_thermal', 'soc_thermal', 'cpu0-thermal')


def _celsius(path):
    """A sysfs reading in millidegrees, or None (missing, unreadable, or not a believable temperature)."""
    try:
        value = int(Path(path).read_text().strip()) / 1000.0
    except (OSError, ValueError):
        return None
    return value if -40 <= value <= 150 else None


def _text(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return ''


def _sensor_number(path):
    found = re.search(r'\d+', path.name)
    return (int(found.group()) if found else 0, path.name)


def cpu_temperature(root='/sys/class'):
    """The CPU's own temperature: the whole package on Intel (coretemp "Package id 0"), Tctl/Tdie on AMD, the CPU zone on
    ARM boards; plus each core and the limits the chip itself reports (high, critical) when it has them. A motherboard
    (ACPI) sensor is not the CPU and is never reported as one. None when there is no CPU sensor (most virtual machines)."""
    base = Path(root)
    for hw in sorted(base.glob('hwmon/hwmon*')):
        name = _text(hw / 'name')
        if name not in CPU_HWMON:
            continue
        readings = []
        for source in sorted(hw.glob('temp*_input'), key=_sensor_number):     # temp2 before temp10, so cores stay in order
            prefix = source.name[:-len('_input')]
            value = _celsius(source)
            if value is not None:
                readings.append({'label': _text(hw / f'{prefix}_label') or prefix, 'celsius': value,
                                 'high': _celsius(hw / f'{prefix}_max'), 'critical': _celsius(hw / f'{prefix}_crit')})
        if not readings:
            continue
        # Tdie before Tctl: on AMD chips that report both, Tctl carries a fan-curve offset (up to 27 °C on some Ryzen/Threadripper).
        main = next((r for label in ('Package', 'Tdie', 'Tctl') for r in readings if r['label'].startswith(label)), None) or max(readings, key=lambda r: r['celsius'])
        return {'celsius': round(main['celsius'], 1), 'high': main['high'], 'critical': main['critical'], 'sensor': name,
                'cores': [round(r['celsius'], 1) for r in readings if r['label'].startswith('Core')][:64]}
    for zone in sorted(base.glob('thermal/thermal_zone*')):
        if _text(zone / 'type') in CPU_ZONES:
            value = _celsius(zone / 'temp')
            if value is not None:
                return {'celsius': round(value, 1), 'high': None, 'critical': None, 'sensor': _text(zone / 'type'), 'cores': []}
    return None


def temperature():
    """The CPU temperature in °C, or None (kept for callers of the older single figure)."""
    reading = cpu_temperature()
    return reading['celsius'] if reading else None


def uptime():
    try:
        return int(float(Path('/proc/uptime').read_text().split()[0]))
    except (OSError, ValueError, IndexError):
        return None


# systemd escapes characters in path-based names (mnt-my\x2ddisk.mount), so a backslash is part of a real unit name.
UNIT_NAME = r'[A-Za-z0-9@_.:\\-]{1,200}\.(service|socket|timer|mount|automount|swap|path|target|slice|scope|device)'
UNIT = __import__('re').compile(UNIT_NAME + r'\Z')


def failed_units(runner=subprocess.run, limit=20):
    """Names of failed systemd units on this host (read-only; empty when systemd is not available)."""
    try:
        result = runner(['systemctl', 'list-units', '--state=failed', '--no-legend', '--plain', '--no-pager', '--full'],
                        capture_output=True, text=True, timeout=8, stdin=subprocess.DEVNULL,
                        env={'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
    except (OSError, subprocess.TimeoutExpired):
        return []
    if result.returncode != 0:
        return []
    names = [line.split()[0] for line in result.stdout.splitlines() if line.split()]
    return [name for name in names if UNIT.match(name)][:limit]


def ops_alerts(path, limit=50):
    """Active, unacknowledged alerts the ATS collector raised (deployment, service, health, backup, disk). Read-only."""
    if not path or not os.path.isfile(path):
        return []
    import sqlite3
    try:
        db = sqlite3.connect(f'file:{path}?mode=ro', uri=True, timeout=3)
        try:
            rows = db.execute('SELECT alert_key,name,kind,message FROM ops_alerts WHERE active=1 AND acknowledged=0 ORDER BY id LIMIT ?', (limit,)).fetchall()
        finally:
            db.close()
    except sqlite3.Error:
        return []
    return [{'key': str(key)[:150], 'name': str(name)[:80], 'kind': str(kind)[:20], 'message': str(message or '')[:200]} for key, name, kind, message in rows]


def update_access():
    """Whether Update can fetch each checkout (see ats_update.check_access); None until the first background check ends."""
    try:
        import ats_update            # imported here: ats_update imports this module
        return ats_update.access_cached()
    except Exception:
        return None


def linux_updates():
    """How many Linux updates wait here, and since when; None before ATS has looked, or where it does not (ats_patches.py)."""
    try:
        import ats_patches
        return ats_patches.cached()
    except Exception:
        return None


def collect(adapter=None, storage=(), ops_db=None):
    """Everything a fleet view needs about this host, in one small JSON-safe dict."""
    checkout = Path(__file__).resolve().parent
    companion = Path(adapter).resolve().parent if adapter and Path(adapter).is_file() else None      # a separate copy only
    try:
        load = [round(x, 2) for x in os.getloadavg()]
    except OSError:
        load = None
    mounts = expected_mounts()
    cpu = cpu_temperature()
    return {'collected_at': int(time.time()), 'host': {'name': socket.gethostname(), 'kernel': platform.release(), 'python': sys.version.split()[0],
                                                       'cpus': os.cpu_count(), 'uptime': uptime(), 'failed_units': failed_units()},
            'alerts': ops_alerts(ops_db),
            'ats': repo_info(checkout), 'companion': repo_info(companion) if companion else {'available': False},
            'updates': update_access(), 'linux': linux_updates(),
            'metrics': {'cpu_percent': cpu_percent(), 'load': load, 'memory': memory(), 'temperature_c': cpu['celsius'] if cpu else None, 'cpu_temp': cpu,
                        'disks': disks((*storage, *(m['path'] for m in mounts if m['mounted'] and m['fstype'] not in NETWORK_FS))), 'mounts': mounts,
                        'smart': smart_health()}}
