"""The "Back soon" page: what visitors see while nothing answers on a site's port. See docs/back-soon.md.

cloudflared sends every visitor to http://localhost:PORT. While a site restarts, or is down, nobody listens there, and the visitor gets
Cloudflare's error page. This program fills that gap without standing in the way of a site that works: it watches which of the sites'
ports have a listener, and for those that have none it asks the kernel (nftables) to lead new local connections to its own small page.
The moment the site listens again, it is led there no more, and a few seconds later the rule is gone. While every site is up there is
no rule at all.

Why not a proxy in front of every site: that would be one more thing that can fail for sites that are fine.

It must never hide that a site is down:
  - the answer is 503, which every check counts as down, with a header that says who answers
  - ATS's own checks come from SOURCE, which the rule leaves alone, so they see exactly what is there
  - a port is only led away after a real attempt to connect to it was refused
And it must never outlive its reason: an entry ends by itself after a few seconds, and systemd removes the rules when this program ends.

The same file is the program of ats-soon.service (user without rights, except to change the network rules) and the part of ATS that
installs it and tells it the ports.
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time

SOURCE = '127.0.0.78'              # ATS's own checks connect from here (any address of 127.0.0.0/8 is this machine)
UNIT = USER = 'ats-soon'
TABLE = 'ats_soon'
MARK = 'X-ATS-Back-Soon'
OPS = {'soon.get', 'soon.set'}
TICK, LAST, AGAIN = .2, 20, 7      # seconds: between two looks, how long an entry lives, and when it is renewed
STAY = 10                          # seconds the empty rule stays: without one the kernel drops the visitors who are just being given the page
FIRST_PORT = 7990

PAGE = b'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<meta name="color-scheme" content="light dark">
<title>Back soon</title>
<noscript><meta http-equiv="refresh" content="15"></noscript>
<style>
:root{--back:#faf9f6;--text:#1f1e1b;--soft:#66635b;--line:#dedbd2;--dot:#c2541f}
@media (prefers-color-scheme:dark){:root{--back:#1b1a17;--text:#f0eee8;--soft:#a8a498;--line:#3a3832;--dot:#f08a52}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;min-height:100dvh;display:grid;place-items:center;padding:24px;background:var(--back);color:var(--text);font:17px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:30rem;width:100%}
h1{font-size:clamp(1.9rem,7vw,2.6rem);line-height:1.15;letter-spacing:-.02em;margin:0 0 .6rem;font-weight:650}
p{margin:0;color:var(--soft)}
.now{display:flex;align-items:center;gap:.6rem;margin-top:1.6rem;padding-top:1.2rem;border-top:1px solid var(--line);font-size:.95rem}
.now i{flex:none;width:.6rem;height:.6rem;border-radius:50%;background:var(--dot)}
@media (prefers-reduced-motion:no-preference){.now i{animation:b 1.8s ease-in-out infinite}@keyframes b{50%{opacity:.25}}}
</style>
</head>
<body>
<main>
<h1>Back soon</h1>
<p>This site is not available right now. It is restarting, or something is being fixed.</p>
<p class="now" role="status"><i aria-hidden="true"></i><span id="s">This page opens the site as soon as it is back.</span></p>
</main>
<script>
(function(){
var n=0;
function ask(){
  n++;
  fetch(location.href,{method:'HEAD',cache:'no-store',redirect:'manual'}).then(function(r){
    if(r.type==='opaqueredirect'||(!r.headers.has('X-ATS-Back-Soon')&&!(r.status>=502&&r.status<=530))){location.replace(location.href)}else{later()}
  },later);
}
function later(){setTimeout(ask,n<20?3000:n<60?10000:30000)}
later();
})();
</script>
</body>
</html>
'''
PLAIN = json.dumps({'error': 'This site is not available right now. Try again in a moment.', 'code': 'back_soon'}).encode() + b'\n'


# ── the page ────────────────────────────────────────────────────────────────
def reply(head):
    """What one request gets. `head`: its first bytes, up to the empty line."""
    lines = head.decode('latin-1').split('\r\n')
    method, accept = lines[0].split(' ')[0].upper(), ''
    for line in lines[1:]:
        name, _, value = line.partition(':')
        if name.strip().lower() == 'accept':
            accept = value.lower()
    page = 'text/html' in accept
    body, kind = (PAGE, 'text/html; charset=utf-8') if page else (PLAIN, 'application/json')
    policy = "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'\r\n" if page else ''
    top = (f'HTTP/1.1 503 Service Unavailable\r\nContent-Type: {kind}\r\nContent-Length: {len(body)}\r\nRetry-After: 10\r\nCache-Control: no-store\r\n'
           f'{MARK}: 1\r\nX-Content-Type-Options: nosniff\r\nVary: Accept\r\n{policy}Connection: close\r\n\r\n').encode()
    return top + (b'' if method == 'HEAD' else body)


def answer(connection):
    """One visitor. What is sent along is read for a moment and thrown away, or the visitor might not get the answer."""
    try:
        with connection:
            connection.settimeout(5)
            data, end = b'', time.monotonic() + 10
            while b'\r\n\r\n' not in data and len(data) < 65536 and time.monotonic() < end:
                more = connection.recv(8192)
                if not more:
                    break
                data += more
            if not data:
                return
            connection.sendall(reply(data.split(b'\r\n\r\n')[0]))
            connection.shutdown(socket.SHUT_WR)
            connection.settimeout(1)
            end = time.monotonic() + 3
            while time.monotonic() < end and connection.recv(65536):
                pass
    except OSError:
        pass


def serve(listener, most=256):
    places = threading.BoundedSemaphore(most)

    def one(connection):
        try:
            answer(connection)
        finally:
            places.release()
    while True:
        try:
            connection, _ = listener.accept()
        except OSError:
            time.sleep(.1)
            continue
        places.acquire()
        threading.Thread(target=one, args=(connection,), daemon=True).start()


# ── who listens ─────────────────────────────────────────────────────────────
def listening(paths=('/proc/net/tcp', '/proc/net/tcp6')):
    """Every port somebody listens on. The kernel lists the listeners first, so the rest of a long table is not read."""
    ports = set()
    for path in paths:
        try:
            with open(path) as stream:
                next(stream, None)
                for line in stream:
                    parts = line.split(None, 4)
                    if parts[3] != '0A':
                        break
                    ports.add(int(parts[1].rsplit(':', 1)[1], 16))
        except (OSError, IndexError, ValueError):
            continue
    return ports


def there(port, behind=False):
    """Whether something takes connections. `behind`: a container, whose port Docker holds before the app in it listens. Docker hangs up
    at once then, and an app waits for the question."""
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=1, source_address=(SOURCE, 0)) as s:
            if behind:
                s.settimeout(.25)
                try:
                    return bool(s.recv(1))
                except (socket.timeout, TimeoutError):
                    return True
            return True
    except (socket.timeout, TimeoutError):                   # somebody is there and very busy
        return True
    except OSError:
        return False


class Watch:
    """Which ports are down. `ports` is {port: 'app' or 'container'}."""
    def __init__(self, listeners=listening, probe=there, clock=time.monotonic):
        self.listeners, self.probe, self.clock = listeners, probe, clock
        self.down, self.good, self.asked = set(), {}, {}

    def look(self, ports):
        now, up, down = self.clock(), self.listeners(), set()
        for port, kind in ports.items():
            box = kind == 'container'
            if port not in up:
                self.good.pop(port, None)
                # Not in the list and still reachable: there are ways to publish a port that show no listener. Only a refusal counts.
                if port in self.down and now - self.asked.get(port, 0) < 2:
                    down.add(port)
                    continue
                self.asked[port] = now
                if not self.probe(port, box):
                    down.add(port)
            elif port not in self.good or box and now - self.good[port] > 15:
                if box and port in self.down and now - self.asked.get(port, 0) < .5:
                    down.add(port)
                    continue
                self.asked[port] = now
                if self.probe(port, box):
                    self.good[port] = now
                else:
                    self.good.pop(port, None)
                    down.add(port)
        for known in (self.good, self.asked):
            for port in set(known) - set(ports):
                del known[port]
        self.down = down
        return down


# ── the rules ───────────────────────────────────────────────────────────────
class Rules:
    """The table exists only while a site is down."""
    def __init__(self, port, run=None):
        self.port, self.run, self.there, self.now, self.renew = port, run or self._nft, False, set(), 0

    @staticmethod
    def _nft(text):
        done = subprocess.run([shutil.which('nft', path='/usr/sbin:/sbin:/usr/bin:/bin') or 'nft', '-f', '-'], input=text, capture_output=True, text=True, timeout=10)
        if done.returncode:
            raise OSError((done.stderr or 'nft failed').strip().splitlines()[0][:300])

    def clear(self):
        self.run(f'add table ip {TABLE}\ndelete table ip {TABLE}\n')
        self.there, self.now = False, set()

    def set(self, down, now):
        if not down:
            if self.there and self.now:
                self._write(())
                self.now, self.renew = set(), now + STAY
            elif self.there and now >= self.renew:
                self.clear()
            return
        if down == self.now and now < self.renew:
            return
        self._write(down)
        self.there, self.now, self.renew = True, set(down), now + AGAIN

    def _write(self, down):
        entries = ', '.join(f'{p} timeout {LAST}s' for p in sorted(down))
        entries = entries and f' elements = {{ {entries} }}'
        # One step for the kernel: from one list of ports to the next, with nothing in between.
        self.run(f'''add table ip {TABLE}
delete table ip {TABLE}
table ip {TABLE} {{
 set down {{ type inet_service; flags timeout;{entries} }}
 chain out {{
  type nat hook output priority -110; policy accept;
  ip saddr {SOURCE} return
  ip daddr 127.0.0.0/8 tcp dport @down redirect to :{self.port}
 }}
}}
''')


def _ports(path, before):
    """{port: kind} from the file ATS writes, and its mark."""
    try:
        mark = os.stat(path).st_mtime_ns
        if mark == before[1]:
            return before
        with open(path) as stream:
            value = json.load(stream)
        return {int(p): k for p, k in value['ports'].items() if 0 < int(p) < 65536}, mark
    except FileNotFoundError:
        return {}, None
    except (OSError, ValueError, KeyError, AttributeError, TypeError):
        return before


def main(folder, run):
    for port in range(FIRST_PORT, FIRST_PORT + 200):
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            listener.bind(('127.0.0.1', port))
            break
        except OSError:
            listener.close()
    else:
        raise SystemExit('No free port for the page')
    listener.listen(256)
    threading.Thread(target=serve, args=(listener,), daemon=True).start()
    watch, rules, ports, problem, told = Watch(), Rules(port), ({}, None), None, None
    try:
        rules.clear()
    except (OSError, subprocess.SubprocessError) as error:
        problem = str(error)
    while True:
        ports = _ports(os.path.join(folder, 'ports.json'), ports)
        down = watch.look({p: k for p, k in ports[0].items() if p != port})
        try:
            rules.set(down, time.monotonic())
            if down:
                problem = None
        except (OSError, subprocess.SubprocessError) as error:      # without rules visitors see what they saw before
            if str(error) != problem:
                print(f'The network rules could not be changed: {error}', file=sys.stderr, flush=True)
            problem = str(error)
            time.sleep(5)
        now = {'page': port, 'down': sorted(down), 'problem': problem}
        if now != told:
            told = now
            with open(os.path.join(run, 'state.json.new'), 'w') as stream:
                json.dump(now, stream)
            os.replace(os.path.join(run, 'state.json.new'), os.path.join(run, 'state.json'))
        time.sleep(TICK)


# ── ATS's part ──────────────────────────────────────────────────────────────
def _folder():
    return os.environ.get('ATS_SOON_DIR') or '/var/lib/ats-soon'


def _run_folder():
    return os.environ.get('ATS_SOON_RUN') or '/run/ats-soon'


def _library():
    return os.environ.get('ATS_SOON_LIB') or '/usr/local/lib/ats-soon'


def _settings(a):
    return os.path.join(a.ATS_HOME, 'soon.json')


def on(a):
    try:
        with open(_settings(a)) as stream:
            return json.load(stream).get('on') is not False
    except (OSError, ValueError, AttributeError):
        return True


def _unit_text():
    return f"""[Unit]
Description=The "Back soon" page for sites managed by ATS that are down
After=network.target

[Service]
Type=simple
User={USER}
RuntimeDirectory=ats-soon
RuntimeDirectoryMode=0755
ExecStartPre=+-/usr/sbin/modprobe -q -a nf_tables nft_chain_nat nft_redir
ExecStart=/usr/bin/python3 -sEB {_library()}/ats_soon.py {_folder()} {_run_folder()}
ExecStopPost=+-/usr/sbin/nft delete table ip {TABLE}
Restart=always
RestartSec=2
MemoryMax=128M
TasksMax=300
NoNewPrivileges=true
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK
RestrictNamespaces=true
RestrictSUIDSGID=true

[Install]
WantedBy=multi-user.target
"""


def sites(a):
    """{port: kind} of the websites on this server that visitors can come to. A copy that waits on a second server has none."""
    import ats_copies
    waiting = {n for rec in ats_copies.read(a).values() if rec['role'] == 'secondary' for n in rec['names']}
    rows = a.db.query("SELECT name, port, runtime, domain FROM services", fetch_all=True)
    return {int(r['port']): 'container' if r['runtime'] in ('docker', 'compose') else 'app' for r in rows if r['port'] and r['domain'] and r['name'] not in waiting}


def problem():
    """Why this server cannot do it, or None."""
    if not sys.platform.startswith('linux'):
        return 'Only Linux can do this'
    if not shutil.which('nft', path='/usr/sbin:/sbin:/usr/bin:/bin'):
        return 'nftables is not installed on this server'
    return None


def round_(a):
    """Keep the program as this ATS version has it, and tell it the ports."""
    import ats_databases
    import ats_manage_runtime as runtime
    import pwd
    unit = a._unit_path(UNIT)
    ports = sites(a) if on(a) and not problem() else {}
    if ports:                                                # and the sign-in in front of the private sites, which ATS starts again
        import ats_gate
        gate = ats_gate.port(a)
        ports.update({gate: 'app'} if gate else {})
    if not ports:                                            # off, or there is no site
        if os.path.exists(unit):
            a.run_root(['systemctl', 'disable', '--now', UNIT])
            os.unlink(unit)
            a.run_root(['systemctl', 'daemon-reload'])
        return False
    try:
        pwd.getpwnam(USER)
    except KeyError:
        a.run_root(['useradd', '--system', '--user-group', '--no-create-home', '--home-dir', '/nonexistent', '--shell', '/usr/sbin/nologin', USER])
    for folder in (_folder(), _library()):
        os.makedirs(folder, mode=0o755, exist_ok=True)

    def put(path, text):
        try:
            with open(path) as stream:
                if stream.read() == text:
                    return False
        except OSError:
            pass
        runtime.atomic(path, text, 0o644)
        return True
    put(os.path.join(_folder(), 'ports.json'), json.dumps({'ports': {str(p): k for p, k in sorted(ports.items())}}))
    with open(__file__) as stream:
        changed = put(os.path.join(_library(), 'ats_soon.py'), stream.read())
    changed = ats_databases._write_unit(a, UNIT, _unit_text()) or changed
    if changed:
        a.run_root(['systemctl', 'enable', UNIT])
    if changed or not a.check_systemd_active(UNIT):
        a.run_root(['systemctl', 'restart', UNIT])
    return True


async def worker(a):
    import asyncio
    told = None
    while True:
        try:
            await asyncio.to_thread(round_, a)
            told = None
        except Exception as error:
            if str(error) != told:
                told = str(error)
                a.logger.warning(f'The "Back soon" page: {told[:300]}')
        await asyncio.sleep(5)


def get(a, args=None):
    out = {'on': on(a), 'problem': problem(), 'install': None, 'down': []}
    if out['problem'] and 'nftables' in out['problem']:
        out['install'] = 'nftables'
    ports = sites(a)
    out['sites'] = len(ports)
    if out['on'] and not out['problem'] and ports:
        try:
            with open(os.path.join(_run_folder(), 'state.json')) as stream:
                state = json.load(stream)
            out['problem'] = state.get('problem') and f"This server's network rules could not be changed: {state['problem']}"
            names = {r['port']: r['name'] for r in a.db.query('SELECT name, port FROM services', fetch_all=True)}
            out['down'] = sorted(names[p] for p in state.get('down', []) if p in names and p in ports)
        except (OSError, ValueError):
            pass                                             # it starts within a few seconds
    return out


def set_(a, args):
    import ats_manage_runtime as runtime
    if set(args) - {'on'} or not isinstance(args.get('on'), bool):
        raise a.ServiceOpError('on must be true or false', 'validation')
    runtime.atomic(_settings(a), json.dumps({'on': args['on']}))
    if not args['on']:
        round_(a)                                            # at once: the rules go with the program
    return get(a)


def run(a, op, args):
    return {'soon.get': get, 'soon.set': set_}[op](a, args)


if __name__ == '__main__':
    main(*sys.argv[1:3])
