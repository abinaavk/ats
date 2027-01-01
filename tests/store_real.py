"""Starts the apps of the store in a real Docker, through ATS itself: does each one answer, is what it writes kept, and can it be updated?

    sudo python3 tests/store_real.py [app ...]      (downloads the apps, some GB for all of them; removes each one again)
"""
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[1]), str(Path(__file__).resolve().parent)]
import ats_store  # noqa: E402
import test_manage_integration as base  # noqa: E402

# Starts and stops what a unit says, as systemd would.
SYSTEMCTL = r'''#!/usr/bin/env python3
import os, shlex, signal, subprocess, sys, time
state, units = os.environ['FAKE_STATE'], os.environ['FAKE_UNITS']
args = [a for a in sys.argv[1:] if not a.startswith('-')]
verb, name = args[0], args[1] if len(args) > 1 else ''
pid, path = state + '/pid_' + name, units + '/' + name + '.service'
def alive():
    try: return open('/proc/%%s/stat' %% open(pid).read()).read().rsplit(')', 1)[1].split()[0] != 'Z'
    except OSError: return False
def unit():
    lines = open(path).read().splitlines()
    get = lambda k: [l.partition('=')[2] for l in lines if l.startswith(k + '=')]
    return get, dict(os.environ, **dict(x.split('=', 1) for x in get('Environment')))
if verb in ('stop', 'restart') and os.path.exists(path):
    get, env = unit()
    subprocess.run(shlex.split(get('ExecStop')[0]), env=env, capture_output=True, timeout=120)
    for _ in range(300):
        if not alive(): break
        time.sleep(.1)
if verb in ('start', 'restart') and os.path.exists(path):
    get, env = unit()
    log = open(get('StandardOutput')[0].partition(':')[2], 'a')
    p = subprocess.Popen(shlex.split(get('ExecStart')[0]), env=env, cwd=get('WorkingDirectory')[0], stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
    open(pid, 'w').write(str(p.pid))
if verb == 'is-active': print('active' if alive() or name.startswith('cloudflared') else 'inactive')
if verb == 'show': print(0)
'''.replace('%%', '%')


class Real(base.HostAPI):
    def runTest(self):
        pass

    def setUp(self):
        super().setUp()
        self.fake('systemctl', SYSTEMCTL)
        for tool in ('git', 'docker'):                              # the real ones
            os.unlink(Path(self.env.bin) / tool)
        fixture = Path(self.env.root) / 'fixture.py'
        text = fixture.read_text().replace('health_check_deployment=lambda *a,**k:True\n', '').replace('RESTART_SETTLE_SECONDS=0', 'RESTART_SETTLE_SECONDS=2')
        fixture.write_text(text + "import ats_store\nats_store.CLOSED = ('/etc', '/var')\n")
        os.environ['FAKE_UNITS'] = str(self.systemd)
        self.media = tempfile.mkdtemp(prefix='media-')
        os.chmod(self.media, 0o755)
        Path(self.media, 'song.mp3').write_bytes(b'ID3')

    def call(self, op, args):
        r = subprocess.run(self.cli + ['--api', op], input=json.dumps(args), text=True, capture_output=True, timeout=900)
        result = json.loads(r.stdout.splitlines()[-1])
        if not result['ok']:
            raise RuntimeError(f"{op}: {result['error']}")
        return result['data']

    def look(self, port, host, path='/'):
        for _ in range(6):
            c = http.client.HTTPConnection('127.0.0.1', port, timeout=20)
            c.request('GET', path, headers={'Host': host, 'Accept': 'text/html', 'X-Forwarded-Proto': 'https', 'CF-Connecting-IP': '203.0.113.9'})
            r = c.getresponse()
            body = r.read().decode(errors='replace')
            c.close()
            if r.status in (301, 302, 303, 307, 308):
                path = re.sub(r'^https?://[^/]+', '', r.headers['Location']) or '/'
                path = path if path.startswith('/') else '/' + path
                continue
            return r.status, body
        return r.status, 'too many redirects'

    def ready(self, port, host):
        """Its page, and the seconds it took: some answer before they are done with starting."""
        began = time.monotonic()
        while True:
            try:
                status, body = self.look(port, host)
            except OSError as error:
                status, body = 0, str(error)
            if status == 200 and '<' in body:
                return body, time.monotonic() - began
            if time.monotonic() > began + 120:
                raise RuntimeError(f'answered {status}: {body[:200]!r}')
            time.sleep(2)

    def one(self, ident):
        app, began = ats_store.apps()[ident], time.monotonic()
        host = ident + '.example.com'
        made = self.call('store.install', {'app': ident, 'name': ident, 'domain': host, 'folders': {f['key']: self.media for f in app.get('folders') or ()}})
        took = time.monotonic() - began
        body, _ = self.ready(made['port'], host)
        title = (re.search(r'<title[^>]*>([^<]*)', body) or [None, '?'])[1].strip()
        data = Path(self.env.storage, 'database', ident)
        before = {str(p.relative_to(data)) for p in data.rglob('*') if p.is_file()}
        if app['first'] in ('admin', 'open', 'made') and not before:
            raise RuntimeError('it kept nothing in its volumes')
        for f in app.get('folders') or ():
            inside = subprocess.run(['docker', 'exec', f'ats-{ident}-{ident}-1', 'ls', f['inside']], capture_output=True, text=True).stdout
            if 'song.mp3' not in inside:
                raise RuntimeError(f"it does not see {f['inside']}")
            if subprocess.run(['docker', 'exec', '--user', '0', f'ats-{ident}-{ident}-1', 'touch', f['inside'] + '/x'], capture_output=True).returncode == 0:
                raise RuntimeError(f"it can write to {f['inside']}")
        self.call('store.update', {'name': ident})
        _, slow = self.ready(made['port'], host)
        lost = before - {str(p.relative_to(data)) for p in data.rglob('*') if p.is_file()}
        peak = subprocess.run(['docker', 'stats', '--no-stream', '--format', '{{.MemUsage}}', f'ats-{ident}-{ident}-1'], capture_output=True, text=True).stdout.strip()
        self.call('services.delete', {'name': ident, 'confirm': ident, 'delete_files': True, 'delete_backups': True})
        return f'{took:.0f} s to install, "{title}", {len(before)} files kept{f", {len(lost)} gone after the update: {sorted(lost)[:3]}" if lost else ""}, memory {peak}{f", ready {slow:.0f} s after its update" if slow > 3 else ""}'


if __name__ == '__main__':
    wrong = []
    for ident in sys.argv[1:] or ats_store.apps():
        case = Real()
        case.setUp()
        try:
            print(f'ok    {ident}: {case.one(ident)}', flush=True)
        except Exception as error:
            wrong.append(ident)
            print(f'WRONG {ident}: {error}', flush=True)
            for log in Path(case.env.storage, 'api', ident, 'logs').glob('*.log'):
                print('   ', '\n    '.join(log.read_text(errors='replace').splitlines()[-25:]))
            subprocess.run(['docker', 'ps', '--all'])
        finally:
            subprocess.run(f'docker rm -f $(docker ps -aq --filter name=ats-{ident}-) 2>/dev/null', shell=True, capture_output=True)
            subprocess.run('docker image prune --all --force', shell=True, capture_output=True) if os.environ.get('CI') else None
            shutil.rmtree(case.media, ignore_errors=True)
            case.tearDown()
    sys.exit(f'{len(wrong)} did not work: {", ".join(wrong)}' if wrong else 0)
