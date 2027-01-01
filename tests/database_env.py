"""A real PostgreSQL and the real gateway for the database tests: only systemd is played by this file. Needs root and PostgreSQL's
server programs; without them the tests that use it are skipped."""
import json
import os
import pwd
import re
import signal
import subprocess
import sys
import time
import unittest
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.dirname(os.path.abspath(__file__))]
import ats_api  # noqa: E402
import ats_databases  # noqa: E402
from harness import load_app  # noqa: E402

HOST = 'database.example.com'


def missing():
    if os.getuid() != 0:
        return 'needs root'
    if not ats_databases.bindir():
        return 'needs the PostgreSQL server programs'
    try:
        pwd.getpwnam('postgres')
    except KeyError:
        return 'needs the postgres user'
    return None


class Systemd:
    """Starts what the units ATS wrote say, as the user they say (the gateway: as nobody, there is no ats-db user here)."""
    def __init__(self, env):
        self.env, self.running, self.calls = env, {}, []

    def run_root(self, argv, timeout=60):
        self.calls.append(argv)
        if argv[0] != 'systemctl':
            return
        verb, names = argv[1], [x for x in argv[2:] if not x.startswith('-')]
        for name in names:
            if verb in ('stop', 'restart') or (verb == 'disable' and '--now' in argv):
                self.stop(name)
            if verb in ('start', 'restart') or (verb == 'enable' and '--now' in argv):
                self.start(name)

    def start(self, name):
        if name not in (ats_databases.POSTGRES, ats_databases.GATEWAY, 'ats-rewind') or self.active(name):
            return
        with open(self.env.app._unit_path(name)) as stream:
            command = re.search(r'^ExecStart=(.*)$', stream.read(), re.M).group(1).split()
        user = 'nobody' if name == ats_databases.GATEWAY else 'postgres'
        if user == 'nobody':
            command = ['/usr/bin/python3'] + command[1:]
        log = open(os.path.join(self.env.root, name + '.log'), 'ab')
        self.running[name] = subprocess.Popen(['runuser', '-u', user, '--'] + command, stdout=log, stderr=log, cwd='/', start_new_session=True)
        log.close()

    def stop(self, name):
        process = self.running.pop(name, None)
        if process and process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL if name == ats_databases.GATEWAY else signal.SIGINT)
            process.wait(30)

    def active(self, name):
        return name in self.running and self.running[name].poll() is None

    def log(self, name):
        with open(os.path.join(self.env.root, name + '.log'), encoding='utf-8', errors='replace') as stream:
            return stream.read()


class DatabaseCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        reason = missing()
        if reason:
            raise unittest.SkipTest(reason)
        cls.env = load_app()
        cls.a = a = cls.env.app
        os.chmod(cls.env.root, 0o755)
        extra = {'ATS_DB_SOCKET_DIR': os.path.join(cls.env.root, 'socket'), 'ATS_DB_GATE_DIR': os.path.join(cls.env.root, 'gate'),
                 'ATS_DB_STATE': os.path.join(cls.env.root, 'gate-state', 'gateway.json')}
        os.environ.update(extra)
        os.mkdir(extra['ATS_DB_SOCKET_DIR'])
        import shutil
        shutil.chown(extra['ATS_DB_SOCKET_DIR'], 'postgres')
        units = os.path.join(cls.env.root, 'units')
        os.mkdir(units)
        a._unit_path = lambda name: os.path.join(units, name + '.service')
        cls.systemd = Systemd(cls.env)
        a.run_root = cls.systemd.run_root
        a.check_systemd_active = lambda name: cls.systemd.active(name) if name.startswith('ats-') else True
        a._systemctl_and_verify = lambda action, name: cls.systemd.calls.append([action, name])
        a._systemctl = lambda action, name: cls.systemd.calls.append([action, name])
        a.CloudflareManager.restart = lambda self, **k: None
        cls._group, ats_databases.GATE_USER = ats_databases.GATE_USER, 'nogroup'
        real = pwd.getpwnam
        pwd.getpwnam = lambda name: real('nobody') if name == 'nogroup' else real(name)
        cls.addClassCleanup(setattr, pwd, 'getpwnam', real)
        cls.addClassCleanup(setattr, ats_databases, 'GATE_USER', cls._group)
        cls.addClassCleanup(cls._end)
        cls.op('setup')

    @classmethod
    def _end(cls):
        for name in list(cls.systemd.running):
            cls.systemd.stop(name)
        for key in ('ATS_DB_SOCKET_DIR', 'ATS_DB_GATE_DIR', 'ATS_DB_STATE'):
            os.environ.pop(key, None)
        cls.env.close()

    @classmethod
    def op(cls, name, /, **args):
        return ats_api.run(cls.a, 'databases.' + name, args)

    def refused(self, code, name, /, **args):
        with self.assertRaises(self.a.ServiceOpError) as caught:
            self.op(name, **args)
        self.assertEqual(caught.exception.code, code, str(caught.exception))
        return str(caught.exception)

    @classmethod
    def add_service(cls, name, port, runtime='python'):
        code, data = os.path.join(cls.env.storage, 'api', name), os.path.join(cls.env.storage, 'database', name)
        for folder in (code, data):
            os.makedirs(folder)
        cls.a.db.query('INSERT INTO services(name,port,domain,storage_path,repo_url,runtime,container_port) VALUES (?,?,?,?,?,?,8000)',
                       (name, port, name + '.example.com', cls.env.storage, 'https://github.com/o/' + name + '.git', runtime))
        return code, data

    @classmethod
    def ask(cls, name, body=None, secret=None, host=HOST, address='203.0.113.9', path=None, headers=None):
        """A request the way the tunnel passes it on: to loopback, with the public Host and the visitor's address."""
        port = ats_databases.engine(cls.a)['gate_port']
        request = urllib.request.Request(f'http://127.0.0.1:{port}{path or "/" + name}', data=json.dumps(body).encode() if body is not None else None,
                                         headers=dict({'Host': host, 'CF-Connecting-IP': address}, **(headers or {})))
        if secret:
            request.add_header('Authorization', 'Bearer ' + secret)
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=30) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read())


def until(check, seconds=10):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return True
        time.sleep(0.1)
    return False
