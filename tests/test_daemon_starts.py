"""The daemon really starts, in both roles, and stays up: `app.py --daemon` as its systemd unit runs it, with systemctl played.

Everything else tests the daemon's parts one by one (tests/machine.py runs its loops itself), so only this notices a fault in
run_daemon(). Such a fault takes a server off the Monitor with the next update."""
import builtins
import os
from pathlib import Path
import shutil
import socket
import subprocess
import symtable
import sys
import tempfile
import time
import unittest

os.environ.setdefault('ATS_GITHUB_CLI', 'off')
ROOT = Path(__file__).resolve().parents[1]
STAYS = 4                       # seconds it has to run once every worker has been started


def free_port():
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


@unittest.skipUnless(os.geteuid() == 0, 'ATS runs as root only')
class DaemonStarts(unittest.TestCase):
    def start(self, role, **details):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        root = Path(holder.name)
        for name in ('home', 'bin'):
            (root / name).mkdir()
        shutil.copytree(ROOT, root / 'ats', ignore=shutil.ignore_patterns('.git', 'tests', 'docs', 'files', '__pycache__'))      # it writes beside its code
        (root / 'bin' / 'systemctl').write_text('#!/bin/sh\nexit 0\n')
        (root / 'bin' / 'systemctl').chmod(0o755)
        (root / 'config.yml').write_text(f'ats_home: {root}/home\nservice_user: root\ndefault_storage: {root}/home\nmain_domain: example.com\n')
        from ats_cluster import Store
        Store(root / 'cluster.sqlite3').configure(role, 'test', **details)
        self.remote = free_port()
        env = dict(os.environ, ATS_CONFIG_FILE=str(root / 'config.yml'), ATS_CLUSTER_DB=str(root / 'cluster.sqlite3'), ATS_HOME=str(root / 'home'),
                   ATS_AI_SOCKET_DIR=str(root / 'ai'), ATS_SOON_DIR=str(root / 'soon'), ATS_REMOTE_PORT=str(self.remote),
                   HOME=str(root / 'home'), PATH=f"{root}/bin:{os.environ['PATH']}", ATS_DOCKER_SOCKET='/nonexistent', TERM='dumb')
        log = open(root / 'log', 'w+')
        self.addCleanup(log.close)
        daemon = subprocess.Popen([sys.executable, str(root / 'ats' / 'app.py'), '--daemon'], env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log, cwd=root)
        self.addCleanup(daemon.wait)
        self.addCleanup(daemon.kill)

        def said():
            log.flush()
            return (root / 'log').read_text()[-3000:]
        return daemon, said

    def stays(self, daemon, said, port):
        end = time.monotonic() + 30
        while time.monotonic() < end and daemon.poll() is None:
            with socket.socket() as probe:
                if probe.connect_ex(('127.0.0.1', port)) == 0:
                    break
            time.sleep(.2)
        else:
            self.fail(f'the daemon {"never listened" if daemon.poll() is None else "ended"}\n' + said())
        time.sleep(STAYS)
        self.assertIsNone(daemon.poll(), said())
        self.assertNotIn('A background worker of ATS stopped', said())
        self.assertNotIn('NameError', said())

    def test_a_server_that_joined_a_monitor(self):
        daemon, said = self.start('global', api_domain='https://test.example.com')
        self.stays(daemon, said, self.remote)

    def test_a_primary_local_of_an_earlier_setup(self):
        from ats_old_receiver import PORT                       # a fixed one: the tunnels of those setups lead there
        with socket.socket() as probe:
            if probe.connect_ex(('127.0.0.1', PORT)) == 0:
                self.skipTest(f'port {PORT} is in use here')
        daemon, said = self.start('local', webhook='hooks.example.com')
        self.stays(daemon, said, PORT)


class NamesExist(unittest.TestCase):
    """Every global name a function uses is made somewhere in its module. Python finds out only when that line runs."""

    def test_no_function_uses_a_name_that_is_not_there(self):
        missing = []
        for path in sorted([*ROOT.glob('*.py'), *ROOT.glob('companion/*.py'), *ROOT.glob('tools/*.py')]):
            top = symtable.symtable(path.read_text(), str(path), 'exec')
            known = {s.get_name() for s in top.get_symbols() if s.is_assigned() or s.is_imported() or s.is_namespace()} | {'__file__', '__name__', '__doc__'}
            tables = [top]
            for table in tables:
                tables.extend(table.get_children())
                known |= {s.get_name() for s in table.get_symbols() if s.is_declared_global() and (s.is_assigned() or s.is_imported())}
            missing += [f'{path.name}: {t.get_name()} (line {t.get_lineno()}) uses {s.get_name()}' for t in tables for s in t.get_symbols()
                        if s.is_global() and s.is_referenced() and s.get_name() not in known and not hasattr(builtins, s.get_name())]
        self.assertEqual(missing, [])


if __name__ == '__main__':
    unittest.main()
