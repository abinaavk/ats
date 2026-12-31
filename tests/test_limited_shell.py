"""The limited terminal. Its promise (nothing of the server is visible, none of its ports answer) is tested on a real systemd: that part
runs in CI, and on any machine where this suite runs as root under systemd. Everything around it is tested everywhere."""
import base64
import json
import os
from pathlib import Path
import pwd
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import ats_cluster as cluster
import ats_limited_shell as limited
import ats_oplog
import ats_remote
import ats_terminal as terminal
from harness import load_app

MAYA = {'id': 'a1b2c3d4e5f60718', 'name': 'Maya R.'}
RAVI = {'id': '0011223344556677', 'name': 'ravi'}


class Base(unittest.TestCase):
    def setUp(self):
        holder = tempfile.TemporaryDirectory(); self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)
        self.store = cluster.Store(self.root / 'cluster.sqlite3')
        self.store.configure('global', 'web-1', 'https://web-1.example.com')
        self.addCleanup(terminal.close_all)

    def ask(self, kind, **data):
        return ats_remote.dispatch(self.store, dict(data, kind=kind))

    def refused(self, kind, **data):
        with self.assertRaises(ats_remote.PublicError) as caught:
            self.ask(kind, **data)
        return str(caught.exception)


class EverywhereTests(Base):
    def test_a_server_that_cannot_make_it_says_so_and_opens_nothing_else(self):
        with mock.patch.object(limited, 'problem', return_value='This server does not run systemd'), mock.patch.object(terminal, '_spawn') as spawn:
            self.assertIn('does not run systemd', self.refused('term.allow', account=MAYA))
            self.assertIn('does not run systemd', self.refused('term.open', target='limited', account=MAYA))
            self.assertEqual(self.ask('term.accounts')['available'], False)
        spawn.assert_not_called()

    def test_only_an_account_that_was_let_in_gets_one(self):
        with mock.patch.object(limited, 'problem', return_value=''), mock.patch.object(terminal, '_spawn') as spawn:
            for account in (MAYA, None, {}, {'id': '../x'}, {'id': ''}, 'owner', ['owner']):
                self.refused('term.open', target='limited', account=account)
            self.store.kv_set(limited.KV, {MAYA['id']: {'user': 'ats-shell-mayar-000000', 'name': 'Maya', 'on': False}})
            self.assertIn('has no terminal on this server', self.refused('term.open', target='limited', account=MAYA))
            self.store.kv_set(limited.KV, {MAYA['id']: {'user': 'root', 'name': 'Maya', 'on': True}})                        # not a name ATS makes
            self.assertIn('has no terminal on this server', self.refused('term.open', target='limited', account=MAYA))
        spawn.assert_not_called()

    def test_a_user_that_gained_something_is_not_used(self):
        root = pwd.getpwuid(0)
        with mock.patch.object(limited.pwd, 'getpwnam', return_value=root), self.assertRaisesRegex(limited.ShellError, 'more than ATS gave'):
            limited._ordinary('x')
        plain = pwd.struct_passwd(('x', 'x', 990, 990, '', '/x', '/x'))
        with mock.patch.object(limited.pwd, 'getpwnam', return_value=plain):
            with mock.patch.object(limited.os, 'getgrouplist', return_value=[990, 27]), self.assertRaisesRegex(limited.ShellError, 'more than ATS gave'):
                limited._ordinary('x')
            with mock.patch.object(limited.os, 'getgrouplist', return_value=[990]):
                self.assertEqual(limited._ordinary('x'), plain)

    def test_names(self):
        self.assertRegex(limited.user_name(MAYA['id'], MAYA['name']), limited.USER.pattern + r'\Z')
        self.assertNotEqual(limited.user_name('1', 'maya'), limited.user_name('2', 'maya'))
        self.assertLessEqual(len(limited.user_name('1', 'x' * 80)), 32)
        self.assertRegex(limited.user_name('1', '; rm -rf / é'), limited.USER.pattern + r'\Z')

    def test_the_command(self):
        with mock.patch.object(limited, 'problem', return_value=''), mock.patch.object(limited, '_ordinary', return_value=pwd.struct_passwd(('u', 'x', 990, 990, '', '/x', '/x'))), \
                mock.patch.object(limited, '_own_addresses', return_value=['127.0.0.1', '203.0.113.9']), mock.patch.object(limited, '_resolver', return_value='/r'), \
                mock.patch.object(limited, 'private_paths', return_value=['/etc/ats', '/usr/local/ats "x"']):
            user = limited.user_name(MAYA['id'], MAYA['name'])
            self.store.kv_set(limited.KV, {MAYA['id']: {'user': user, 'name': 'Maya', 'on': True}})
            argv, env, unit, who = limited.command(self.store, MAYA)
        given = [argv[i + 1] for i, a in enumerate(argv) if a == '-p']
        self.assertEqual(who, user)
        for wanted in ('TemporaryFileSystem=/:ro', 'NoNewPrivileges=yes', 'CapabilityBoundingSet=', 'InaccessiblePaths=-"/usr/local/ats \\"x\\""'):
            self.assertIn(wanted, given)
        self.assertIn('203.0.113.9', next(p for p in given if p.startswith('IPAddressDeny=')))
        self.assertFalse([p for p in given if p.startswith('IPAddressAllow=')])
        self.assertIn('--uid=990', argv)
        script = argv[argv.index('-c') + 1]
        self.assertEqual(script.replace('$$', '$'), limited.CHECK)
        self.assertEqual(subprocess.run(['bash', '-n', '-c', limited.CHECK]).returncode, 0)
        self.assertNotIn(self.store.node()['secret'], ' '.join(argv))

    def test_the_check_inside_stops_a_shell_that_sees_too_much(self):
        """The same script outside a sandbox: it must refuse, whatever it finds first."""
        done = subprocess.run(['bash', '-c', limited.CHECK, 'ats-check', '0', '', '/etc/passwd'], capture_output=True, text=True, input='echo OPEN\n')
        self.assertEqual(done.returncode, 97)
        self.assertNotIn('OPEN', done.stdout)
        self.assertIn('none was opened', done.stdout)


@unittest.skipIf(limited.problem(), 'needs root and systemd: ' + limited.problem())
class RealTests(Base):
    def setUp(self):
        super().setUp()
        env = load_app(); self.addCleanup(env.close)
        self.app = env.app
        self.addCleanup(setattr, ats_remote, 'LOG_APP', ats_remote.LOG_APP)
        ats_remote.LOG_APP = self.app
        self.addCleanup(self.clean)

    def clean(self):
        terminal.close_all()
        for account in (MAYA, RAVI):
            limited.forbid(self.store, account['id'])
            user = limited.user_name(account['id'], account['name'])
            subprocess.run(['userdel', user], capture_output=True)
            subprocess.run(['rm', '-rf', '--', os.path.join(limited.HOMES, user)], capture_output=True)

    def shell(self, account, script, marker='DONE-42', wait=40):
        """Open one, run a script in it and return all it said."""
        sid = self.ask('term.open', target='limited', account=account, rows=40, cols=200, actor={'kind': 'person', 'name': account['name'], 'via': 'terminal'})['sid']
        self.sid = sid
        self.ask('term.input', sid=sid, data=base64.b64encode((script + '\necho DONE-$((6*7))\n').encode()).decode())
        seen, since, end = b'', 0, time.time() + wait
        while time.time() < end and marker.encode() not in seen:
            got = self.ask('term.read', sid=sid, since=since, wait=1)
            seen += base64.b64decode(got['data']); since = got['next']
            if got['exited']:
                break
        text = seen.decode('utf-8', 'replace')
        self.assertIn(marker, text)
        return text

    def test_what_it_is_and_what_it_cannot_see(self):
        made = self.ask('term.allow', account=MAYA)
        self.assertTrue(made['made'])
        entry = pwd.getpwnam(made['user'])
        self.assertEqual((entry.pw_shell, os.stat(made['home']).st_mode & 0o777, os.stat(made['home']).st_uid), ('/usr/sbin/nologin', 0o700, entry.pw_uid))
        secret = self.root / 'service' / '.env'
        secret.parent.mkdir(); secret.write_text('PASSWORD=hunter2\n')
        for folder in (self.root, secret.parent):
            folder.chmod(0o755)
        secret.chmod(0o644)                                        # world-readable, as a careless service leaves it
        in_usr = Path('/usr/local/ats-test-service'); in_usr.mkdir(exist_ok=True); (in_usr / '.env').write_text('PASSWORD=hunter3\n')
        self.addCleanup(lambda: subprocess.run(['rm', '-rf', '--', str(in_usr)]))
        server = socket.socket(); server.bind(('0.0.0.0', 0)); server.listen(50); self.addCleanup(server.close)
        port = server.getsockname()[1]
        near = socket.socket(socket.AF_UNIX); near.bind('\0ats-test'); near.listen(5); self.addCleanup(near.close)       # one without a file, which no folder hides
        shared = Path('/dev/shm/ats-test'); shared.write_text('hunter2'); self.addCleanup(shared.unlink)
        own = [a for a in limited._own_addresses() if ':' not in a]
        with mock.patch.object(limited, 'private_paths', return_value=limited.private_paths(self.store) + [str(self.root), str(in_usr)]):
            said = self.shell(MAYA, '\n'.join([
                'echo "id=$(id -un):$(id -Gn)"', f'cat {secret} {in_usr}/.env', 'echo "root=$(ls -A / | tr "\\n" " ")"', 'ls /home /var /run /etc/ats 2>&1',
                *(f'timeout 3 bash -c "exec 3<>/dev/tcp/{a}/{port}" 2>/dev/null && echo REACHED-{a.replace(".", "-")}' for a in own),
                'timeout 3 bash -c "exec 3<>/dev/tcp/169.254.169.254/80" 2>/dev/null && echo REACHED-metadata',
                'sudo -n id 2>&1 | head -1', 'su root -c id </dev/null 2>&1 | head -1', 'unshare -r id 2>&1 | head -1',
                'echo x > /usr/x 2>/dev/null && echo WROTE-$((1+1)); echo x > /etc/x 2>/dev/null && echo WROTE-$((1+1))',
                'ls /dev/shm; [ -e /dev/shm/ats-test ] && echo SHARED-$((1+1))',
                'python3 -c "import socket; s=socket.socket(socket.AF_UNIX); s.connect(chr(0)+\'ats-test\')" 2>/dev/null && echo LOCAL-$((1+1))',
                'echo "others=$(ps -eo user= | sort -u | tr "\\n" " ")"', 'echo "size=$(stty size)"', 'echo kept > ~/file', 'python3 -c "print(1+1)"']))
        self.assertIn(f"id={made['user']}:{made['user']}", said)
        for never in ('hunter2', 'hunter3', 'uid=0', 'WROTE-2', 'SHARED-2', 'LOCAL-2', 'REACHED-1', 'REACHED-m', 'REACHED-2'):
            self.assertNotIn(never, said.replace('echo REACHED-', 'echo '), never)
        self.assertRegex(said, r'size=40 200')
        self.assertEqual((Path(made['home']) / 'file').read_text(), 'kept\n')
        self.assertNotRegex(said, r'others=.*root')

    def test_two_accounts_do_not_see_each_other(self):
        first, second = self.ask('term.allow', account=MAYA), self.ask('term.allow', account=RAVI)
        self.assertNotEqual(first['user'], second['user'])
        (Path(first['home']) / 'mine').write_text('hunter2'); (Path(first['home']) / 'mine').chmod(0o666)
        said = self.shell(RAVI, f"cat {first['home']}/mine /home/{first['user'][len(limited.PREFIX):]}/mine; ls /home /var/lib/ats-shell")
        self.assertNotIn('hunter2', said)

    def test_it_reaches_the_internet(self):
        self.ask('term.allow', account=MAYA)
        said = self.shell(MAYA, 'timeout 15 bash -c "exec 3<>/dev/tcp/1.1.1.1/443" 2>/dev/null && echo OUT-$((1+1)); timeout 15 getent hosts github.com >/dev/null && echo NAMES-$((1+2))')
        self.assertIn('OUT-2', said)
        self.assertIn('NAMES-3', said)

    def test_closing_ends_what_it_left_running(self):
        made = self.ask('term.allow', account=MAYA)
        self.shell(MAYA, 'nohup setsid sleep 3000 >/dev/null 2>&1 &')
        mine = lambda: subprocess.run(['pgrep', '-u', made['user']], capture_output=True, text=True).stdout.split()
        self.assertTrue(mine())
        self.ask('term.close', sid=self.sid)
        for _ in range(100):
            if not mine():
                break
            time.sleep(0.1)
        self.assertEqual(mine(), [])

    def test_turning_it_off_ends_it_now_and_the_log_has_start_and_end_but_nothing_typed(self):
        made = self.ask('term.allow', account=MAYA)
        self.shell(MAYA, 'echo typed-hunter2')
        self.ask('term.forbid', account=MAYA)
        for _ in range(100):
            if not subprocess.run(['pgrep', '-u', made['user']], capture_output=True).stdout:
                break
            time.sleep(0.1)
        self.assertEqual(subprocess.run(['pgrep', '-u', made['user']], capture_output=True).stdout, b'')
        self.assertIn('has no terminal on this server', self.refused('term.open', target='limited', account=MAYA))
        self.assertTrue(os.path.isdir(made['home']))
        time.sleep(0.5)
        entries = ats_oplog.listing(self.app, {'limit': 50})['entries']
        ended = next(e for e in entries if e['op'] == 'TERMINAL_ENDED')
        self.assertEqual((ended['actor'], ended['detail']['user'], ended['detail']['kind']), (MAYA['name'], made['user'], 'limited'))
        self.assertTrue([e for e in entries if e['op'] == 'monitor.term.open' and e['actor'] == MAYA['name']])
        self.assertNotIn('hunter2', json.dumps(entries))

    def test_a_hole_in_the_sandbox_closes_the_terminal(self):
        self.ask('term.allow', account=MAYA)
        whole = limited.properties
        for gone in ('TemporaryFileSystem=', 'IPAddressDeny=', 'NoNewPrivileges=', 'CapabilityBoundingSet='):
            leaky = lambda *a: [p for p in whole(*a) if not p.startswith(gone) and not (gone == 'NoNewPrivileges=' and p.startswith(('SystemCall', 'Restrict', 'Lock', 'Protect', 'PrivateDevices')))]
            with self.subTest(gone), mock.patch.object(limited, 'properties', leaky), mock.patch.object(limited, 'private_paths', return_value=['/etc/ats', str(ROOT), '/etc/systemd/system', '/var/log']):
                sid = self.ask('term.open', target='limited', account=MAYA)['sid']
                self.ask('term.input', sid=sid, data=base64.b64encode(b'echo OPEN-$((6*7))\n').decode())
                seen, since, end = b'', 0, time.time() + 30
                while time.time() < end:
                    got = self.ask('term.read', sid=sid, since=since, wait=1)
                    seen += base64.b64decode(got['data']); since = got['next']
                    if got['exited']:
                        break
                self.assertNotIn(b'OPEN-42', seen)
                self.assertIn(b'none was opened', seen)


if __name__ == '__main__':
    unittest.main()
