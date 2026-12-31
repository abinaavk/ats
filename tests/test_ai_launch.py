"""ats_ai_launch: sessions started from the Monitor live in ATS's own tmux server until they are closed."""
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ats_ai_launch as launch
import ats_ai_sessions
import ats_remote
import ats_terminal

FAKE = '''#!/bin/sh
echo "fake {tool} started in $(pwd) args:$*"
echo "TERM=$TERM HOME=$HOME"
exec cat
'''


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.home = root / 'home'
        self.project = self.home / 'project'
        self.project.mkdir(parents=True)
        me = pwd.getpwuid(os.geteuid())
        self.entry = pwd.struct_passwd((me.pw_name, 'x', me.pw_uid, me.pw_gid, '', str(self.home), '/bin/sh'))
        bins = root / 'bin'
        bins.mkdir()
        env = {'ATS_AI_SCOPE': '0', 'ATS_AI_ALLOW_ROOT': '1', 'ATS_AI_NOTE': 'off'}         # the note has tests of its own: test_ai_note.py
        for tool in launch.TOOLS:
            path = bins / tool
            path.write_text(FAKE.format(tool=tool))
            path.chmod(0o755)
            env[f'ATS_AI_{tool.upper()}_BIN'] = str(path)
        self.env = mock.patch.dict(os.environ, env)
        self.env.start()
        os.environ.pop('ATS_AI_LAUNCH', None)
        self.user = mock.patch.object(launch, 'ai_user', return_value=self.entry)
        self.user.start()
        self.settings = mock.patch.object(launch, '_settings', return_value={})
        self.settings.start()
        self.settle = mock.patch.object(launch, 'SETTLE', 0.6)
        self.settle.start()

    def tearDown(self):
        sock = launch.socket_path(self.entry)
        if shutil.which('tmux') and os.path.exists(sock):
            subprocess.run(['tmux', '-S', sock, 'kill-server'], capture_output=True)
        self.settle.stop()
        self.settings.stop()
        self.user.stop()
        self.env.stop()
        self.tmp.cleanup()

    def capture(self, name):
        sock = launch.socket_path(self.entry)
        for _ in range(50):
            out = subprocess.run(['tmux', '-S', sock, 'capture-pane', '-p', '-t', '=' + name + ':'], capture_output=True, text=True).stdout
            if 'started' in out:
                return out
            time.sleep(0.1)
        return out


@unittest.skipUnless(shutil.which('tmux'), 'tmux is not installed')
class TmuxTests(Base):
    def test_a_started_session_runs_in_atss_tmux_until_it_is_closed(self):
        started = launch.start('claude', str(self.project), rows=30, cols=100)
        name = started['name']
        self.assertRegex(name, r'^ai-claude-[0-9a-f]{8}$')
        self.assertEqual((started['cwd'], started['persistent']), (str(self.project), False))
        screen = self.capture(name)
        self.assertIn(f'fake claude started in {self.project} args:', screen)
        self.assertIn(f'HOME={self.home}', screen)
        running = launch.list_managed()
        self.assertEqual([(m['name'], m['tool'], m['cwd'], m['attached']) for m in running], [(name, 'claude', str(self.project), 0)])
        self.assertIsInstance(running[0]['pid'], int)
        self.assertEqual(oct(os.stat(launch.state_dir(self.entry)).st_mode & 0o777), '0o700')
        conf = (Path(launch.state_dir(self.entry)) / 'tmux.conf').read_text()
        self.assertIn('set -g status off', conf)
        self.assertIn('set -g prefix None', conf)
        self.assertEqual(launch.stop(name), {'stopped': True, 'name': name})
        self.assertEqual(launch.list_managed(), [])
        with self.assertRaises(launch.LaunchError):
            launch.stop(name)

    def test_resume_passes_the_id_and_the_session_is_tagged_with_it(self):
        sid = '1b6c7a52-3f0e-4c1e-9a55-0d2f6c1b9e01'
        name = launch.start('codex', str(self.project), resume=sid)['name']
        self.assertIn(f'args:resume {sid}', self.capture(name))
        self.assertEqual(launch.list_managed()[0]['resume'], sid)
        claude = launch.start('claude', None, resume=sid)['name']
        self.assertIn(f'started in {self.home} args:--resume {sid}', self.capture(claude))
        agy = launch.start('agy', str(self.project), resume=sid)['name']
        self.assertRegex(agy, r'^ai-agy-[0-9a-f]{8}$')
        self.assertIn(f'fake agy started in {self.project} args:--conversation {sid}', self.capture(agy))
        self.assertIn(('agy', sid), [(m['tool'], m['resume']) for m in launch.list_managed()])

    def test_the_limit_and_bad_input_are_refused_before_anything_runs(self):
        with mock.patch.dict(os.environ, {'ATS_AI_MAX': '1'}):
            launch.start('claude', str(self.project))
            with self.assertRaisesRegex(launch.LaunchError, 'limit 1'):
                launch.start('codex', str(self.project))
        for args, message in ((('bash',), 'Choose'), (('claude', 'relative/dir'), 'absolute'),
                              (('claude', str(self.home / 'missing')), 'not a folder'),
                              (('claude', str(self.project), '$(reboot)'), 'session id'),
                              (('claude', str(self.project), '--dangerously-skip-permissions'), 'session id')):
            with self.assertRaisesRegex(launch.LaunchError, message):
                launch.start(*args)
        for name in ('ai-claude-zzzz0000', '../x', None, 'ai-claude-1234567'):
            with self.assertRaises(launch.LaunchError):
                launch.stop(name)
        with mock.patch.dict(os.environ, {'ATS_AI_LAUNCH': 'off'}):
            with self.assertRaisesRegex(launch.LaunchError, 'turned off'):
                launch.start('claude', str(self.project))
            self.assertFalse(launch.launch_info()['available'])

    def test_a_program_that_quits_at_once_is_reported_with_what_it_said(self):
        quits = Path(self.tmp.name) / 'bin' / 'quits'
        quits.write_text('#!/bin/sh\necho "Invalid API key. Please run /login"\nexit 3\n')
        quits.chmod(0o755)
        with mock.patch.dict(os.environ, {'ATS_AI_CLAUDE_BIN': str(quits)}):
            with self.assertRaisesRegex(launch.LaunchError, r'Claude Code quit right after starting \(exit code 3\): .*Please run /login'):
                launch.start('claude', str(self.project))
        self.assertEqual(launch.list_managed(), [])
        silent = Path(self.tmp.name) / 'bin' / 'silent'
        silent.write_text('#!/bin/sh\nexit 0\n')
        silent.chmod(0o755)
        with mock.patch.dict(os.environ, {'ATS_AI_CODEX_BIN': str(silent)}):
            with self.assertRaisesRegex(launch.LaunchError, 'Codex quit right after starting.*run codex once as'):
                launch.start('codex', str(self.project))
        name = launch.start('agy', str(self.project))['name']          # one that keeps running is left alone
        sock = launch.socket_path(self.entry)
        keep = subprocess.run(['tmux', '-S', sock, 'show-options', '-w', '-t', f'={name}:', 'remain-on-exit'],
                              capture_output=True, text=True).stdout
        self.assertIn('off', keep)
        self.assertEqual([m['name'] for m in launch.list_managed()], [name])

    def test_a_folder_with_shell_characters_is_only_a_folder(self):
        odd = self.home / "it's $(touch pwned) dir"
        odd.mkdir()
        name = launch.start('claude', str(odd))['name']
        self.assertIn('started in', self.capture(name))
        self.assertFalse((self.home / 'pwned').exists())
        self.assertFalse(Path('pwned').exists())

    def test_the_terminal_attaches_and_closing_it_only_detaches(self):
        name = launch.start('claude', str(self.project))['name']
        self.capture(name)
        opened = ats_terminal.open_session({'target': 'ai', 'name': name, 'rows': 24, 'cols': 80})
        try:
            text, since = b'', 0
            for _ in range(30):
                part = ats_terminal.handle('term.read', {'sid': opened['sid'], 'since': since, 'wait': 0.3})
                import base64
                text += base64.b64decode(part['data'])
                since = part['next']
                if b'fake claude started' in text:
                    break
            self.assertIn(b'fake claude started', text)
            self.assertEqual(launch.list_managed()[0]['attached'], 1)
        finally:
            ats_terminal.handle('term.close', {'sid': opened['sid']})
        for _ in range(50):
            if launch.list_managed() and launch.list_managed()[0]['attached'] == 0:
                break
            time.sleep(0.1)
        self.assertEqual([(m['name'], m['attached']) for m in launch.list_managed()], [(name, 0)])   # still running
        with self.assertRaises(ats_terminal.TerminalError):
            ats_terminal.open_session({'target': 'ai', 'name': 'ai-claude-00000000'})

    def test_the_sessions_list_tags_a_started_session(self):
        name = launch.start('claude', str(self.project))['name']
        self.capture(name)
        with mock.patch.dict(os.environ, {'AI_SESSIONS_HOMES': str(self.home)}):
            data = ats_ai_sessions.collect()
        self.assertTrue(data['launch']['available'])
        self.assertEqual([m['name'] for m in data['managed']], [name])
        listed = [s for s in data['sessions'] if s.get('managed')]
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]['managed']['name'], name)

    def test_the_signed_requests_start_and_stop(self):
        started = ats_remote.dispatch(None, {'kind': 'ai.start', 'tool': 'codex', 'cwd': str(self.project)})
        self.assertEqual(ats_remote.dispatch(None, {'kind': 'ai.stop', 'name': started['name']})['stopped'], True)
        with self.assertRaises(ats_remote.PublicError):
            ats_remote.dispatch(None, {'kind': 'ai.start', 'tool': 'vim'})
        with self.assertRaises(ats_remote.PublicError):
            ats_remote.dispatch(None, {'kind': 'ai.stop', 'name': started['name']})


@unittest.skipUnless(shutil.which('tmux'), 'tmux is not installed')
class ReplyAndAdoptTests(Base):
    """Answering a session without opening it, opening one started in another tmux, and moving one into ATS."""
    def tearDown(self):
        # before Base removes the temporary folder that holds the socket, or kill-server cannot reach that tmux any more
        for sock in getattr(self, 'own_sockets', []):
            subprocess.run(['tmux', '-S', sock, 'kill-server'], capture_output=True)
        super().tearDown()

    def pane(self, sock, target, want):
        out = ''
        for _ in range(60):
            out = subprocess.run(['tmux', '-S', sock, 'capture-pane', '-p', '-t', target], capture_output=True, text=True).stdout
            if want in out:
                return out
            time.sleep(0.1)
        return out

    def test_a_reply_is_typed_into_a_started_session_with_enter(self):
        name = launch.start('claude', str(self.project))['name']
        self.capture(name)
        result = ats_remote.dispatch(None, {'kind': 'ai.send', 'name': name, 'text': 'yes, build the inline reply'})
        self.assertEqual((result['sent'], result['chars']), (True, 27))
        screen = self.pane(launch.socket_path(self.entry), '=' + name + ':', 'yes, build the inline reply\nyes, build')
        self.assertEqual(screen.count('yes, build the inline reply'), 2)          # typed, then echoed by cat after Enter
        for bad in ('', '   ', 'x' * (launch.SEND_LIMIT + 1)):
            with self.assertRaises(launch.LaunchError):
                launch.send(name, bad)
        with self.assertRaises(launch.LaunchError):
            launch.send('ai-claude-00000000', 'hello')

    def outside(self):
        """A tmux server of the same user that ATS did not start, with one pane, like a session begun over SSH."""
        sock = str(Path(self.tmp.name) / 'own.sock')
        subprocess.run(['tmux', '-S', sock, 'new-session', '-d', '-s', 'mine', 'cat'], check=True)
        pane = subprocess.run(['tmux', '-S', sock, 'display', '-p', '-t', 'mine', '#{pane_id}'], capture_output=True, text=True).stdout.strip()
        self.own_sockets = getattr(self, 'own_sockets', []) + [sock]
        info = {'pid': 4242, 'user': self.entry.pw_name, 'argv': ['claude'], 'kind': 'claude', 'cwd': str(self.project)}
        for target, value in (('_proc_info', lambda pid: info if pid == 4242 else None), ('_tmux_of', lambda pid: (sock, pane))):
            p = mock.patch.object(ats_ai_sessions, target, side_effect=value)
            p.start()
            self.addCleanup(p.stop)
        return sock, pane, info

    def test_a_session_in_another_tmux_can_be_opened_and_answered_by_its_pid(self):
        sock, pane, info = self.outside()
        entry, argv, env = launch.attach('pid-4242')
        self.assertEqual(argv[1:3], ['-S', sock])
        self.assertEqual(argv[3:], ['select-window', '-t', pane, ';', 'select-pane', '-t', pane, ';', 'attach-session', '-t', pane])
        launch.send('pid-4242', 'carry on')
        self.assertIn('carry on', self.pane(sock, pane, 'carry on'))
        info['user'] = 'someone-else'
        with self.assertRaises(launch.LaunchError):
            launch.attach('pid-4242')                     # only the AI account's own sessions
        info['user'], info['argv'] = self.entry.pw_name, ['claude', '-p', 'hi']
        with self.assertRaises(launch.LaunchError):
            launch.attach('pid-4242')                     # a headless run has no screen
        with self.assertRaises(launch.LaunchError):
            launch.attach('pid-999')                      # not running

    def test_a_session_outside_tmux_says_to_move_it_and_cannot_be_opened(self):
        info = {'pid': 4343, 'user': self.entry.pw_name, 'argv': ['claude'], 'kind': 'claude', 'cwd': str(self.project)}
        with mock.patch.object(ats_ai_sessions, '_proc_info', return_value=info), mock.patch.object(ats_ai_sessions, '_tmux_of', return_value=None):
            with self.assertRaisesRegex(launch.LaunchError, 'Move to ATS'):
                launch.attach('pid-4343')

    def test_move_to_ats_ends_the_process_and_resumes_the_conversation_in_atss_tmux(self):
        proc = subprocess.Popen(['sleep', '60'])
        self.addCleanup(proc.kill)
        info = {'pid': proc.pid, 'user': self.entry.pw_name, 'argv': ['claude'], 'kind': 'claude', 'cwd': str(self.project)}
        alive = lambda pid: info if pid == proc.pid and proc.poll() is None else None
        with mock.patch.object(ats_ai_sessions, '_proc_info', side_effect=alive):
            started = ats_remote.dispatch(None, {'kind': 'ai.adopt', 'pid': proc.pid, 'resume': '1b6c7a52-3f0e-4c1e-9a55-0d2f6c1b9e01'})
        self.assertIsNotNone(proc.poll())                                     # the old process was ended
        self.assertEqual((started['adopted'], started['tool'], started['cwd']), (proc.pid, 'claude', str(self.project)))
        self.assertIn('args:--resume 1b6c7a52-3f0e-4c1e-9a55-0d2f6c1b9e01', self.capture(started['name']))
        with self.assertRaises(launch.LaunchError):
            launch.adopt(proc.pid, '1b6c7a52-3f0e-4c1e-9a55-0d2f6c1b9e01')     # gone now
        with self.assertRaises(launch.LaunchError):
            launch.adopt(proc.pid, 'bad id!')


class ScopeTests(Base):
    def test_with_systemd_the_session_starts_in_its_own_scope_as_the_ai_user(self):
        entry = pwd.struct_passwd(('gaia', 'x', 1234, 1234, '', str(self.home), '/bin/sh'))
        calls = []

        def fake_run(argv, **kwargs):
            calls.append((argv, kwargs))
            return subprocess.CompletedProcess(argv, 0, '', '')
        with mock.patch.object(launch, 'ai_user', return_value=entry), \
             mock.patch.object(launch, '_scope_tool', return_value='/usr/bin/systemd-run'), \
             mock.patch.object(launch, 'tmux_bin', return_value='/usr/bin/tmux'), \
             mock.patch.object(launch, '_check_folder', return_value=str(self.project)), \
             mock.patch.object(launch, 'list_managed', return_value=[]), \
             mock.patch.object(launch, '_prepare', return_value='/x/tmux.conf'), \
             mock.patch('shutil.which', side_effect=lambda name, path=None: '/usr/bin/setpriv' if name == 'setpriv' else None), \
             mock.patch('subprocess.run', side_effect=fake_run):
            started = launch.start('claude', str(self.project))
        argv, kwargs = calls[0]
        self.assertTrue(started['persistent'])
        self.assertEqual(argv[:4], ['/usr/bin/systemd-run', '--scope', '--quiet', '--collect'])
        self.assertIn(f"--unit=ats-ai-{started['name']}", argv)
        drop = argv.index('/usr/bin/setpriv')
        self.assertEqual(argv[drop + 1:drop + 5], ['--reuid=1234', '--regid=1234', '--init-groups', '--'])
        self.assertEqual(argv[drop + 5:drop + 8], ['/usr/bin/tmux', '-S', str(self.home / '.ats-ai' / 'tmux.sock')])
        self.assertNotIn('user', kwargs)                    # root starts the scope; setpriv drops to the AI user inside it

    def test_root_is_refused_unless_allowed_and_launch_info_explains_what_is_missing(self):
        self.user.stop()
        try:
            with mock.patch.dict(os.environ, {'ATS_AI_USER': 'root', 'ATS_AI_ALLOW_ROOT': ''}):
                with self.assertRaisesRegex(launch.LaunchError, 'root'):
                    launch.ai_user()
            with mock.patch.dict(os.environ, {'ATS_AI_USER': 'no-such-user-xyz'}):
                self.assertIn('does not exist', launch.launch_info()['reason'])
        finally:
            self.user.start()
        with mock.patch.object(launch, 'tmux_bin', return_value=None):
            info = launch.launch_info()
            self.assertFalse(info['available'])
            self.assertIn('tmux', info['reason'])
        with mock.patch.dict(os.environ, {'ATS_AI_CLAUDE_BIN': '/nope', 'ATS_AI_CODEX_BIN': '/nope', 'ATS_AI_AGY_BIN': '/nope'}), \
             mock.patch.object(launch, 'tmux_bin', return_value='/usr/bin/tmux'):
            self.assertIn('None of claude, codex or agy', launch.launch_info()['reason'])

    def test_the_options_can_be_set_in_the_ats_settings_file(self):
        # `sudo app.py --api` drops the environment, so the settings file is where the Monitor's calls find them
        for key in ('ATS_AI_MAX', 'ATS_AI_LAUNCH', 'ATS_AI_USER', 'ATS_AI_ALLOW_ROOT', 'ATS_AI_CLAUDE_BIN'):
            os.environ.pop(key, None)
        quits = str(Path(self.tmp.name) / 'bin' / 'codex')
        self.settings.stop()
        try:
            with mock.patch.object(launch, '_settings', return_value={'ai_max': 3, 'ai_launch': False, 'ai_claude_bin': quits}):
                self.assertEqual(launch.max_sessions(), 3)
                self.assertIn('turned off', launch.launch_info()['reason'])
                self.assertEqual(launch.find_tool('claude', self.entry), quits)
            with mock.patch.object(launch, '_settings', return_value={'ai_launch': True}), \
                 mock.patch.dict(os.environ, {'ATS_AI_LAUNCH': 'off'}):
                self.assertTrue(launch._off(launch.option('launch')))          # the environment still wins
            self.user.stop()
            try:
                with mock.patch.object(launch, '_settings', return_value={'ai_user': 'root', 'service_user': 'nobody'}):
                    with self.assertRaisesRegex(launch.LaunchError, 'ai_user'):
                        launch.ai_user()
                with mock.patch.object(launch, '_settings', return_value={'ai_user': 'root', 'ai_allow_root': True}):
                    if os.geteuid() == 0:
                        self.assertEqual(launch.ai_user().pw_uid, 0)
            finally:
                self.user.start()
        finally:
            self.settings.start()

    def test_tools_are_found_where_installers_put_them(self):
        with mock.patch.dict(os.environ, {'ATS_AI_CLAUDE_BIN': ''}):
            os.environ.pop('ATS_AI_CLAUDE_BIN')
            local = self.home / '.local' / 'bin'
            local.mkdir(parents=True)
            (local / 'claude').write_text('#!/bin/sh\n')
            (local / 'claude').chmod(0o755)
            self.assertEqual(launch.find_tool('claude', self.entry), str(local / 'claude'))
            nvm = self.home / '.nvm' / 'versions' / 'node' / 'v22.1.0' / 'bin'
            nvm.mkdir(parents=True)
            (nvm / 'codex').write_text('#!/bin/sh\n')
            (nvm / 'codex').chmod(0o755)
            os.environ.pop('ATS_AI_CODEX_BIN')
            self.assertEqual(launch.find_tool('codex', self.entry), str(nvm / 'codex'))


if __name__ == '__main__':
    unittest.main()


class ReviewFixTests(unittest.TestCase):
    """Fixes from the code review: the useful end of a quit message survives, ai_scope works from the settings file, and
    a dead pane that _settle never cleaned up does not linger."""

    entry = type('E', (), {'pw_name': 'abi', 'pw_uid': 1000, 'pw_gid': 1000, 'pw_dir': '/home/abi'})()

    def test_a_long_quit_message_keeps_its_last_line_within_the_relay_limit(self):
        said = 'x' * 400 + ' / Invalid API key. Please run /login'
        shown = subprocess.CompletedProcess([], 0, said + '\n', '')
        with mock.patch.object(launch, '_dead', return_value='1'), mock.patch.object(launch, '_run', return_value=shown), \
                mock.patch.object(launch, 'SETTLE', 0.01):
            with self.assertRaises(launch.LaunchError) as caught:
                launch._settle(self.entry, 'ai-claude-12345678', 'claude')
        message = str(caught.exception)
        self.assertLessEqual(len(message), launch.MESSAGE_LIMIT)
        self.assertTrue(message.startswith('Claude Code quit right after starting (exit code 1): …'))
        self.assertTrue(message.endswith('Please run /login'))

    def test_ai_scope_can_be_turned_off_in_the_settings_file(self):
        os.environ.pop('ATS_AI_SCOPE', None)
        with mock.patch.object(launch.os, 'geteuid', return_value=0), mock.patch.object(launch, '_settings', return_value={'ai_scope': False}):
            self.assertIsNone(launch._scope_tool())

    def test_an_old_dead_pane_is_closed_when_listing(self):
        old = int(time.time()) - 3600
        panes = f'ai-claude-12345678\t1\t{old}\t0\tclaude\t/p\t\t/p\t1\nai-codex-87654321\t2\t{old}\t0\tcodex\t/p\t\t/p\t0\n'
        calls = []

        def run(entry, argv):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, panes if 'list-panes' in argv else '', '')
        with mock.patch.object(launch, 'tmux_bin', return_value='/usr/bin/tmux'), mock.patch.object(launch.os.path, 'exists', return_value=True), \
                mock.patch.object(launch, '_run', side_effect=run):
            found = launch.list_managed(self.entry)
        self.assertEqual([f['name'] for f in found], ['ai-codex-87654321'])
        self.assertTrue(any('kill-session' in c and '=ai-claude-12345678' in c for c in calls))
