"""github.com through the GitHub CLI (gh): URLs without tokens, gh as git's credential helper, safe conversion of old URLs.

A fake `gh` on PATH stands in for the real one, so these tests never depend on the host's own GitHub login.
"""
import getpass
import os
import stat
import subprocess
import tempfile
import types
import unittest
import unittest.mock
from pathlib import Path

import ats_github
import ats_manage_runtime as rt

TOKEN_URL = 'https://ghp_secret123@github.com/owner/private.git'
PLAIN_URL = 'https://github.com/owner/private.git'


class FakeGh(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.bin = Path(self.tmp.name)
        self.user = getpass.getuser()                # the current user: no sudo is involved
        patcher = unittest.mock.patch.dict(os.environ, {'PATH': f'{self.bin}{os.pathsep}{os.environ["PATH"]}', 'ATS_GITHUB_CLI': 'on'})
        patcher.start(); self.addCleanup(patcher.stop)
        ats_github._cache.clear(); self.addCleanup(ats_github._cache.clear)
        euid = unittest.mock.patch('os.geteuid', return_value=12345)       # never prefix sudo in tests
        euid.start(); self.addCleanup(euid.stop)

    def gh(self, logged_in=True, account='octo'):
        script = self.bin / 'gh'
        if logged_in:
            body = f'echo "github.com"; echo "  ✓ Logged in to github.com account {account} (keyring)"; exit 0'
        else:
            body = 'echo "You are not logged into any GitHub hosts. To log in, run: gh auth login" >&2; exit 1'
        script.write_text('#!/bin/sh\n' + body + '\n')
        script.chmod(script.stat().st_mode | stat.S_IEXEC)
        return str(script)


class UrlTests(unittest.TestCase):
    def test_token_urls_are_recognised_and_cleaned(self):
        self.assertTrue(ats_github.has_token(TOKEN_URL))
        self.assertTrue(ats_github.has_token('https://x-access-token:abc@github.com/o/r'))
        self.assertFalse(ats_github.has_token(PLAIN_URL))
        self.assertEqual(ats_github.plain(TOKEN_URL), PLAIN_URL)
        self.assertEqual(ats_github.plain('https://x-access-token:abc@github.com/o/r'), 'https://github.com/o/r')

    def test_other_hosts_and_ssh_are_left_alone(self):
        for url in ('https://tok@gitlab.com/o/r.git', 'git@github.com:o/r.git', 'https://github.com.evil.example/o/r'):
            self.assertEqual(ats_github.plain(url), url)
        self.assertFalse(ats_github.is_github('https://gitlab.com/o/r'))
        self.assertTrue(ats_github.is_github(PLAIN_URL))


class StatusTests(FakeGh):
    def test_logged_in(self):
        path = self.gh(True, 'octo')
        state = ats_github.status(self.user)
        self.assertEqual((state['installed'], state['logged_in'], state['account'], state['path']), (True, True, 'octo', path))

    def test_not_logged_in(self):
        self.gh(False)
        state = ats_github.status(self.user)
        self.assertEqual((state['installed'], state['logged_in']), (True, False))
        self.assertIn('not logged in', state['reason'])

    def test_not_installed(self):
        with unittest.mock.patch('shutil.which', return_value=None):
            state = ats_github.status(self.user)
        self.assertEqual((state['installed'], state['logged_in']), (False, False))

    def test_turned_off(self):
        self.gh(True)
        with unittest.mock.patch.dict(os.environ, {'ATS_GITHUB_CLI': 'off'}):
            ats_github._cache.clear()
            self.assertFalse(ats_github.ready(self.user))

    def test_result_is_cached_until_refresh(self):
        self.gh(False)
        self.assertFalse(ats_github.ready(self.user))
        self.gh(True)
        self.assertFalse(ats_github.ready(self.user))                         # cached
        self.assertTrue(ats_github.status(self.user, refresh=True)['logged_in'])


class GitWrapTests(FakeGh):
    def test_git_gets_gh_as_the_github_helper_only(self):
        path = self.gh(True)
        cmd = ats_github.wrap(['git', 'clone', '--', PLAIN_URL, 'dest'], self.user)
        self.assertEqual(cmd[:5], ['git', '-c', 'credential.https://github.com.helper=', '-c', f'credential.https://github.com.helper=!{path} auth git-credential'])
        self.assertEqual(cmd[5:], ['clone', '--', PLAIN_URL, 'dest'])
        self.assertEqual(ats_github.wrap(['pip', 'install', 'x'], self.user), ['pip', 'install', 'x'])

    def test_real_git_sees_the_helper(self):
        path = self.gh(True)
        cmd = ats_github.wrap(['git', 'config', '--get-all', 'credential.https://github.com.helper'], self.user)
        out = subprocess.run(cmd, capture_output=True, text=True, env=dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1')).stdout
        self.assertEqual(out.splitlines(), ['', f'!{path} auth git-credential'])

    def test_nothing_changes_without_a_login(self):
        self.gh(False)
        cmd = ['git', 'clone', '--', TOKEN_URL, 'dest']
        self.assertEqual(ats_github.wrap(cmd, self.user), cmd)


class PreferredAndHintTests(FakeGh):
    def test_token_is_dropped_only_when_gh_can_read_the_repository(self):
        self.gh(False)
        self.assertEqual(ats_github.preferred(TOKEN_URL, self.user), TOKEN_URL)
        self.gh(True); ats_github._cache.clear()
        with unittest.mock.patch.object(ats_github, 'can_read', return_value=True) as check:
            self.assertEqual(ats_github.preferred(TOKEN_URL, self.user), PLAIN_URL)
            check.assert_called_once_with(PLAIN_URL, self.user)
        with unittest.mock.patch.object(ats_github, 'can_read', return_value=False):      # the token reaches what gh's account cannot
            self.assertEqual(ats_github.preferred(TOKEN_URL, self.user), TOKEN_URL)
        self.assertEqual(ats_github.preferred('https://tok@gitlab.com/o/r', self.user), 'https://tok@gitlab.com/o/r')

    def test_can_read_asks_git_through_gh_and_caches(self):
        path = self.gh(True)
        ats_github._reads.clear(); self.addCleanup(ats_github._reads.clear)
        self.assertTrue(ats_github.ready(self.user))                         # the gh status is cached before git is mocked
        with unittest.mock.patch('subprocess.run', return_value=unittest.mock.Mock(returncode=0)) as run:
            self.assertTrue(ats_github.can_read(PLAIN_URL, self.user))
            self.assertTrue(ats_github.can_read(PLAIN_URL, self.user))
        argv = run.call_args_list[-1][0][0]
        self.assertEqual(argv[0], 'git'); self.assertIn(f'credential.https://github.com.helper=!{path} auth git-credential', argv)
        self.assertEqual(argv[-4:], ['--exit-code', '--', PLAIN_URL, 'HEAD'])
        self.assertEqual(sum(1 for c in run.call_args_list if c[0][0][0] == 'git'), 1)        # the second answer came from the cache

    def test_hints(self):
        refused = "fatal: could not read Username for 'https://github.com': terminal prompts disabled"
        self.gh(False)
        self.assertIn(f'sudo -u {self.user} -H gh auth login', ats_github.hint(refused, PLAIN_URL, self.user))
        self.gh(True, 'octo'); ats_github._cache.clear()
        self.assertIn('(octo), but that GitHub account cannot read', ats_github.hint('remote: Repository not found.', PLAIN_URL, self.user))
        with unittest.mock.patch('shutil.which', return_value=None):
            ats_github._cache.clear()
            self.assertIn('install the GitHub CLI', ats_github.hint(refused, PLAIN_URL, self.user))
        self.assertEqual(ats_github.hint(refused, TOKEN_URL, self.user), '')                # a token URL: not a gh problem
        self.assertEqual(ats_github.hint('fatal: not a fast-forward', PLAIN_URL, self.user), '')
        self.assertEqual(ats_github.hint(refused, 'https://gitlab.com/o/r', self.user), '')


class ConversionTests(FakeGh):
    """adopt_gh: the token leaves the database and .git/config only after gh has proved it can read the repository."""

    def run_adopt(self, ls_remote_ok):
        self.gh(True)
        a = types.SimpleNamespace(SERVICE_USER=self.user, ServiceOpError=type('E', (RuntimeError,), {}), audit_log=unittest.mock.Mock())
        calls, sqls, said = [], [], []

        def fake_user(_a, argv, directory, timeout=600, stream=False):
            calls.append(argv)
            if argv[1] == 'ls-remote' and not ls_remote_ok:
                raise a.ServiceOpError('fatal: Authentication failed')
            return ''
        s = {'repo_url': TOKEN_URL, 'branch': 'main'}
        with unittest.mock.patch.object(rt, 'user', fake_user), unittest.mock.patch.object(rt, 'sql', lambda _a, q, v=(): sqls.append((q, v))):
            rt.adopt_gh(a, 'svc', s, '/srv/svc', lambda m, level='info': said.append(m))
        return a, s, calls, sqls, said

    def test_converted_after_a_successful_check(self):
        a, s, calls, sqls, said = self.run_adopt(True)
        self.assertEqual(calls[0], ['git', 'ls-remote', '--exit-code', '--heads', '--', PLAIN_URL, 'main'])
        self.assertEqual(calls[1], ['git', 'remote', 'set-url', 'origin', PLAIN_URL])
        self.assertEqual(s['repo_url'], PLAIN_URL)
        self.assertEqual(sqls[0][1], (PLAIN_URL, 'svc'))
        a.audit_log.assert_called_once()
        self.assertNotIn('ghp_secret123', repr(a.audit_log.call_args) + repr(said))

    def test_left_alone_when_gh_cannot_read_it(self):
        a, s, calls, sqls, said = self.run_adopt(False)
        self.assertEqual(len(calls), 1)
        self.assertEqual((s['repo_url'], sqls), (TOKEN_URL, []))
        self.assertIn('keeps the existing token', said[0])

    def test_no_check_without_a_token_or_a_login(self):
        self.gh(False)
        a = types.SimpleNamespace(SERVICE_USER=self.user)
        with unittest.mock.patch.object(rt, 'user', side_effect=AssertionError('no git call expected')):
            rt.adopt_gh(a, 'svc', {'repo_url': TOKEN_URL}, '/srv/svc', print)
            rt.adopt_gh(a, 'svc', {'repo_url': PLAIN_URL}, '/srv/svc', print)


if __name__ == '__main__':
    unittest.main()
