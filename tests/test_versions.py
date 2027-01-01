"""Published versions: what a server installs, what it leaves alone, and the way back. Real git repositories; GitHub's answer is a file."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import ats_fleet
import ats_status
import ats_update


def git(where, *args):
    env = dict(os.environ, GIT_AUTHOR_NAME='t', GIT_AUTHOR_EMAIL='t@example.com', GIT_COMMITTER_NAME='t', GIT_COMMITTER_EMAIL='t@example.com')
    return subprocess.run(['git', '-C', str(where), *args], capture_output=True, text=True, check=True, env=env).stdout.strip()


class Versions(unittest.TestCase):
    """GITHUB/ats.git is the official repository. Each commit changes version.py."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.github = self.root / 'github'
        self.origin = self.github / 'ats'
        self.origin.mkdir(parents=True)
        git(self.origin, 'init', '-q', '-b', 'main')
        git(self.origin, 'config', 'uploadpack.allowAnySHA1InWant', 'true')
        self.latest = None                                        # what GitHub's releases/latest answers; None: 404
        for target, name, value in ((ats_update, 'GITHUB', 'file://' + str(self.github)), (ats_update, 'latest_tag', self.newest), (ats_update, 'check_code', lambda *a: None)):
            patch = mock.patch.object(target, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.commit('one')
        self.clone = self.root / 'server'
        git(self.root, 'clone', '-q', 'file://' + str(self.origin), str(self.clone))
        ats_status.forget()
        self.addCleanup(ats_status.forget)

    def newest(self, repo):
        if self.latest is None:
            raise ats_update.NoRelease(f'{repo} has no published version yet')
        if isinstance(self.latest, Exception):
            raise self.latest
        return self.latest

    def commit(self, text, tag=None):
        (self.origin / 'version.py').write_text(f'# {text}\n')
        git(self.origin, 'add', '.')
        git(self.origin, 'commit', '-qm', text)
        if tag:
            git(self.origin, 'tag', tag)
            self.latest = tag
        return git(self.origin, 'rev-parse', 'HEAD')

    def head(self, where=None):
        return git(where or self.clone, 'rev-parse', 'HEAD')

    def update(self, where=None, **kw):
        return ats_update.update_one('ats', where or self.clone, **kw)

    def test_before_the_first_version_a_server_follows_main_as_it_did(self):
        two = self.commit('two')
        self.assertEqual(ats_update.check_access(self.clone)['newer'], two[:7])
        self.assertTrue(self.update()['changed'])
        self.assertEqual(self.head(), two)

    def test_from_the_first_version_on_merged_work_waits_for_the_next(self):
        self.update()
        first = self.commit('first', 'v1.0.0')
        self.commit('merged, not ready')
        self.assertEqual(ats_update.check_access(self.clone)['newer'], 'v1.0.0')
        done = self.update()
        self.assertEqual((done['after'], self.head()), ('v1.0.0', first))
        self.assertEqual(git(self.clone, 'rev-parse', '--abbrev-ref', 'HEAD'), 'main')
        self.assertFalse(self.update()['changed'])
        self.assertIsNone(ats_update.check_access(self.clone)['newer'])
        second = self.commit('ready', 'v1.0.1')
        self.assertEqual(self.update()['before'], 'v1.0.0')
        self.assertEqual(self.head(), second)

    def test_a_server_that_is_ahead_of_the_version_is_not_taken_back(self):
        self.commit('first', 'v1.0.0')
        ahead = self.commit('newer than it')
        git(self.clone, 'pull', '-q', '--no-tags')
        done = self.update()
        self.assertEqual((done['changed'], done.get('ahead_of'), self.head()), (False, 'v1.0.0', ahead))
        self.assertIsNone(ats_update.check_access(self.clone)['newer'])
        self.commit('with all of it', 'v1.1.0')
        self.assertEqual(self.update()['after'], 'v1.1.0')

    def test_the_copy_the_installer_makes_has_one_commit_and_still_moves_over(self):
        shallow = self.root / 'shallow'
        self.commit('first', 'v1.0.0')
        ahead = self.commit('newer')
        git(self.root, 'clone', '-q', '--depth', '1', '--no-tags', 'file://' + str(self.origin), str(shallow))
        self.assertEqual((self.update(shallow)['changed'], self.head(shallow)), (False, ahead))
        older = self.root / 'older'
        git(self.root, 'clone', '-q', '--depth', '1', 'file://' + str(self.origin), str(older))
        self.commit('more')
        last = self.commit('second', 'v1.1.0')
        self.assertEqual((self.update(older)['after'], self.head(older)), ('v1.1.0', last))

    def test_github_out_of_reach_or_silent_never_means_main(self):
        self.commit('first', 'v1.0.0')
        self.update()
        self.commit('merged')
        for self.latest in (ats_update.UpdateError('could not ask GitHub'), None):
            with self.assertRaises(ats_update.UpdateError):
                self.update()
            self.assertFalse(ats_update.check_access(self.clone)['ok'])
        self.assertEqual(ats_update.label(self.clone), 'v1.0.0')

    def test_another_branch_a_fork_and_a_chosen_branch_go_on_as_they_are(self):
        self.commit('first', 'v1.0.0')
        tip = self.commit('newer')
        with mock.patch.dict(os.environ, {'ATS_UPDATE_BRANCH': 'main'}):
            self.update()
        self.assertEqual(self.head(), tip)
        fork = self.root / 'fork'
        git(self.root, 'clone', '-q', str(self.origin), str(fork))
        self.assertEqual(ats_update.followed(fork, 'ats'), ('branch', 'main'))
        git(self.clone, 'checkout', '-q', '-b', 'mine')
        self.assertEqual(ats_update.followed(self.clone, 'ats'), ('branch', 'mine'))

    def test_every_way_to_write_the_official_address_counts(self):
        with mock.patch.object(ats_update, 'GITHUB', 'https://github.com/abinaavk'):
            for url in ('https://github.com/Abinaavk/ats', 'https://github.com/abinaavk/ats.git', 'https://x:token@github.com/abinaavk/ats.git/', 'git@github.com:abinaavk/ats.git', 'ssh://git@github.com/abinaavk/ats'):
                self.assertTrue(ats_update.official(url, 'ats'), url)
            for url in ('https://github.com/someone/ats', 'https://github.com/abinaavk/ats-monitor', 'https://example.com/abinaavk/ats', '', None):
                self.assertFalse(ats_update.official(url, 'ats'), url)

    def test_going_back_and_forward_again(self):
        one = self.commit('first', 'v1.0.0')
        self.update()
        self.assertEqual(ats_update.previous(self.clone)['name'], git(self.clone, 'rev-parse', '--short=7', one + '^'))
        two = self.commit('second', 'v1.1.0')
        self.update()
        self.assertEqual(ats_update.check_access(self.clone)['previous'], 'v1.0.0')
        back = ats_update.go_back('ats', self.clone)
        self.assertEqual((back['before'], back['after'], self.head()), ('v1.1.0', 'v1.0.0', one))
        self.assertEqual(ats_update.check_access(self.clone)['newer'], 'v1.1.0')               # offered, never installed by itself
        self.assertEqual(ats_update.go_back('ats', self.clone)['after'], 'v1.1.0')
        self.assertEqual(self.head(), two)

    def test_going_back_is_refused_over_changes_made_by_hand_and_without_an_earlier_version(self):
        with self.assertRaisesRegex(ats_update.UpdateError, 'no earlier version'):
            ats_update.go_back('ats', self.clone)
        self.commit('first', 'v1.0.0')
        self.update()
        (self.clone / 'version.py').write_text('by hand')
        with self.assertRaisesRegex(ats_update.UpdateError, 'local changes'):
            ats_update.go_back('ats', self.clone)

    def test_the_commands_that_take_a_version_back_work_without_ats(self):
        one = self.commit('first', 'v1.0.0')
        self.update()
        self.commit('second', 'v1.1.0')
        self.update()
        command = ats_update.undo_command(self.clone)
        subprocess.run(['/bin/sh', '-c', command], check=True)
        self.assertEqual(self.head(), one)
        found = ats_update.check_access(self.clone)
        self.assertEqual((found['undone'], found['newer']), ('v1.1.0', 'v1.1.0'))
        seen = ats_fleet.compact({'updates': {'ats': found}}, 1)['versions']
        self.assertEqual(seen, {'ats': {'previous': None, 'undone': 'v1.1.0', 'follows': 'versions'}})
        self.update()
        self.assertIsNone(ats_update.undone(self.clone))

    def test_a_version_is_taken_back_only_while_it_is_still_the_one_here(self):
        self.commit('first', 'v1.0.0')
        self.update()
        command = ats_update.undo_command(self.clone)
        second = self.commit('second', 'v1.1.0')
        self.update()
        self.assertNotEqual(subprocess.run(['/bin/sh', '-c', command]).returncode, 0)
        self.assertEqual((self.head(), ats_update.undone(self.clone)), (second, None))

    def test_the_version_is_what_the_monitor_is_told(self):
        self.commit('first', 'v1.0.0')
        self.update()
        info = ats_status.repo_info(self.clone, ttl=0)
        self.assertEqual((info['short'], info['version'], len(info['commit'])), ('v1.0.0', 'v1.0.0', 40))


class Installed(unittest.TestCase):
    """A server set up from a release: each version in a folder of its own."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name) / 'ats'
        for tag in ('v1.0.0', 'v1.1.0'):
            (self.base / 'releases' / tag).mkdir(parents=True)
        (self.base / 'current').symlink_to(self.base / 'releases' / 'v1.0.0')
        for name, value in (('latest_tag', lambda repo: 'v1.1.0'), ('check_code', lambda *a: None)):
            patch = mock.patch.object(ats_update, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.now = lambda: (self.base / 'current').resolve()

    def test_back_and_forward_between_the_folders(self):
        self.assertEqual(ats_update.update_one('ats', self.now())['after'], 'v1.1.0')          # a version that is here already is not downloaded
        self.assertEqual(ats_update.check_access(self.now())['previous'], 'v1.0.0')
        self.assertEqual(ats_update.go_back('ats', self.now())['after'], 'v1.0.0')
        self.assertEqual(ats_update.check_access(self.now())['newer'], 'v1.1.0')
        self.assertEqual(ats_update.update_one('ats', self.now())['after'], 'v1.1.0')
        subprocess.run(['/bin/sh', '-c', ats_update.undo_command(self.now())], check=True)
        self.assertEqual((self.now().name, ats_update.undone(self.now())), ('v1.0.0', 'v1.1.0'))

    def test_an_older_newest_release_never_replaces_what_runs(self):
        with mock.patch.object(ats_update, 'latest_tag', lambda repo: 'v0.9.0'):
            self.assertIsNone(ats_update.check_access(self.now())['newer'])
            self.assertFalse(ats_update.update_one('ats', self.now())['changed'])


if __name__ == '__main__':
    unittest.main()
