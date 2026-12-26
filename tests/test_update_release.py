"""Updating a server set up by the installer: tagged releases in <base>/releases/<tag>, with <base>/current pointing at one."""
import hashlib
import io
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest import mock

import ats_update


def tarball(path, files, top='ats-v1.1.0', extra=None):
    with tarfile.open(path, 'w:gz') as tar:
        for rel, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(f'{top}/{rel}')
            info.size = len(data)
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
        for info in extra or []:
            tar.addfile(info)


class ReleaseUpdate(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.base = root / 'opt-ats'
        self.old = self.base / 'releases' / 'v1.0.0'
        self.old.mkdir(parents=True)
        (self.old / 'tool.py').write_text('print("old")\n')
        os.symlink(self.old, self.base / 'current')
        self.site = root / 'github'
        self.dl = self.site / 'ats' / 'releases' / 'download' / 'v1.1.0'
        self.dl.mkdir(parents=True)
        for target, value in (('GITHUB', 'file://' + str(self.site)),):
            p = mock.patch.object(ats_update, target, value)
            p.start()
            self.addCleanup(p.stop)
        # check_code runs ATS's import check for 'ats'; the fake release is a single module, so check it as the companion would.
        p = mock.patch.object(ats_update, 'RELEASE_REPOS', {'ats': 'ats', 'companion': 'ats'})
        p.start()
        self.addCleanup(p.stop)
        mock.patch.dict(os.environ, {'ATS_RELEASE_PUBKEY': ''}).start()
        self.addCleanup(mock.patch.stopall)

    def publish(self, files, sums=None, extra=None):
        asset = self.dl / 'ats-v1.1.0.tar.gz'
        tarball(asset, files, extra=extra)
        digest = hashlib.sha256(asset.read_bytes()).hexdigest()
        (self.dl / 'SHA256SUMS').write_text(sums if sums is not None else f'{digest}  ats-v1.1.0.tar.gz\n')

    def test_a_good_release_is_unpacked_checked_and_switched_to(self):
        self.publish({'tool.py': 'print("new")\n'})
        result = ats_update.update_release('companion', self.old, tag='v1.1.0')
        self.assertEqual((result['changed'], result['before'], result['after']), (True, 'v1.0.0', 'v1.1.0'))
        self.assertEqual((self.base / 'current').resolve(), (self.base / 'releases' / 'v1.1.0').resolve())
        self.assertEqual((self.base / 'current' / 'tool.py').read_text(), 'print("new")\n')
        self.assertTrue(self.old.is_dir())                                  # kept to go back to

    def test_the_same_version_changes_nothing(self):
        self.assertFalse(ats_update.update_release('companion', self.old, tag='v1.0.0')['changed'])

    def test_a_bad_checksum_or_code_keeps_the_running_version(self):
        self.publish({'tool.py': 'print("new")\n'}, sums='0' * 64 + '  ats-v1.1.0.tar.gz\n')
        with self.assertRaisesRegex(ats_update.UpdateError, 'SHA-256'):
            ats_update.update_release('companion', self.old, tag='v1.1.0')
        self.publish({'tool.py': 'def broken(:\n'})
        with self.assertRaisesRegex(ats_update.UpdateError, 'running version was kept'):
            ats_update.update_release('companion', self.old, tag='v1.1.0')
        self.assertEqual((self.base / 'current').resolve(), self.old.resolve())
        self.assertEqual(sorted(p.name for p in (self.base / 'releases').iterdir()), ['v1.0.0'])

    def test_links_and_escaping_paths_are_refused(self):
        link = tarfile.TarInfo('ats-v1.1.0/evil')
        link.type, link.linkname = tarfile.SYMTYPE, '/etc/passwd'
        self.publish({'tool.py': 'x = 1\n'}, extra=[link])
        with self.assertRaisesRegex(ats_update.UpdateError, 'unsafe entry'):
            ats_update.update_release('companion', self.old, tag='v1.1.0')
        up = tarfile.TarInfo('ats-v1.1.0/../../escape.py')
        up.size = 0
        self.publish({'tool.py': 'x = 1\n'}, extra=[up])
        with self.assertRaisesRegex(ats_update.UpdateError, 'unsafe entry'):
            ats_update.update_release('companion', self.old, tag='v1.1.0')
        self.assertFalse((self.base.parent / 'escape.py').exists())

    def test_a_signature_is_required_when_a_key_is_set(self):
        self.publish({'tool.py': 'x = 1\n'})
        with mock.patch.dict(os.environ, {'ATS_RELEASE_PUBKEY': 'RWQ' + 'x' * 53}), mock.patch.object(ats_update.shutil, 'which', return_value=None):
            with self.assertRaisesRegex(ats_update.UpdateError, 'minisign'):
                ats_update.update_release('companion', self.old, tag='v1.1.0')

    def test_a_git_checkout_is_not_a_release(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(ats_update.release_base(d))
        self.assertEqual(ats_update.release_base(self.old), self.base)

    def test_old_versions_are_pruned(self):
        for tag in ('v0.7.0', 'v0.8.0', 'v0.9.0'):
            (self.base / 'releases' / tag).mkdir()
        self.publish({'tool.py': 'x = 1\n'})
        ats_update.update_release('companion', self.old, tag='v1.1.0')
        left = sorted(p.name for p in (self.base / 'releases').iterdir())
        self.assertIn('v1.1.0', left)
        self.assertEqual(len(left), ats_update.KEEP_RELEASES)


if __name__ == '__main__':
    unittest.main()
