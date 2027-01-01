"""tools/release.py: the version and its notes come from CHANGELOG.md, and a release holds exactly the checked-out files."""
import hashlib
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import release  # noqa: E402


class ReleaseTool(unittest.TestCase):
    def test_this_repository_can_be_released(self):
        version, notes = release.newest((ROOT / 'CHANGELOG.md').read_text())
        self.assertRegex(version, r'^v\d+\.\d+\.\d+$')
        self.assertIn('- ', notes)

    def test_what_it_refuses(self):
        for text, reason in (('# What changed\n', 'no section'), ('## v1.0.0\n\nwords only\n', 'what changed'), ('## v1.0.0\n- a\n## v1.1.0\n- b\n', 'in order'), ('## v1.0.0\n- a\n## v1.0.0\n- b\n', 'in order')):
            with self.assertRaisesRegex(ValueError, reason):
                release.newest(text)
        self.assertEqual(release.newest('## v1.10.0\n- new\n\n## v1.9.0\n- old\n'), ('v1.10.0', '- new'))

    @unittest.skipUnless((ROOT / '.git').exists(), 'needs the repository')
    def test_the_files_are_what_the_updater_takes(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / 'app.apk').write_bytes(b'x')
            archive = release.files('v9.9.9', folder)[0]
            sums = dict(reversed(line.split()) for line in (Path(folder) / 'SHA256SUMS').read_text().splitlines())
            self.assertEqual(sums[archive.name], hashlib.sha256(archive.read_bytes()).hexdigest())
            self.assertEqual(sorted(sums), ['app.apk', archive.name])
            with tarfile.open(archive) as tar:
                self.assertEqual({name.split('/')[0] for name in tar.getnames()}, {f'{release.REPO}-v9.9.9'})
                self.assertTrue(all(m.isfile() or m.isdir() for m in tar.getmembers()))


if __name__ == '__main__':
    unittest.main()
