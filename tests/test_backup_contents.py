"""Backups hold the whole database folder, restores never lose what an archive does not hold, Drive backups never stop a service."""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')      # the host's own gh login must not change what these tests see
from pathlib import Path
import shutil
import unittest
from unittest import mock
import zipfile

import test_findings as base


class Base(base.AppTestCase):
    def setUp(self):
        super().setUp()
        self.svc = self.add_service()
        self.dir = Path(self.env.storage) / 'database' / 'svc'
        shutil.rmtree(self.dir, ignore_errors=True)
        shutil.rmtree(self.app.BACKUP_DIR, ignore_errors=True)
        self.dir.mkdir(parents=True)
        (self.dir / 'app.db').write_text('one')
        (self.dir / 'uploads' / '2026').mkdir(parents=True)
        (self.dir / 'uploads' / '2026' / 'photo.jpg').write_text('photo')
        (self.dir / 'empty').mkdir()
        import ats_api
        self.api = ats_api

    def restore(self, made, **kw):
        row = self.app.db.query('SELECT id FROM backups WHERE filename=?', (made['filename'],), fetch_one=True)
        return self.api.backup_restore(self.app, {'name': 'svc', 'id': row['id']}, **kw)


class ContentTests(Base):
    def test_a_backup_holds_subfolders_and_a_restore_brings_them_back(self):
        made = self.api.backup_create(self.app, {'name': 'svc'})
        shutil.rmtree(self.dir / 'uploads')
        (self.dir / 'empty').rmdir()
        (self.dir / 'app.db').write_text('two')
        self.assertEqual(self.restore(made), {'kept': [], 'restored': True})
        self.assertEqual((self.dir / 'app.db').read_text(), 'one')
        self.assertEqual((self.dir / 'uploads/2026/photo.jpg').read_text(), 'photo')
        self.assertTrue((self.dir / 'empty').is_dir())
        self.assertFalse([p for p in self.dir.parent.iterdir() if p.name != 'svc'])           # nothing left behind

    def test_a_database_in_a_subfolder_is_taken_with_the_online_backup(self):
        import sqlite3
        db = sqlite3.connect(self.dir / 'uploads' / 'index.db')
        db.execute('PRAGMA journal_mode=WAL')
        db.execute('CREATE TABLE t(a)')
        db.execute('INSERT INTO t VALUES(7)')
        db.commit()                                                                           # still in the -wal file
        made = self.api.backup_create(self.app, {'name': 'svc'})
        with zipfile.ZipFile(Path(self.app.BACKUP_DIR) / made['filename']) as z:
            self.assertIn('uploads/index.db', z.namelist())
            self.assertNotIn('uploads/index.db-wal', z.namelist())
            z.extract('uploads/index.db', self.env.root)
        db.close()
        copy = sqlite3.connect(Path(self.env.root) / 'uploads/index.db')
        self.assertEqual(copy.execute('SELECT a FROM t').fetchone(), (7,))
        copy.close()

    def test_an_older_backup_without_subfolders_does_not_delete_them(self):
        made = self.api.backup_create(self.app, {'name': 'svc'})
        path = Path(self.app.BACKUP_DIR) / made['filename']
        base.make_zip(str(path), [('app.db', b'old backup')])
        self.app.db.query('UPDATE backups SET checksum=NULL')
        os.symlink('/srv/media', self.dir / 'media')
        self.assertEqual(self.restore(made)['kept'], ['empty', 'uploads'])
        self.assertEqual((self.dir / 'app.db').read_text(), 'old backup')
        self.assertEqual((self.dir / 'uploads/2026/photo.jpg').read_text(), 'photo')
        self.assertEqual(os.readlink(self.dir / 'media'), '/srv/media')

    def test_a_failed_restore_puts_everything_back(self):
        made = self.api.backup_create(self.app, {'name': 'svc'})
        path = Path(self.app.BACKUP_DIR) / made['filename']
        base.make_zip(str(path), [('app.db', b'bad')])
        self.app.db.query('UPDATE backups SET checksum=NULL')
        with mock.patch.object(self.app, 'check_systemd_active', lambda name: True), \
                mock.patch.object(self.app, '_systemctl_and_verify', side_effect=[RuntimeError('does not start'), None]):
            with self.assertRaisesRegex(RuntimeError, 'does not start'):
                self.restore(made)
        self.assertEqual((self.dir / 'app.db').read_text(), 'one')
        self.assertEqual((self.dir / 'uploads/2026/photo.jpg').read_text(), 'photo')
        self.assertFalse([p for p in self.dir.parent.iterdir() if p.name != 'svc'])

    def test_very_large_subfolders_are_left_out_with_a_warning(self):
        files, folders, warnings = self.app._backup_contents(str(self.dir), free=16, name='svc')
        self.assertEqual((files, folders), (['app.db'], []))
        self.assertIn('more than a quarter', warnings[0])
        files, folders, warnings = self.app._backup_contents(str(self.dir), free=10 ** 9, name='svc')
        self.assertEqual((files, folders, warnings), (['app.db', 'uploads/2026/photo.jpg'], ['empty', 'uploads', 'uploads/2026'], []))

    def test_links_are_reported_and_old_timestamps_do_not_break_the_archive(self):
        os.symlink('/etc/passwd', self.dir / 'uploads' / 'link')
        os.utime(self.dir / 'app.db', (0, 0))                                                 # 1970: zip starts in 1980
        _files, _folders, warnings = self.app._backup_contents(str(self.dir), None, 'svc')
        self.assertIn('uploads/link', warnings[0])
        self.assertTrue(self.api.backup_create(self.app, {'name': 'svc'})['size_bytes'])

    def test_a_backup_that_fails_half_way_leaves_no_file_behind(self):
        def full(archive, plan, folders=()):
            Path(archive).write_bytes(b'half')
            raise OSError(28, 'No space left on device')
        with mock.patch.object(self.app, '_write_backup_zip', full), self.assertRaises(self.app.ServiceOpError):
            self.api.backup_create(self.app, {'name': 'svc'})
        self.assertEqual([x for x in os.listdir(self.app.BACKUP_DIR) if x.startswith(('svc_db_', '.ats-snapshot'))], [])


class DriveTests(Base):
    def test_services_are_never_stopped_or_started(self):
        ok, summary = self.app.backup_gdrive_now()
        self.assertTrue(ok, summary)
        self.assertEqual([c for c in self.env.calls().splitlines() if c.startswith('systemctl st') and 'svc' in c], [])
        self.assertIn('--include /svc-????????_??????.zip.enc', self.env.argv_log('rclone'))   # only its own files expire

    def test_nothing_happens_without_a_drive_remote(self):
        self.setenv('FAKE_RCLONE_REMOTES', 'other:')
        ok, reason = self.app.backup_gdrive_now()
        self.assertFalse(ok)
        self.assertIn('no remote called gdrive', reason)
        self.assertNotIn('copy ', self.env.argv_log('rclone'))
        with mock.patch.object(self.app.shutil, 'which', lambda name: None):
            self.assertEqual(self.app.drive_problem(), 'rclone is not installed')

    def test_a_service_without_local_data_is_not_a_failure(self):
        shutil.rmtree(self.dir)
        self.add_service(name='other', port=18002)
        self.app.db.query("UPDATE services SET database_mode='remote' WHERE name='other'")
        ok, summary = self.app.backup_gdrive_now()
        self.assertTrue(ok, summary)
        self.assertNotIn('copy ', self.env.argv_log('rclone'))


if __name__ == '__main__':
    unittest.main()
