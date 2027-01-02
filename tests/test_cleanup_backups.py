"""The terminal's Database cleanup never deletes a backup that still exists: it only forgets records whose file is gone."""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')

import test_findings as base


class CleanupKeepsBackupsTests(base.AppTestCase):
    def test_backups_of_deleted_services_are_kept_and_only_lost_records_are_forgotten(self):
        a = self.app
        os.makedirs(a.BACKUP_DIR, exist_ok=True)
        here = os.path.join(a.BACKUP_DIR, 'gone-site_20270101_000000.zip')
        with open(here, 'wb') as f:
            f.write(b'PK backup')
        self.add_service('live', 9100)
        for name, filename, location in (('gone-site', 'gone-site_20270101_000000.zip', 'local'), ('gone-site', 'gone-site_20261201_000000.zip', 'local'),
                                         ('gone-site', 'gone-site_20261101_000000.zip', 'gdrive'), ('live', 'live_20270101_000000.zip', 'local')):
            a.db.query("INSERT INTO backups(service_name, filename, location) VALUES(?,?,?)", (name, filename, location))
        forgotten, kept = a.forget_orphaned_backups()
        self.assertEqual([b['filename'] for b in forgotten], ['gone-site_20261201_000000.zip'])          # its file was gone already
        self.assertEqual(sorted(b['filename'] for b in kept), ['gone-site_20261101_000000.zip', 'gone-site_20270101_000000.zip'])
        self.assertTrue(os.path.exists(here))                                                             # never deleted
        left = {r['filename'] for r in a.db.query("SELECT filename FROM backups", fetch_all=True)}
        self.assertEqual(left, {'gone-site_20270101_000000.zip', 'gone-site_20261101_000000.zip', 'live_20270101_000000.zip'})


if __name__ == '__main__':
    import unittest
    unittest.main()
