"""Backups of a database that is being written must restore cleanly (SQLite online backup, run as the service user)."""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')      # the host's own gh login must not change what these tests see
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
import zipfile

import test_findings as base


WRITER = r"""
import os, sqlite3, sys, time
db = sqlite3.connect(sys.argv[1], isolation_level=None)
db.execute("PRAGMA journal_mode=" + sys.argv[2]); db.execute("PRAGMA synchronous=NORMAL")
db.execute("CREATE TABLE IF NOT EXISTS t(id INTEGER PRIMARY KEY, a TEXT, b TEXT)"); db.execute("CREATE INDEX IF NOT EXISTS ia ON t(a)")
print("ready", flush=True)
i = 0
while i < 12000:                       # bounded: a few MB at most
    time.sleep(0.001); db.execute("BEGIN")
    for _ in range(50):
        i += 1; db.execute("INSERT INTO t(a,b) VALUES(?,?)", (os.urandom(40).hex(), "x" * 200))
    db.execute("COMMIT")
time.sleep(30)
"""


class Writer:
    """A busy service: a SEPARATE process committing small transactions to its SQLite database, as a real service does.
    (It must not be a thread of the test: closing any descriptor of a database file drops that process's SQLite locks.)"""
    def __init__(self, path, mode):
        self.process = subprocess.Popen([sys.executable, '-c', WRITER, path, mode], stdout=subprocess.PIPE, text=True)

    def __enter__(self):
        self.process.stdout.readline()
        time.sleep(0.4)
        return self

    def __exit__(self, *exc):
        self.process.kill()
        self.process.wait()
        self.process.stdout.close()


class ConsistentBackupTests(base.AppTestCase):
    def setUp(self):
        super().setUp()
        self.svc = self.add_service()
        self.dir = Path(self.env.storage) / 'database' / 'svc'
        shutil.rmtree(self.dir, ignore_errors=True)          # every test starts with an empty database folder and no old backups
        self.dir.mkdir(parents=True)
        shutil.rmtree(self.app.BACKUP_DIR, ignore_errors=True)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def backup(self):
        return self.app.create_local_backup(self.svc)

    def restore(self, archive):
        out = Path(self.tmp.name) / ('r' + str(time.monotonic_ns()))
        out.mkdir()
        with zipfile.ZipFile(archive) as zf:
            zf.extractall(out)
        return out

    def integrity(self, folder, name='app.db'):
        db = sqlite3.connect(folder / name)
        try:
            return db.execute('PRAGMA integrity_check').fetchone()[0], db.execute('SELECT count(*) FROM t').fetchone()[0]
        finally:
            db.close()

    def test_backups_taken_while_the_service_writes_always_restore_cleanly(self):
        for mode in ('wal', 'delete'):
            shutil.rmtree(self.dir)
            self.dir.mkdir()
            problems = []
            with Writer(str(self.dir / 'app.db'), mode):
                for attempt in range(25):
                    archive = self.backup()
                    if not archive:
                        problems.append((mode, attempt, 'no backup produced'))
                        continue
                    status, rows = self.integrity(self.restore(archive))
                    if status != 'ok':
                        problems.append((mode, attempt, status[:80]))
            self.assertEqual(problems, [], mode)

    def test_the_wal_and_journal_files_are_folded_into_the_snapshot_not_copied(self):
        with Writer(str(self.dir / 'app.db'), 'wal'):
            names = set(zipfile.ZipFile(self.backup()).namelist())
            self.assertTrue((self.dir / 'app.db-wal').exists())                  # the live files are there ...
        self.assertEqual(names, {'app.db'})                                       # ... but the archive holds one consistent file

    def test_the_backup_reports_how_many_snapshots_it_took(self):
        (self.dir / 'app.db').write_bytes(b'')
        sqlite3.connect(self.dir / 'app.db').executescript('CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT, b TEXT); INSERT INTO t(a,b) VALUES("x","y");')
        (self.dir / 'notes.txt').write_text('plain file')
        events = []
        with mock.patch.object(self.app, 'audit_log', lambda action, target, details=None: events.append((action, details))):
            archive = self.backup()
        created = [d for a, d in events if a == 'BACKUP_CREATE'][0]
        self.assertEqual((created['consistent_snapshots'], created['files_backed_up'], created['warnings']), (1, 2, []))
        out = self.restore(archive)
        self.assertEqual((out / 'notes.txt').read_text(), 'plain file')
        self.assertEqual(self.integrity(out), ('ok', 1))

    def test_non_database_files_are_copied_byte_for_byte(self):
        payload = os.urandom(5000)
        (self.dir / 'blob.bin').write_bytes(payload)
        (self.dir / 'fake.db').write_bytes(b'SQLite format 2 not really')              # wrong magic: not treated as SQLite
        out = self.restore(self.backup())
        self.assertEqual((out / 'blob.bin').read_bytes(), payload)
        self.assertEqual((out / 'fake.db').read_bytes(), b'SQLite format 2 not really')

    def test_a_database_that_cannot_be_snapshotted_is_still_backed_up_with_a_warning(self):
        sqlite3.connect(self.dir / 'broken.db').executescript('CREATE TABLE t(a); INSERT INTO t VALUES(1);')
        raw = (self.dir / 'broken.db').read_bytes()
        with (self.dir / 'broken.db').open('r+b') as stream:                            # keep the header, wreck the pages
            stream.seek(4096)
            stream.write(os.urandom(2000))
        warned = []
        with mock.patch.object(self.app, 'print_status', lambda message, level='info': warned.append((level, message))):
            archive = self.backup()
        self.assertTrue(archive)
        self.assertTrue(any(level == 'warning' and 'consistent snapshot could not be taken' in m and 'broken.db' in m for level, m in warned), warned)
        self.assertEqual(zipfile.ZipFile(archive).namelist(), ['broken.db'])            # the plain copy is kept, not lost
        self.assertNotEqual(zipfile.ZipFile(archive).read('broken.db'), b'')

    def test_a_snapshot_tool_that_fails_falls_back_to_the_plain_copy(self):
        sqlite3.connect(self.dir / 'app.db').executescript('CREATE TABLE t(a); INSERT INTO t VALUES(1);')
        (self.dir / 'app.db-wal').write_bytes(b'wal bytes')
        with mock.patch.object(self.app, 'run_as_gaia', side_effect=OSError('sudo: not found')):
            archive = self.backup()
        self.assertEqual(sorted(zipfile.ZipFile(archive).namelist()), ['app.db', 'app.db-wal'])       # nothing lost, sidecar kept with the fallback

    def test_a_file_that_vanishes_while_copying_does_not_fail_the_backup(self):
        (self.dir / 'keep.txt').write_text('stays')
        real_listdir, real_isfile = self.app.os.listdir, self.app.os.path.isfile

        def with_ghost(path):
            names = real_listdir(path)
            return names + ['ghost.db-journal'] if str(path) == str(self.dir) else names
        with mock.patch.object(self.app.os, 'listdir', with_ghost), \
                mock.patch.object(self.app.os.path, 'isfile', lambda p: True if p.endswith('ghost.db-journal') else real_isfile(p)):
            archive = self.backup()
        self.assertEqual(zipfile.ZipFile(archive).namelist(), ['keep.txt'])

    def test_nothing_copyable_is_a_failed_backup_not_an_empty_one(self):
        (self.dir / 'only.db-journal').write_bytes(b'x')
        real = self.app.os.path.isfile
        with mock.patch.object(self.app.os.path, 'isfile', lambda p: True if p.endswith('only.db-journal') else real(p)), \
                mock.patch.object(self.app.zipfile.ZipFile, 'write', side_effect=FileNotFoundError()):
            self.assertIsNone(self.backup())
        self.assertEqual(list(Path(self.app.BACKUP_DIR).glob('svc_db_*.zip')), [])          # no empty archive left behind

    def test_no_scratch_directory_is_left_behind_and_the_service_directory_is_untouched(self):
        (self.dir / 'app.db').write_bytes(b'')
        sqlite3.connect(self.dir / 'app.db').executescript('CREATE TABLE t(a); INSERT INTO t VALUES(1);')
        before = sorted(p.name for p in self.dir.iterdir())
        self.backup()
        self.assertEqual(sorted(p.name for p in Path(self.app.BACKUP_DIR).iterdir() if p.name.startswith('.ats-snapshot')), [])
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()), before)               # no -wal/-shm/-journal left by the snapshot


if __name__ == '__main__':
    unittest.main()
