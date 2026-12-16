"""A delivery the receiver turns away leaves a log line saying why, so a red delivery in GitHub can be explained."""
import asyncio
import json
import logging
import os
import tempfile
import unittest
from types import SimpleNamespace

import ats_cluster
import ats_routing


class RejectionLogTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        os.environ['ATS_CLUSTER_DB'] = os.path.join(self.tmp.name, 'cluster.sqlite3')
        self.addCleanup(os.environ.pop, 'ATS_CLUSTER_DB', None)
        ats_cluster.Store().configure('local', 'Primary', webhook='hooks.example.com')
        self.app = SimpleNamespace(logger=logging.getLogger('test.webhook'))

    def deliver(self, repository, target='/webhook/cadence', signature='sha256=' + '0' * 64):
        body = json.dumps({'repository': {'full_name': repository}, 'ref': 'refs/heads/main'}).encode()
        headers = {'content-type': 'application/json', 'x-github-event': 'ping', 'x-hub-signature-256': signature}
        with self.assertLogs('test.webhook', 'WARNING') as logs:
            status, _ = asyncio.run(ats_routing.receive(self.app, target, headers, body))
        return status, '\n'.join(logs.output)

    def test_an_unmapped_repository_is_named_in_the_log(self):
        status, log = self.deliver('abinaavk/cadence')
        self.assertEqual(status, 400)
        self.assertIn('abinaavk/cadence', log)
        self.assertIn('No explicit mapping', log)
        self.assertIn('/webhook/cadence', log)

    def test_a_hostile_repository_name_is_not_written_to_the_log(self):
        status, log = self.deliver('evil\nFAKE LOG LINE')
        self.assertEqual(status, 400)
        self.assertNotIn('FAKE LOG LINE', log)
        self.assertIn('an invalid repository name', log)


if __name__ == '__main__':
    unittest.main()


class RepositoryNameTests(unittest.TestCase):
    """GitHub sends repository.full_name without ".git"; a mapping saved with it never matched (every push got 400)."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, 'cluster.sqlite3')
        self.store = ats_cluster.Store(self.path)
        self.node = self.store.configure('local', 'Primary', webhook='hooks.example.com')

    def test_every_way_of_writing_a_repository_is_saved_as_github_names_it(self):
        for text in ('abinaavk/cadence.git', 'Abinaavk/Cadence', 'abinaavk/cadence/', 'https://github.com/abinaavk/cadence.git',
                     'git@github.com:abinaavk/cadence.git'):
            self.assertEqual(ats_cluster.canonical_repository(text), 'abinaavk/cadence', text)
        self.assertEqual(ats_cluster.canonical_repository('owner/site.github.io'), 'owner/site.github.io')
        for bad in ('', 'cadence', 'a/b/c', None):
            with self.assertRaises(ValueError):
                ats_cluster.canonical_repository(bad)

    def test_a_mapping_saved_with_git_is_stored_without_it_and_can_be_removed_either_way(self):
        self.store.mapping('abinaavk/cadence.git', self.node['id'], 'cadence', 'main', 'a' * 64)
        with self.store.db() as db:
            self.assertEqual([r[0] for r in db.execute('SELECT repository FROM routes')], ['abinaavk/cadence'])
        self.store.unmap('abinaavk/cadence.git')

    def test_existing_git_rows_are_renamed_at_start_up_unless_the_name_is_taken(self):
        with self.store.db() as db:
            db.execute('INSERT INTO routes VALUES(?,?,?,?,?)', ('abinaavk/cadence.git', self.node['id'], 'cadence', 'main', 'b' * 64))
            db.execute('INSERT INTO routes VALUES(?,?,?,?,?)', ('abinaavk/folio.git', self.node['id'], 'folio', 'main', 'c' * 64))
            db.execute('INSERT INTO routes VALUES(?,?,?,?,?)', ('abinaavk/folio', self.node['id'], 'folio2', 'main', 'd' * 64))
        ats_cluster.Store(self.path)
        with self.store.db() as db:
            names = sorted(r[0] for r in db.execute('SELECT repository FROM routes'))
        self.assertEqual(names, ['abinaavk/cadence', 'abinaavk/folio', 'abinaavk/folio.git'])

    def test_a_delivery_still_finds_a_legacy_git_row(self):
        import hashlib, hmac
        with self.store.db() as db:
            db.execute('INSERT INTO routes VALUES(?,?,?,?,?)', ('abinaavk/cadence.git', self.node['id'], 'cadence', 'main', 'e' * 64))
        body = json.dumps({'repository': {'full_name': 'abinaavk/cadence'}}).encode()
        headers = {'content-type': 'application/json', 'x-github-event': 'ping',
                   'x-hub-signature-256': 'sha256=' + hmac.new(b'e' * 64, body, hashlib.sha256).hexdigest()}
        os.environ['ATS_CLUSTER_DB'] = self.path
        self.addCleanup(os.environ.pop, 'ATS_CLUSTER_DB', None)
        row, _, delivery = ats_routing.route(self.store, '/webhook/cadence', headers, body)
        self.assertEqual((row['service'], delivery), ('cadence', None))


class GitOwnershipTests(unittest.TestCase):
    def test_version_and_update_git_calls_trust_the_checkout_they_read(self):
        import subprocess
        from unittest import mock
        import ats_status, ats_update
        seen = []
        def run(argv, **kw):
            seen.append(argv)
            return subprocess.CompletedProcess(argv, 0, 'x', '')
        with mock.patch('subprocess.run', run):
            ats_status._git('/srv/ats', 'rev-parse', 'HEAD')
            ats_update.git('/srv/ats', 'status')
            ats_update.git_ok('/srv/ats', 'merge-base')
        for argv in seen:
            self.assertIn('safe.directory=/srv/ats', argv)
