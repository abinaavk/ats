"""Test copies (ats_previews.py) on servers that really run (tests/machine.py): real git, PostgreSQL and processes, with a visitor who writes to
the live site the whole time. Whatever happens in a copy, the live site has exactly what its visitor saved."""
import subprocess
import time
import unittest

import machine
import test_copies
import test_move

QUICK = 'import ats_previews\nats_previews.FOLLOW = 1\n'


def records_by_hand(world):
    """On a server of its own, `cloudflared tunnel route dns` makes the record, which is not played here: go by the tunnel's routes until ATS
    itself writes a record."""
    by_record = world.serving
    world.serving = lambda domain='demo.example.com': by_record(domain) if world.cf.named(domain) else [
        (m, int(r['service'].rsplit(':', 1)[1])) for m in world.machines.values() for _, ingress in m.connectors() for r in ingress if r.get('hostname') == domain]


class PreviewCase(test_move.MoveCase):
    settings = test_move.FAST + QUICK

    def setUp(self):
        super().setUp()
        records_by_hand(self.world)

    def make(self, m=None, name='demo', **more):
        made = (m or self.home).api('preview.create', dict({'name': name, 'branch': 'new'}, **more))
        return made['name'], made['url'].removeprefix('https://')

    def look(self, domain):
        status, value = self.world.visit(domain=domain)
        self.assertEqual(status, 200, domain)
        return value

    def listed(self, name='demo'):
        return {c['name']: c for c in self.home.api('preview.list', {'name': name})['copies']}

    def databases(self):
        return sorted(d['name'] for d in self.home.api('databases.list')['databases'])

    def left(self, copy):
        """Everything on the server that has the name of this copy."""
        here = self.home
        found = [str(p) for p in here.root.rglob(copy + '*') if here.state not in p.parents and p.parent.name not in ('locks', 'logs')]
        rows = [r for r in here.api('services.list')['services'] if r['name'] == copy]
        return found + rows + self.world.serving(copy + '.example.com')


class CopyOfData(PreviewCase):
    def test_a_copy_has_the_live_data_and_whatever_happens_in_it_stays_in_it(self):
        self.deploy()
        self.world.branch('new', 2)
        before = (self.databases(), len(self.home.api('backups.list', {})['backups']), len(self.home.api('databases.backups', {'name': 'notes'})['backups']))
        running = (self.home.state / 'pid_demo').read_text()
        writer = machine.Writer(self.world)
        self.until(lambda: len(writer.saved) > 10)
        copy, domain = self.make(env={'SECRET': 'only-a-test'})
        value = self.look(domain)
        self.assertEqual((value['version'], value['secret'], value['home']), (2, 'only-a-test', str(self.home.root / 'storage/database' / copy)))
        self.assertGreaterEqual(len(value['lite']), 10)
        for place in ('lite', 'big', 'files'):                                   # what it has is what the live site had at one moment
            self.assertEqual(sorted(value[place]), sorted(writer.saved)[:len(value[place])], place)
        self.assertEqual(self.world.visit('POST', '/900001', domain=domain)[0], 200)
        time.sleep(1)
        writer.end()
        live = self.state()
        self.assertEqual((live['version'], live['secret'], writer.bad), (1, 'only-here', None))
        self.assertLessEqual(writer.refused, {530})                              # the site itself answered every time: only the restart of its
        self.assertLess(max(writer.gaps, default=0), 2)                          # tunnel, which a new address takes, can cost a visit
        self.assertEqual((self.home.state / 'pid_demo').read_text(), running)
        for place in ('lite', 'big', 'files'):
            self.assertEqual(sorted(live[place]), sorted(writer.saved), place)     # nothing of the copy, nothing missing
            self.assertIn(900001, self.look(domain)[place])
        fence = (self.home.root / 'units' / f'{copy}.service.d/ats-test-copy.conf').read_text()
        for folder in ('api', 'database'):
            self.assertIn(f'InaccessiblePaths=-{self.home.root}/storage/{folder}/demo\n', fence)
        self.home.api('preview.delete', {'name': 'demo', 'copy': copy})
        self.assertEqual(self.left(copy), [])
        self.assertEqual((self.databases(), len(self.home.api('backups.list', {})['backups']), len(self.home.api('databases.backups', {'name': 'notes'})['backups'])), before)
        self.assertEqual(self.state(), live)

    def test_an_empty_copy_starts_with_databases_of_its_own(self):
        self.deploy()
        self.world.branch('new', 2)
        self.assertEqual(self.world.visit('POST', '/1')[0], 200)
        copy, domain = self.make(data='empty', without=['SECRET'])
        value = self.look(domain)
        self.assertEqual((value['lite'], value['big'], value['files'], value['secret']), ([], [], [], None))
        self.assertEqual(self.world.visit('POST', '/2', domain=domain)[0], 200)
        self.assertEqual((self.state()['big'], self.look(domain)['big']), ([1], [2]))
        self.assertEqual(self.listed()[copy]['left_out'], ['SECRET'])
        self.home.api('services.delete', {'name': 'demo', 'confirm': 'demo', 'delete_files': True})       # its copies go with it
        self.assertEqual(self.left(copy), [])
        self.assertEqual(self.databases(), ['notes'])


class Life(PreviewCase):
    def test_it_follows_its_branch_keeps_a_version_that_works_and_goes_when_its_time_is_up(self):
        self.deploy(False)
        self.world.branch('new', 2)
        copy, domain = self.make()
        self.world.branch('new', 3, new=False)
        self.until(lambda: (self.world.visit(domain=domain)[1] or {}).get('version') == 3, 40, 'version 3')
        head = self.world.branch('new', 4, new=False, amend=True)
        self.until(lambda: (self.world.visit(domain=domain)[1] or {}).get('version') == 4, 40, 'the rewritten branch')
        self.assertTrue(head.startswith(self.listed()[copy]['commit']))
        machine.git(self.world.origin, 'checkout', '-q', 'new')
        (self.world.origin / 'server.py').write_text('raise SystemExit("broken on purpose")\n')
        machine.git(self.world.origin, 'commit', '-qam', 'broken')
        machine.git(self.world.origin, 'checkout', '-q', 'main')
        self.until(lambda: self.listed()[copy]['problem'], 60, 'the problem')
        self.assertEqual(self.look(domain)['version'], 4)
        self.assertEqual(self.state()['version'], 1)
        machine.git(self.world.origin, 'branch', '-q', '-D', 'new')
        self.until(lambda: 'is gone' in (self.listed()[copy]['problem'] or ''), 30, 'the missing branch')
        self.assertEqual(self.look(domain)['version'], 4)
        self.home.api('preview.extend', {'name': 'demo', 'copy': copy, 'days': 1})
        subprocess.run(['python3', '-c', f"import sqlite3; c = sqlite3.connect('{self.home.root}/ats_home/ats.db', timeout=30); c.execute('UPDATE previews SET expires=1'); c.commit()"], check=True)
        self.until(lambda: not self.listed(), 40, 'the end')
        self.assertEqual(self.left(copy), [])
        self.assertEqual(self.state()['version'], 1)

    def test_a_copy_that_does_not_start_leaves_nothing_behind(self):
        self.deploy()
        self.world.branch('new', 2)
        machine.git(self.world.origin, 'checkout', '-q', 'new')
        (self.world.origin / 'server.py').write_text('raise SystemExit("broken on purpose")\n')
        machine.git(self.world.origin, 'commit', '-qam', 'broken')
        machine.git(self.world.origin, 'checkout', '-q', 'main')
        before = self.home.api('services.list')['services']
        self.home.api('preview.create', {'name': 'demo', 'branch': 'new'}, ok=False)
        self.assertEqual((self.listed(), self.databases()), ({}, ['notes']))
        self.assertEqual([s['name'] for s in self.home.api('services.list')['services']], [s['name'] for s in before])
        self.assertEqual([p.name for p in (self.home.root / 'storage/database').iterdir() if 'test' in p.name], [])
        self.assertEqual(self.state()['version'], 1)

    def test_the_site_moves_away_and_its_copy_stays_behind_until_it_is_deleted(self):
        self.deploy(False)
        self.world.branch('new', 2)
        copy, domain = self.make()
        self.assertTrue([n for n in self.home.api('move.check', {'name': 'demo'})['notes'] if 'test copy stays' in n])
        self.assertEqual(self.move()['state'], 'open')
        self.one(self.cloud)
        self.assertEqual(self.look(domain)['version'], 2)
        self.assertEqual(list(self.listed()), [copy])
        self.assertIn('was moved to cloud', self.home.api('preview.plan', {'name': 'demo'})['problems'][0])
        self.assertIn('was moved to cloud', self.home.api('preview.create', {'name': 'demo', 'branch': 'new'}, ok=False)['error'])
        self.home.api('preview.delete', {'name': 'demo', 'copy': copy})
        self.assertEqual(self.left(copy), [])


class BesideLiveCopies(test_copies.CopyCase):
    settings = test_copies.FAST + QUICK

    def setUp(self):
        super().setUp()
        records_by_hand(self.world)

    def test_a_site_with_a_live_copy_on_another_server_can_be_tried_and_the_two_still_change_places(self):
        self.site()
        self.introduce()
        self.copy()
        self.world.branch('new', 2)
        self.assertEqual(self.world.visit('POST', '/1')[0], 200)
        made = self.home.api('preview.create', {'name': 'demo', 'branch': 'new'})
        domain = made['url'].removeprefix('https://')
        status, value = self.world.visit(domain=domain)
        self.assertEqual((status, value['version'], value['big']), (200, 2, [1]))
        self.assertEqual([m.name for m, _ in self.world.serving(domain)], ['home'])
        self.in_step(self.home)
        self.one(self.home)


if __name__ == '__main__':
    unittest.main()
