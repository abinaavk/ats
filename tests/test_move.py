"""Moving a service to another server (ats_move.py) between disposable servers that really run: real git, PostgreSQL, processes and
daemon loops (tests/machine.py), with a visitor writing the whole time. What a visitor was told is saved has to be on the new server."""
import os
import sqlite3
import threading
import time
import unittest

import machine

FAST = 'ats_move.HOLD, ats_move.SPARE = 24, 6\n'
ID = 'ab' * 8


class MoveCase(machine.WorldCase):
    settings = FAST

    def setUp(self):
        super().setUp()
        self.home, self.cloud = self.world.machine('home'), self.world.machine('cloud')

    def deploy(self, database=True, on=None, name='demo', **extra):
        on = on or self.home
        if database:
            on.api('databases.setup')
        # The site keeps a SQLite file, a folder and, once linked, a PostgreSQL database.
        on.api('services.deploy', dict(name=name, domain=name + '.example.com', repo_url=machine.REPO, runtime='node', env={'SECRET': 'only-here'}, **extra))
        if database:
            on.api('databases.create', {'name': 'notes'})
            on.api('databases.link', {'name': 'notes', 'service': name})

    def offer(self, old=None, new=None, ident=ID, names=('demo',), ok=True):
        old, new = old or self.home, new or self.cloud
        self.world.moves = dict(self.world.moves, **{ident: (new, old)})
        about = old.api('move.check', {'name': names[0]})
        old.api('move.offer', {'id': ident, 'names': list(names), 'to': {'id': new.id, 'name': new.name}})
        return {'id': ident, 'names': list(names), 'from': {'id': old.id, 'name': old.name}, 'about': about}

    def move(self, ok=True, **kw):
        new = kw.get('new') or self.cloud
        return new.api('move.take', self.offer(**kw), ok=ok)

    def state(self):
        status, value = self.world.visit()
        self.assertEqual(status, 200, self.world.serving())
        return value

    def everything(self, saved, value=None):
        """Every write that was answered with "saved" is there, in every place."""
        value = value or self.state()
        for place in ('lite', 'files') + (('big',) if value['big'] is not None else ()):
            self.assertEqual(sorted(set(saved) - set(value[place])), [], place)
        return value

    def one(self, server):
        found = [m.name for m, _ in self.world.serving()]
        self.assertEqual(found, [server.name], '' if found == [server.name] else self.world.doing())


class MoveTests(MoveCase):
    def test_a_site_with_a_database_and_files_moves_while_people_use_it_and_nothing_saved_is_lost(self):
        self.home.api('databases.setup')
        self.cloud.api('databases.setup')
        self.home.api('databases.create', {'name': 'notes'})
        self.deploy(False)
        self.home.api('databases.link', {'name': 'notes', 'service': 'demo'})
        self.home.api('databases.backup', {'name': 'notes'})
        self.home.api('backups.create', {'name': 'demo'})
        old_secret = self.home.api('services.get', {'name': 'demo'})['env']['DATABASE_URL']
        code = self.home.root / 'storage/api/demo'
        (code / 'kept-by-the-app.txt').write_text('not in git')
        writer = machine.Writer(self.world)
        time.sleep(1)
        done = self.move()
        time.sleep(1)
        writer.end()
        self.assertEqual(done['state'], 'open', done)
        self.assertEqual(done['notes'], [])
        self.one(self.cloud)
        self.assertEqual(writer.two, 0)                                          # never two servers at once
        value = self.everything(writer.saved)
        self.assertIn(str(self.cloud.root), value['home'])
        self.assertEqual(value['secret'], 'only-here')
        self.assertGreater(len(writer.saved), 5)
        print(f"\n  away for {done['away']} s as measured by ATS, {max(writer.gaps or [0]):.1f} s for a visitor; {len(writer.saved)} writes, none lost")
        new_url = self.cloud.api('services.get', {'name': 'demo'})['env']['DATABASE_URL']
        self.assertEqual(new_url.split('@')[0], old_secret.split('@')[0])        # the same user and secret, on this server's port
        self.assertNotEqual(new_url, old_secret)
        self.assertEqual((self.cloud.root / 'storage/api/demo/kept-by-the-app.txt').read_text(), 'not in git')
        self.assertEqual(self.cloud.api('services.get', {'name': 'demo'})['git']['branch'], 'main')
        self.assertEqual({b['reason'] for b in self.cloud.api('databases.backups', {'name': 'notes'})['backups']}, {'manual'})
        self.assertEqual(len(self.cloud.api('backups.list', {'name': 'demo'})['backups']), 1)

        # The old copy is off, stays off through a restart, and refuses everything that would wake or change it.
        self.assertFalse(self.home.running('demo'))
        for op, args in (('services.action', {'name': 'demo', 'action': 'restart'}), ('services.action', {'name': 'demo', 'action': 'update'}), ('backups.create', {'name': 'demo'}),
                         ('webhook.deliver', {'name': 'demo'}), ('services.delete', {'name': 'demo', 'confirm': 'demo'}), ('databases.backup', {'name': 'notes'}),
                         ('databases.delete', {'name': 'notes', 'confirm': 'notes'})):
            refused = self.home.api(op, args, ok=False)
            self.assertIn('was moved to cloud', refused['error'], op)
        self.home.power_off()
        self.home.boot()
        time.sleep(2)
        self.one(self.cloud)
        self.assertFalse(self.home.running('demo'))

        # Deleting it needs the name, leaves a last backup, and the moved site does not notice.
        self.home.api('move.finish', {'id': ID, 'confirm': 'wrong'}, ok=False)
        self.assertEqual(self.home.api('move.finish', {'id': ID, 'confirm': 'demo'})['state'], 'deleted')
        self.assertEqual(self.cloud.api('move.settle', {'id': ID})['state'], 'settled')
        self.assertEqual(self.home.api('services.list')['services'], [])
        self.assertEqual(self.home.api('databases.list')['databases'], [])
        self.assertFalse(code.exists())
        self.assertIn('before delete', {b['reason'] for b in self.home.api('databases.backups')['backups']})
        self.assertEqual(self.cloud.api('move.status')['moves'], [])
        self.one(self.cloud)
        self.everything(writer.saved)
        self.assertEqual(self.cloud.api('balance.status')['copies'], [])         # an ordinary site again, with a tunnel of its own
        self.cloud.api('services.action', {'name': 'demo', 'action': 'update'})
        self.one(self.cloud)

    def test_moving_back_brings_the_data_written_since_and_uses_the_copy_that_was_switched_off(self):
        self.cloud.api('databases.setup')
        self.deploy()
        writer = machine.Writer(self.world)
        self.move()
        version = self.world.push(2)
        self.cloud.api('services.action', {'name': 'demo', 'action': 'update'})
        time.sleep(1)
        back = self.offer(old=self.cloud, new=self.home, ident='cd' * 8)
        self.home.api('move.take', back)
        writer.end()
        self.one(self.home)
        self.assertEqual(writer.two, 0)
        value = self.everything(writer.saved)
        self.assertEqual(value['version'], 2)                                    # the code that ran there, not the one it left with
        self.assertEqual(self.home.api('services.get', {'name': 'demo'})['git']['commit'], version[:7])
        self.assertEqual([m['id'] for m in self.home.api('move.status')['moves']], ['cd' * 8])
        self.cloud.api('move.finish', {'id': 'cd' * 8, 'confirm': 'demo'})
        self.home.api('move.settle', {'id': 'cd' * 8})
        self.one(self.home)
        self.everything(writer.saved)

    def test_a_copy_that_does_not_work_on_the_new_server_leaves_the_site_where_it_was(self):
        self.deploy(False)
        writer = machine.Writer(self.world)
        (self.cloud.state / 'refuse_demo').write_text('')
        failed = self.move(ok=False)
        self.assertIn('demo', failed['error'])
        self.until(lambda: self.world.serving() and self.home.running('demo'), what='the old server serving again')
        time.sleep(1)
        self.one(self.home)
        self.assertEqual(self.cloud.move(ID)['state'], 'failed')
        self.assertFalse(self.cloud.running('demo'))
        (self.cloud.state / 'refuse_demo').unlink()
        self.assertEqual(self.cloud.api('move.take', self.offer())['state'], 'open')         # and the same move can simply be tried again
        writer.end()
        self.one(self.cloud)
        self.assertEqual(writer.two, 0)
        self.everything(writer.saved)

    def test_a_private_site_stays_private_and_its_people_signed_in(self):
        import http.client
        import urllib.parse
        self.deploy(False)

        def ask(method='GET', path='/state', body=None, **headers):
            served = self.world.serving()
            if not served:                                                       # before the move its DNS record is not ATS's: by the tunnel it has
                served = [(self.home, int(r['service'].rsplit(':', 1)[1])) for _, rules in self.home.connectors() for r in rules if r.get('hostname') == 'demo.example.com']
            (server, port), = served
            c = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
            try:
                c.request(method, path, body, {'Host': 'demo.example.com', **headers})
                r = c.getresponse()
                return server.name, r.status, r.headers.get('Set-Cookie')
            finally:
                c.close()
        self.until(lambda: ask()[1] == 200, what='the site answering')
        self.home.api('private.set', {'name': 'demo', 'on': True, 'people': [{'name': 'Asha', 'password': 'correct horse'}]})
        self.assertEqual(ask(), ('home', 401, None))
        form = urllib.parse.urlencode({'name': 'Asha', 'password': 'correct horse'})
        cookie = ask('POST', '/.ats-gate/in', form)[2].split(';')[0]
        self.assertEqual(ask(Cookie=cookie)[1], 200)
        seen, over = set(), threading.Event()

        def look():                                                              # nobody gets in without a sign-in at any moment of the move
            while not over.is_set():
                try:
                    seen.add(ask()[1])
                except (OSError, ValueError, http.client.HTTPException):
                    pass
                time.sleep(.02)
        watcher = threading.Thread(target=look)
        watcher.start()
        try:
            self.assertEqual(self.move()['state'], 'open')
        finally:
            over.set()
            watcher.join()
        self.assertNotIn(200, seen)
        self.assertEqual(ask()[:2], ('cloud', 401))
        self.assertEqual(ask(Cookie=cookie)[:2], ('cloud', 200))
        self.assertEqual(self.cloud.api('private.get', {'name': 'demo'})['people'], ['Asha'])

    def test_cancelling_leaves_nothing_on_the_new_server_and_the_old_one_as_it_was(self):
        self.cloud.api('databases.setup')
        self.deploy()
        (self.cloud.state / 'refuse_demo').write_text('')
        self.move(ok=False)
        self.until(lambda: self.home.running('demo'))
        record = [dict(r) for r in self.world.cf.records]
        self.cloud.api('move.cancel', {'id': ID})
        self.assertEqual(self.home.api('move.cancel', {'id': ID})['state'], 'cancelled')
        self.assertEqual(self.cloud.api('services.list')['services'], [])
        self.assertEqual(self.cloud.api('databases.list')['databases'], [])
        self.assertEqual(self.cloud.api('balance.status')['copies'], [])
        self.assertEqual([str(p) for p in self.cloud.root.glob('storage/*/demo')], [])
        self.assertEqual(self.world.cf.records, record)
        self.one(self.home)
        self.assertEqual(self.home.api('move.status')['moves'], [])
        self.home.api('services.action', {'name': 'demo', 'action': 'restart'})
        self.assertEqual(self.world.visit('POST', '/900')[0], 200)               # the database takes writes again

    def test_files_arrive_as_they_are_and_of_a_large_one_only_what_changed_is_copied_again(self):
        self.deploy(False)
        data, there = (m.root / 'storage/database/demo' for m in (self.home, self.cloud))
        (data / 'deep/er').mkdir(parents=True)
        (data / 'empty').mkdir()
        (data / 'big.bin').write_bytes(os.urandom(12 * 1024 ** 2 + 5))
        (data / 'nothing').write_bytes(b'')
        (data / 'deep/er/run ü.sh').write_text('#!/bin/sh')
        (data / 'deep/er/run ü.sh').chmod(0o750)
        (data / 'deep/link').symlink_to('er')
        (data / 'goes').write_text('x')
        (data / 'turns').write_text('a file now, a folder later')
        parts = []

        def hook(asked, args, moment):
            if asked == 'work' and args['do'] == 'hold' and moment == 'before' and None not in parts:         # the last things that happen while the site still runs
                with open(data / 'big.bin', 'r+b') as stream:
                    stream.seek(7 * 1024 ** 2)
                    stream.write(b'changed')
                (data / 'goes').unlink()
                (data / 'turns').unlink()
                (data / 'turns').mkdir()
                (data / 'turns/inside').write_text('y')
                parts.append(None)
            elif asked == 'parts' and moment == 'before':
                parts.extend(p for p in args['parts'] if p[2] == 'big.bin')
        self.world.hook = hook
        self.move()
        tree = lambda root: {str(p.relative_to(root)): (os.readlink(p) if p.is_symlink() else p.stat().st_mode if p.is_dir() else (p.stat().st_mode, p.stat().st_mtime_ns, p.read_bytes()))
                             for p in root.rglob('*') if not p.name.startswith('app.db')}
        self.maxDiff = 300
        self.assertEqual(sorted(tree(there)), sorted(tree(data)))
        self.assertTrue(tree(there) == tree(data))
        self.assertEqual(len(parts[parts.index(None) + 1:]), 1)                          # one block of the 13

    def test_two_sites_on_one_database_only_move_together(self):
        self.cloud.api('databases.setup')
        self.deploy()
        self.home.api('services.deploy', dict(name='second', domain='second.example.com', repo_url=machine.REPO, runtime='node'))
        self.home.api('databases.link', {'name': 'notes', 'service': 'second'})
        found = self.home.api('move.check', {'name': 'second'})
        self.assertEqual(found['names'], ['demo', 'second'])
        refused = self.home.api('move.offer', {'id': ID, 'names': ['second'], 'to': {'id': self.cloud.id, 'name': 'cloud'}}, ok=False)
        self.assertIn('demo, second', refused['error'])
        self.move(names=('demo', 'second'))
        for domain in ('demo.example.com', 'second.example.com'):
            self.assertEqual([m.name for m, _ in self.world.serving(domain)], ['cloud'])
            self.assertEqual(self.world.visit(domain=domain)[0], 200)

    def test_what_stands_in_the_way_is_said_before_anything_changes(self):
        self.deploy()
        about = self.home.api('move.check', {'name': 'demo'})
        self.assertEqual(about['problems'], [])
        self.assertEqual(about['databases'], ['notes'])
        self.assertIn('Databases are not set up', ' '.join(self.cloud.api('move.room.check', {'about': about})['problems']))
        self.cloud.api('databases.setup')
        self.assertEqual(self.cloud.api('move.room.check', {'about': about})['problems'], [])
        self.cloud.api('databases.create', {'name': 'notes'})
        self.assertIn('already has a database named notes', ' '.join(self.cloud.api('move.room.check', {'about': about})['problems']))
        self.assertIn('needs about', ' '.join(self.cloud.api('move.room.check', {'about': dict(about, databases=[], size=10 ** 15)})['problems']))
        self.home.api('services.action', {'name': 'demo', 'action': 'stop'})
        self.assertIn('is not running here', ' '.join(self.home.api('move.check', {'name': 'demo'})['problems']))

    def test_only_the_server_of_the_offer_is_answered_and_only_about_its_services(self):
        self.deploy(False)
        self.offer()
        ask = lambda ok=False, **args: self.home.api('move.ask', dict({'id': ID, 'from': self.cloud.id}, **args), ok=ok)
        self.assertEqual(ask(what='state', **{'from': 'f' * 32})['code'], 'notfound')
        self.assertEqual(ask(what='state', id='0' * 16)['code'], 'notfound')
        self.assertEqual(ask(what='files', name='other', area='data')['code'], 'validation')
        outside = self.home.root / 'storage/database/demo/link'
        outside.symlink_to('/etc')
        for path in ('../../../config.yml', '/etc/passwd', 'link/passwd', '.ats.env'):
            self.assertEqual(ask(what='parts', parts=[['data', 'demo', path, 0, 10]])['ok'], False, path)
        self.assertEqual(ask(what='parts', parts=[['app', 'demo', '.ats.env', 0, 10]])['code'], 'validation')
        self.assertEqual(ask(what='release')['code'], 'conflict')                # nothing is let go of that was not stopped first
        self.assertTrue(self.home.running('demo'))
        self.assertNotIn('only-here', (self.home.root / 'ats_home/moves.json').read_text())


class CutTests(MoveCase):
    """Power and connection lost at the worst moments. Afterwards exactly one server serves, with everything that was saved."""
    def cut(self, what, when, victim, database=False, then=None):
        """Run a move and let `victim` lose its power just before/after the old server is asked `what`."""
        if database:
            self.cloud.api('databases.setup')
        self.deploy(database)
        hit = threading.Event()

        def hook(asked, args, moment):
            if (args.get('do') if asked == 'work' else asked) == what and moment == when and not hit.is_set():
                hit.set()
                victim.power_off()
        self.world.hook = hook
        self.writer = machine.Writer(self.world)
        self.process = self.cloud.start_api('move.take', self.offer())
        self.assertTrue(hit.wait(60), 'the moment never came')
        time.sleep(1)

    def settled(self, server):
        self.until(lambda: [m.name for m, _ in self.world.serving()] == [server.name] and self.world.visit()[0] == 200, 60, f'{server.name} serving alone')
        time.sleep(3)
        self.writer.end()
        self.one(server)
        self.assertEqual(self.writer.two, 0)
        self.assertTrue(self.writer.saved)
        self.everything(self.writer.saved)

    def test_the_new_server_dies_while_files_are_copied(self):
        self.cut('files', 'after', self.cloud)
        self.settled(self.home)
        self.cloud.boot()
        self.until(lambda: self.cloud.move(ID)['state'] == 'failed')
        self.writer = machine.Writer(self.world, 5000)
        self.cloud.api('move.take', self.offer())
        self.settled(self.cloud)

    def test_the_new_server_dies_after_the_old_one_stopped_and_the_old_one_starts_again(self):
        self.cut('hold', 'after', self.cloud, database=True)
        self.until(lambda: self.home.move(ID)['state'] == 'held', 30, 'the old server stopping')     # asked is not done: it stops them in a job of its own
        self.settled(self.home)                                                  # by itself, when its time is up
        self.cloud.boot()
        time.sleep(2)
        self.one(self.home)
        self.assertFalse(self.cloud.running('demo'))

    def test_the_new_server_dies_right_after_the_old_one_let_go_and_takes_over_when_it_is_back(self):
        self.cut('release', 'after', self.cloud, database=True)
        self.assertEqual(self.world.serving(), [])
        self.assertEqual(self.home.move(ID)['state'], 'released')                # nobody serves, but nobody guesses either
        self.cloud.boot()
        self.settled(self.cloud)
        self.assertEqual(self.cloud.move(ID)['state'], 'open')

    def test_the_new_server_dies_just_before_asking_the_old_one_to_let_go(self):
        self.cut('release', 'before', self.cloud)
        self.settled_either()

    def settled_either(self):
        """The question may have reached the old server or not. Either way one server ends up with the site."""
        self.cloud.boot()
        self.until(lambda: len(self.world.serving()) == 1 and self.world.visit()[0] == 200, 60, 'one server serving')
        time.sleep(3)
        self.writer.end()
        self.assertEqual(self.writer.two, 0)
        self.assertEqual(len(self.world.serving()), 1)
        self.everything(self.writer.saved)

    def test_the_old_server_dies_while_it_waits_and_comes_back(self):
        self.cut('describe', 'after', self.home)
        self.home.boot()
        result = self.cloud.result(self.process)
        self.assertTrue(result['ok'], result)
        self.settled(self.cloud)

    def test_the_connection_is_lost_after_the_old_server_stopped_until_after_its_time_is_up(self):
        self.deploy(False)

        def hook(asked, args, moment):
            if asked == 'work' and args['do'] == 'hold' and moment == 'after':
                self.world.down.add('cloud')
        self.world.hook = hook
        self.writer = machine.Writer(self.world)
        process = self.cloud.start_api('move.take', self.offer())
        self.until(lambda: 'cloud' in self.world.down, 60)
        self.until(lambda: self.home.move(ID)['state'] == 'held', 30, 'the old server stopping')
        self.until(lambda: self.home.move(ID)['state'] == 'offered', 60, 'the old server taking up its work again')
        self.settled(self.home)
        self.world.hook = None
        self.world.down.clear()
        self.assertFalse(self.cloud.result(process)['ok'])
        self.one(self.home)

    def test_the_answer_that_the_old_server_let_go_is_lost_and_the_connection_returns_later(self):
        self.deploy(False)

        def hook(asked, args, moment):
            if asked == 'release' and moment == 'after':
                self.world.down.add('cloud')
        self.world.hook = hook
        self.writer = machine.Writer(self.world)
        process = self.cloud.start_api('move.take', self.offer())
        self.until(lambda: 'cloud' in self.world.down, 60)
        self.world.hook = None
        time.sleep(22)                                                           # longer than the new copy may run without an answer
        self.assertEqual(self.world.serving(), [])
        self.assertFalse(self.home.running('demo') or self.cloud.running('demo'))
        self.world.down.clear()
        self.assertTrue(self.cloud.result(process)['ok'])
        self.settled(self.cloud)

    def test_an_old_server_that_broke_for_good_at_that_moment_can_be_given_up_by_a_person(self):
        self.deploy(False)

        def hook(asked, args, moment):
            if asked == 'release' and moment == 'before' and self.home.on:
                self.home.power_off()
        self.world.hook = hook
        self.writer = machine.Writer(self.world)
        process = self.cloud.start_api('move.take', self.offer())
        self.until(lambda: not self.home.on, 60)
        self.assertEqual(self.cloud.api('move.force', {'id': ID, 'confirm': 'demo'}, ok=False)['code'], 'conflict')      # its own job is still asking
        process.kill()
        process.wait()
        self.assertEqual(self.cloud.api('move.force', {'id': ID, 'confirm': 'no'}, ok=False)['code'], 'validation')
        self.assertEqual(self.cloud.api('move.force', {'id': ID, 'confirm': 'demo'})['state'], 'open')
        self.settled(self.cloud)
        self.world.hook = None
        self.home.boot()                                                         # it was not gone for good after all
        self.until(lambda: self.home.move(ID)['state'] == 'released', 90, 'the old copy switched off')
        self.assertFalse(self.home.running('demo'))
        self.one(self.cloud)


if __name__ == '__main__':
    unittest.main()
