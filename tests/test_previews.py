"""Test copies (docs/test-copies.md): which variables a copy gets, what is refused, and when it is updated and deleted. Deploying is played here;
test_previews_servers.py makes real ones."""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')
from pathlib import Path
import time
import unittest
from unittest import mock

import test_findings as base
import ats_api
import ats_manage_runtime as runtime
import ats_operations
import ats_previews as previews
import ats_restore_test

HEAD, NEXT = 'a' * 40, 'b' * 40


class Copies(base.AppTestCase):
    def setUp(self):
        super().setUp()
        self.app.db.query('DROP TABLE IF EXISTS previews')
        ats_operations.init(self.app)
        self.live = self.add_service('shop', 18001, runtime='python')
        self.data = Path(self.env.storage, 'database/shop')
        self.heads = {'refs/heads/main': HEAD, 'refs/heads/new': HEAD, 'refs/pull/7/head': HEAD}
        self.made, self.updated = [], []
        for target, name, value in ((runtime, 'git_remote', self.git), (runtime, 'deploy', self.deploy), (runtime, 'update', self.update), (ats_operations, 'commit', lambda a, s: HEAD),
                                    (self.app, 'check_systemd_active', lambda name: False)):
            patch = mock.patch.object(target, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def git(self, a, command, *_, **__):
        return ''.join(f'{head}\t{ref}\n' for ref, head in self.heads.items() if (ref.startswith('refs/heads/') if '--heads' in command else ref == command[-1]))

    def deploy(self, a, args, preview=None, **_):
        self.made.append(args)
        self.add_service(args['name'], 18001 + len(self.made), domain=args['domain'], runtime=args['runtime'], branch=args['branch'])
        previews.fence(a, args['name'], preview.live)
        return {'url': 'https://' + args['domain']}

    def update(self, a, name, s, *_, **__):
        self.updated.append(name)
        return {'updated': True}

    def api(self, op, **args):
        return ats_api.run(self.app, op, dict({'name': 'shop'}, **args))

    def env_of(self, **values):
        Path(self.env.storage, 'api/shop/.ats.docker.env').write_text(''.join(f'{k}={v}\n' for k, v in values.items()))

    def make(self, **args):
        return self.api('preview.create', **(args or {'branch': 'new'}))['name']

    def one(self, name):
        return next(c for c in self.api('preview.list')['copies'] if c['name'] == name)

    def refused(self, words, error=Exception, **args):
        with self.assertRaisesRegex(error, words):
            self.api('preview.create', **args)
        self.assertEqual((self.made, previews.copies(self.app)), ([], {}))

    # ── what it is ──────────────────────────────────────────────────────────
    def test_a_copy_has_a_name_an_address_and_settings_of_its_own(self):
        runtime.sql(self.app, 'UPDATE services SET domain=?, app_server=? WHERE name=?', ('www.shop.example.com', 'asgi', 'shop'))
        made = self.api('preview.create', branch='new', days=2)
        sent = self.made[0]
        self.assertRegex(made['name'], r'^shop-test-new-[0-9a-f]{4}$')
        self.assertEqual((made['url'], sent['branch'], sent['auto_update'], sent['app_server'], sent['max_memory_mb']), (f"https://{made['name']}.example.com", 'new', False, 'asgi', 256))
        self.assertAlmostEqual(made['expires'], time.time() + 2 * 86400, delta=60)
        drop = Path(self.app._unit_path(made['name']) + '.d', previews.DROP_IN).read_text()
        self.assertIn(f"InaccessiblePaths=-{self.env.storage}/api/shop\nInaccessiblePaths=-{self.data}\n", drop)
        listed = {s['name']: s for s in ats_api.run(self.app, 'services.list', {})['services']}
        self.assertEqual((listed[made['name']]['test_copy_of'], listed['shop'].get('test_copy_of')), ('shop', None))

    def test_the_copy_of_a_private_site_is_private_for_the_same_people(self):
        import ats_gate
        text = ats_gate.prepared({'people': [{'name': 'Asha', 'password': 'correct horse'}]})
        runtime.sql(self.app, 'UPDATE services SET private=? WHERE name=?', (text, 'shop'))
        self.make()
        self.assertEqual(ats_gate.prepared(self.made[0]['private']), text)
        runtime.sql(self.app, 'UPDATE services SET private=NULL WHERE name=?', ('shop',))
        self.make(branch='main')
        self.assertNotIn('private', self.made[1])

    def test_a_saved_domain_is_where_the_address_goes(self):
        with mock.patch.object(ats_api, 'settings', lambda a: {'domains': ['example.com', 'other.org']}):
            self.assertEqual(previews._zone(self.app, 'a.b.example.com'), 'example.com')       # Cloudflare's certificate covers one level
        self.assertEqual(previews._zone(self.app, 'example.com'), 'example.com')

    def test_variables_never_lead_to_the_live_data(self):
        self.env_of(SECRET_KEY='abc', SITE_URL='https://shop.example.com/x', NOT_US='https://shop.example.com.evil.org', UPLOADS=f'{self.data}/uploads', REDIS_URL='redis://localhost:6379/0',
                    CACHE='postgresql+asyncpg://u:p@db.example.net/x', DB_PASSWORD='pw', PGHOST='10.0.0.1', DATABASE_NAME_STYLE='snake', MAIL_KEY='k')
        said = {v['name']: v['action'] for v in self.api('preview.plan')['variables']}
        self.assertEqual(said, {'SECRET_KEY': 'same', 'SITE_URL': 'changed', 'NOT_US': 'same', 'UPLOADS': 'changed', 'REDIS_URL': 'left', 'CACHE': 'left', 'DB_PASSWORD': 'left', 'PGHOST': 'left',
                                'DATABASE_NAME_STYLE': 'same', 'MAIL_KEY': 'same'})
        made = self.api('preview.create', branch='new', env={'PGHOST': 'test-db'}, without=['MAIL_KEY'])
        name, env = made['name'], self.made[0]['env']
        self.assertEqual(env, {'SECRET_KEY': 'abc', 'SITE_URL': f'https://{name}.example.com/x', 'NOT_US': 'https://shop.example.com.evil.org', 'UPLOADS': f'{self.env.storage}/database/{name}/uploads',
                               'DATABASE_NAME_STYLE': 'snake', 'PGHOST': 'test-db'})
        self.assertEqual(made['left_out'], ['CACHE', 'DB_PASSWORD', 'MAIL_KEY', 'REDIS_URL'])

    def test_what_cannot_be_tried_is_said_before_anything_is_made(self):
        self.refused('Give a branch or', ValueError)
        self.refused('Give a branch or', ValueError, branch='new', pull=7)
        self.refused('no branch named gone', branch='gone')
        self.refused('no pull request 8', pull=8)
        self.refused('.', branch='--upload-pack=x')
        self.refused('days must be', ValueError, branch='new', days=31)
        self.refused('copy .* or empty', ValueError, branch='new', data='live')
        self.refused('Unknown field', ValueError, branch='new', domain='x.example.com')
        with mock.patch.object(self.app, '_free_bytes', return_value=10):
            (self.data / 'x').write_text('x' * 100)
            self.refused('Start with empty data', branch='new')

    def test_five_are_the_most_and_a_copy_has_no_copies_or_jobs(self):
        names = [self.make() for _ in range(5)]
        with self.assertRaisesRegex(Exception, '5 test copies'):
            self.make()
        for op, args in (('preview.plan', {}), ('background.save', {'job': 'x', 'kind': 'worker', 'command': 'x'})):
            with self.assertRaisesRegex(Exception, 'is a test copy'):
                ats_api.run(self.app, op, dict(args, name=names[0]))

    def test_a_deploy_that_fails_leaves_no_record(self):
        with mock.patch.object(runtime, 'deploy', side_effect=self.app.ServiceOpError('does not build')), self.assertRaisesRegex(Exception, 'does not build'):
            self.make()
        self.assertEqual(previews.copies(self.app), {})

    # ── looking after them ──────────────────────────────────────────────────
    def test_only_through_its_own_service(self):
        self.add_service('blog', 18009)
        name = self.make()
        for op, args in (('update', {}), ('extend', {'days': 3}), ('delete', {}), ('logs', {})):
            with self.assertRaisesRegex(Exception, 'no such test copy'):
                ats_api.run(self.app, 'preview.' + op, dict(args, name='blog', copy=name))
            with self.assertRaisesRegex(Exception, 'no such test copy'):                       # a live service is no copy
                ats_api.run(self.app, 'preview.' + op, dict(args, name='shop', copy='blog'))
        self.assertTrue(self.one(name))

    def later(self, name, **values):
        previews._set(self.app, name, checked=0, **values)
        previews.tick(self.app)

    def test_it_follows_its_branch(self):
        name = self.make()
        previews.tick(self.app)                                                                # looked a moment ago
        self.later(name)                                                                       # nothing new
        self.assertEqual(self.updated, [])
        self.heads['refs/heads/new'] = NEXT
        self.later(name)
        self.assertEqual(self.updated, [name])
        with mock.patch.object(runtime, 'update', side_effect=self.app.ServiceOpError('it does not start')) as tried:
            self.heads['refs/heads/new'] = 'c' * 40
            self.later(name)
            self.assertEqual(self.one(name)['problem'], 'it does not start')
            self.later(name)                                                                   # the same commit is not tried again and again
            self.assertEqual(tried.call_count, 1)
        del self.heads['refs/heads/new']
        self.later(name)
        self.assertIn('new is gone', self.one(name)['problem'])

    def test_it_is_deleted_when_its_time_is_up_and_not_before(self):
        name = self.make()
        previews.tick(self.app)
        self.assertTrue(self.one(name))
        previews._set(self.app, name, expires=time.time() - 1)
        self.api('preview.extend', copy=name, days=3)
        previews.tick(self.app)
        self.assertTrue(self.one(name))
        previews._set(self.app, name, expires=time.time() - 1)
        with mock.patch.object(self.app, 'check_systemd_active', return_value=True):
            previews.tick(self.app)
        self.assertIn('could not be deleted', self.one(name)['problem'])                       # said where it is seen, and tried again
        previews.tick(self.app)
        self.assertEqual(previews.copies(self.app), {})
        self.assertEqual([s['name'] for s in ats_api.run(self.app, 'services.list', {})['services']], ['shop'])
        self.assertFalse(os.path.exists(self.app._unit_path(name) + '.d'))

    def test_one_that_was_never_finished_and_one_without_its_site_go_too(self):
        one, two = self.make(), self.make()
        self.later(one, state='making')
        self.assertTrue(previews.find(self.app, one))                                          # it may still be at work
        self.later(one, state='making', created=time.time() - 8000)
        self.assertFalse(previews.find(self.app, one))
        self.app.db.query('DELETE FROM services WHERE name=?', ('shop',))
        previews.tick(self.app)
        self.assertFalse(previews.find(self.app, two))

    def test_the_copy_of_the_live_data_is_no_backup_of_the_site(self):
        (self.data / 'a.txt').write_text('1')
        seen = []
        with mock.patch.object(runtime, 'deploy', lambda a, args, preview: seen.append((preview.archive, a.db.query('SELECT * FROM backups', fetch_all=True))) or self.deploy(a, args, preview)):
            self.make()
        archive, rows = seen[0]
        self.assertEqual((rows, os.path.basename(os.path.dirname(archive))[:len(previews.SNAPSHOT)]), ([], previews.SNAPSHOT))
        self.assertEqual([x for x in os.listdir(self.app.BACKUP_DIR) if x.startswith(previews.SNAPSHOT) or x.startswith('shop')], [])
        left = Path(self.app.BACKUP_DIR, previews.SNAPSHOT + 'x')
        for age, stays in ((60, True), (8000, False)):
            left.mkdir(exist_ok=True)
            os.utime(left, (time.time() - age,) * 2)
            previews.tick(self.app)
            self.assertEqual(left.exists(), stays)

    def test_the_night_leaves_copies_alone(self):
        name = self.make()
        self.assertEqual([x[1] for x in ats_restore_test._things(self.app) if x[0] == 'service'], ['shop'])
        self.assertEqual([s['name'] for s in ats_operations._services(self.app)], ['shop'])
        self.assertTrue(previews.find(self.app, name))


if __name__ == '__main__':
    unittest.main()
