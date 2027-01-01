"""Docker Compose apps (docs/compose.md): what ATS makes of a Compose file, what it refuses, and what is kept of the data.
compose_config.json is what `docker compose config` really printed. test_compose_servers.py has apps that run and change servers."""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')
import copy
import json
from pathlib import Path
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import fake_docker
import test_findings as base
import ats_compose as compose
import ats_inspect
import ats_manage_runtime as runtime
import ats_restore_test

REAL = (Path(__file__).parent / 'compose_config.json').read_text()
FILE = '''services:
  db:
    image: postgres:16
    ports: ["5432:5432"]
  web:
    build: .
    ports: ["8080:5000"]
    environment:
      URL: postgres://app:${DB_PASSWORD:?set it}@db/app
      MODE: ${MODE:-live}
      PRICE: 5$$X
      NAME: $NAME
  debug:
    image: adminer
    profiles: [debug]
    ports: ["9000:9000"]
'''


class Converting(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = os.path.realpath(folder.name)
        os.makedirs(self.dir + '/web')
        Path(self.dir, 'web/settings.ini').write_text('x')
        self.model = json.loads(REAL.replace('@DIR@', self.dir))
        self.web = self.model['services']['web']

    def made(self, **more):
        return compose.convert(copy.deepcopy(self.model), 'Shop', self.dir, '/srv/database/Shop', tracked=lambda x: x.startswith('web'), **more)

    def refused(self, words):
        with self.assertRaisesRegex(compose.Refused, words):
            self.made()

    def test_only_the_web_part_is_reachable_and_only_from_this_machine(self):
        ours, notes = self.made()
        self.assertEqual((ours['name'], ours['x-ats']['web'], ours['x-ats']['port']), ('ats-shop', 'web', 5000))
        self.assertEqual({n: p.get('ports') for n, p in ours['services'].items() if p.get('ports')},
                         {'web': [{'mode': 'ingress', 'host_ip': '127.0.0.1', 'target': 5000, 'published': '${ATS_PORT}', 'protocol': 'tcp'}]})
        self.assertIn('db is not open to the outside (port 5432)', ' '.join(notes))
        self.assertNotIn('container_name', ours['services']['web'])                                # two services may have the same file
        self.assertEqual({p['mem_limit'] for p in ours['services'].values()}, {'${ATS_MEMORY}'})
        self.assertEqual(ours['services']['web']['environment']['MONEY'], '$${RAW} 5$$')           # Compose reads our file once more

    def test_every_volume_and_data_folder_is_in_the_folder_that_is_backed_up(self):
        ours, _ = self.made()
        self.assertEqual({v['driver_opts']['device'] for v in ours['volumes'].values()}, {'/srv/database/Shop/volumes/cache', '/srv/database/Shop/volumes/pgdata'})
        mounts = {m['target']: m['source'] for m in ours['services']['web']['volumes']}
        self.assertEqual(mounts, {'/app/uploads': '/srv/database/Shop/folders/uploads', '/app/settings.ini': self.dir + '/web/settings.ini', '/home/app/cache': 'cache'})
        self.assertEqual(ours['x-ats']['folders'], ['folders/uploads'])

    def test_data_that_an_image_keeps_without_a_volume_gets_one(self):
        ours, notes = self.made(images={'redis:7-alpine': ['/data'], 'postgres:16-alpine': ['/var/lib/postgresql/data']})
        self.assertEqual(ours['services']['redis']['volumes'], [{'type': 'volume', 'source': 'redis-data', 'target': '/data'}])
        self.assertEqual(len(ours['services']['db']['volumes']), 1)                                # it has one already
        self.assertEqual(sorted(ours['volumes']), ['cache', 'ex-data', 'pgdata', 'redis-data'])
        self.assertIn('redis keeps files in /data', ' '.join(notes))
        self.web['volumes'] = [{'type': 'volume', 'target': '/app/node_modules'}, {'type': 'volume', 'target': '/app/var'}]
        mounts = self.made()[0]['services']['web']['volumes']
        self.assertEqual([m.get('source') for m in mounts], [None, 'web-app-var'])                 # packages are no data

    def test_what_reaches_out_of_the_app_is_refused_in_plain_words(self):
        for key, value, words in (('privileged', True, 'web uses privileged'), ('network_mode', 'host', 'web uses network_mode'), ('pid', 'host', 'uses pid'), ('devices', [{'source': '/dev/sda'}], 'uses devices'),
                                  ('volumes_from', ['db'], 'volumes_from'), ('cap_add', ['SYS_ADMIN'], 'SYS_ADMIN'), ('security_opt', ['seccomp:unconfined'], 'security_opt'), ('something_new', 1, 'something_new'),
                                  ('volumes', [{'type': 'bind', 'source': '/var/run/docker.sock', 'target': '/x'}], 'outside the repository'), ('volumes', [{'type': 'bind', 'source': self.dir + '/../x', 'target': '/x'}], 'outside the repository'),
                                  ('build', {'context': '/etc'}, 'outside the repository'), ('build', {'context': self.dir, 'network': 'host'}, 'builds with network')):
            with self.subTest(key=key, value=value):
                before = self.web.get(key)
                self.web[key] = value
                self.refused(words)
                self.web[key] = before
        self.assertTrue(self.made())
        os.symlink('/etc', self.dir + '/web/link')
        self.web['volumes'] = [{'type': 'bind', 'source': self.dir + '/web/link', 'target': '/x'}]
        self.refused('outside the repository')

    def test_shared_things_have_to_be_the_apps_own(self):
        for kind, value, words in (('volumes', {'pgdata': {'external': True}}, 'volume pgdata to be there already'), ('volumes', {'pgdata': {'driver': 'local', 'driver_opts': {'device': '/etc', 'o': 'bind'}}}, 'storage options'),
                                   ('networks', {'default': {'external': True}}, 'network default'), ('networks', {'default': {'driver': 'host'}}, 'driver host'), ('secrets', {'k': {'file': '/root/.ssh/id_rsa'}}, 'outside the repository')):
            with self.subTest(kind=kind, value=value):
                before = self.model.get(kind)
                self.model[kind] = value
                self.refused(words)
                self.model[kind] = before

    def test_which_part_answers_visitors(self):
        part = lambda *ports, **more: dict({'ports': [{'target': p, 'protocol': 'tcp'} for p in ports]}, **more)
        self.assertEqual(compose.web_part({'db': part(5432), 'x': part(3000)}), ('x', 3000))
        self.assertEqual(compose.web_part({'api': part(4000), 'proxy': part(443, 80)}), ('proxy', 80))
        self.assertEqual(compose.web_part({'api': part(4000), 'front': part(3000, depends_on={'api': {}})}), ('front', 3000))
        self.assertEqual(compose.web_part({'api': part(4000), 'b': part(3000)}, 'b'), ('b', 3000))
        self.assertEqual(compose.web_part({'a': {'expose': ['7000']}, 'b': part(3000)}, 'a'), ('a', 7000))
        self.assertEqual(compose.web_part({'a': {'build': {'context': '.'}}, 'db': part(5432)}, None, 9000), ('a', 9000))
        for parts, wanted, words in (({'a': part(4000), 'b': part(3000)}, None, 'Several services .*a, b'), ({'db': part(5432)}, None, 'None of the services'), ({'a': part(1)}, 'z', 'no service named z'), ({'a': {}}, 'a', 'on which port a listens')):
            with self.assertRaisesRegex(compose.Refused, words):
                compose.web_part(parts, wanted)


class Looking(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def test_what_the_deploy_dialog_shows(self):
        (self.root / 'docker-compose.yml').write_text(FILE)
        found = compose.look(str(self.root))
        self.assertEqual((found['file'], found['web'], found['port'], found['problem']), ('docker-compose.yml', 'web', 5000, None))
        self.assertEqual([s['name'] for s in found['services']], ['db', 'web'])
        self.assertEqual(found['variables'], ['DB_PASSWORD', 'NAME'])                              # the one with a value of its own is not asked for
        self.assertEqual(ats_inspect.inspect_tree(str(self.root))['runtime'], 'compose')

    def test_a_file_that_only_has_the_database_for_development_is_no_compose_app(self):
        (self.root / 'compose.yaml').write_text('services:\n  db:\n    image: postgres\n    ports: ["5432:5432"]\n')
        (self.root / 'app.py').write_text('from flask import Flask\napp = Flask(__name__)\n')
        (self.root / 'requirements.txt').write_text('flask\n')
        self.assertEqual(ats_inspect.inspect_tree(str(self.root))['runtime'], 'python')

    def test_odd_files_do_no_harm(self):
        for text in ('', '[1, 2]', 'services: 5', 'services: {web: }', 'a: &a [*a]', '{{{', 'services: {web: {ports: [x]}}'):
            (self.root / 'compose.yaml').write_text(text)
            self.assertIsNone(compose.look(str(self.root))['web'], text)
        (self.root / 'compose.yaml').unlink()
        self.assertIsNone(compose.look(str(self.root)))
        os.symlink('/etc/passwd', self.root / 'compose.yaml')
        self.assertIsNone(compose.look(str(self.root)))


class Services(base.AppTestCase):
    def setUp(self):
        super().setUp()
        tool = Path(self.env.bin if hasattr(self.env, 'bin') else Path(self.env.root, 'bin'), 'docker')
        tool.write_text(fake_docker.TOOL % {'python': sys.executable})
        tool.chmod(0o755)
        self.addCleanup(tool.unlink)
        self.add_service('shop', 18021, runtime='compose')
        self.dir = Path(self.env.storage, 'api/shop')
        self.data = Path(self.env.storage, 'database/shop')
        for folder in (self.dir, self.data, Path(self.env.state, 'docker')):
            self.addCleanup(shutil.rmtree, folder, True)
        for folder in (self.dir / 'logs', self.data):
            folder.mkdir(parents=True, exist_ok=True)
        (self.dir / 'compose.yaml').write_text('services:\n  web:\n    build: .\n    ports: [{target: 5000, protocol: tcp}]\n    environment: {KEY: "${KEY}"}\n    volumes: [{type: volume, source: data, target: /data}]\nvolumes: {data: }\n')
        self.docker = Path(self.env.state, 'docker')

    def row(self):
        return runtime.row(self.app, 'shop')

    def render(self, env):
        return compose.render(self.app, self.row(), env)

    def test_the_variables_reach_the_file_and_the_web_part_and_a_file_of_the_repository_stays(self):
        self.assertEqual(self.render({'KEY': 'a$b "c"', 'OTHER': '1'}), [])
        self.assertEqual(compose.read(self.app, self.row())['services']['web']['environment'], {'KEY': 'a$$b "c"', 'OTHER': '1'})
        self.assertTrue((self.dir / '.env').read_text().startswith(compose.MARK))
        self.assertEqual(stat.S_IMODE(os.stat(self.dir / '.env').st_mode) & 0o077, 0)
        self.assertIsNone(self.render({'KEY': 'a$b "c"', 'OTHER': '1'}))                           # nothing new
        (self.dir / '.env').write_text('THEIRS=1\n')
        self.render({'KEY': '2'})
        self.assertEqual((self.dir / '.env').read_text(), 'THEIRS=1\n')
        self.assertTrue((self.data / 'volumes/data').is_dir())

    def test_what_an_image_keeps_is_remembered_when_the_image_is_gone(self):
        self.render({})
        self.docker.mkdir(exist_ok=True)
        images = self.docker / 'images.json'
        images.write_text(json.dumps({'ats-shop-web:latest': {'/data': {}, '/var/db': {}}}))
        self.assertIn('/var/db', ' '.join(self.render({})))
        images.unlink()
        self.assertIsNone(self.render({}))
        self.assertIn('web-var-db', compose.read(self.app, self.row())['volumes'])

    def test_a_link_in_the_data_folder_is_not_followed(self):
        os.symlink('/etc', self.data / 'volumes')
        with self.assertRaisesRegex(self.app.ServiceOpError, 'is a link'):
            self.render({})

    def test_the_unit_carries_the_port_and_the_limits(self):
        unit = compose.unit(self.app, dict(self.row(), max_memory_mb=300, cpu_quota=50))
        for line in ('Environment=ATS_PORT=18021', 'Environment=ATS_MEMORY=300m', 'Environment=ATS_CPUS=0.5', 'Restart=always', 'Requires=docker.service'):
            self.assertIn(line + '\n', unit)
        self.assertIn(' -p ats-shop ', unit)

    def test_a_backup_pauses_the_app_and_always_lets_it_go_on(self):
        self.render({})
        self.assertEqual(compose.archive(self.app, self.row(), str(self.dir / 'x.tar')), 0)        # no data yet: nothing stands still for it
        (self.data / 'volumes/data/a').write_text('1')
        (self.docker / 'up_ats-shop').write_text('')
        calls = lambda: [x.split(' ')[-1] for x in (self.docker / 'calls.log').read_text().splitlines() if 'pause' in x]
        self.assertGreater(compose.archive(self.app, self.row(), str(self.dir / 'x.tar')), 0)
        self.assertEqual(calls()[:1] + calls()[-1:], ['pause', 'unpause'])
        with mock.patch.object(compose.subprocess, 'run', side_effect=lambda argv, *r, _run=subprocess.run, **k: (_ for _ in ()).throw(OSError('no space')) if argv[0] == 'tar' else _run(argv, *r, **k)):
            with self.assertRaises(OSError):
                compose.archive(self.app, self.row(), str(self.dir / 'x.tar'))
        self.assertFalse((self.docker / 'paused_ats-shop').exists())
        (self.docker / 'paused_ats-shop').write_text('')                                          # ATS was killed in the middle
        compose.wake(self.app)
        self.assertFalse((self.docker / 'paused_ats-shop').exists())

    @unittest.skipUnless(os.geteuid() == 0, 'needs root')
    def test_a_backup_keeps_owners_and_rights(self):
        folder = self.data / 'volumes/pg'
        folder.mkdir(parents=True)
        (folder / 'base').write_text('rows')
        os.chown(folder / 'base', 70, 71)
        os.chown(folder, 70, 71)
        folder.chmod(0o700)
        self.render({})
        stage = self.dir / 'stage'
        stage.mkdir()
        compose.archive(self.app, self.row(), str(stage / compose.ARCHIVE))
        self.assertTrue(compose.unpack(str(stage)))
        found = os.stat(stage / 'volumes/pg'), os.stat(stage / 'volumes/pg/base')
        self.assertEqual([(s.st_uid, s.st_gid) for s in found] + [stat.S_IMODE(found[0].st_mode)], [(70, 71), (70, 71), 0o700])
        self.assertFalse((stage / compose.ARCHIVE).exists())
        self.assertFalse(compose.unpack(str(stage)))                                              # any other backup
        listed = compose.owners(self.app, 'shop')
        self.assertEqual([x[:3] for x in listed['owners']], [['volumes/pg', 70, 71], ['volumes/pg/base', 70, 71]])
        for bad in (['../x', 0, 0, 0o644], ['/etc/passwd', 0, 0, 0o644], ['volumes', 'a', 0, 0o644], ['volumes', 1, -1, 0o644]):
            with self.assertRaisesRegex(ValueError, 'Invalid owner'):
                compose.own(self.app, 'shop', lambda what, **k: {'owners': [bad], 'more': False})

    def test_what_a_container_left_in_its_volume_is_not_followed(self):
        outside, folder = Path(self.env.root, 'outside'), Path(self.env.root, 'unpacked')
        for path in (outside, folder / 'volumes'):
            path.mkdir(parents=True)
        (outside / 'mine').write_text('mine')
        (folder / 'volumes/a').write_text('a')
        os.symlink(outside, folder / 'volumes/folder')
        os.symlink(outside / 'mine', folder / 'volumes/file')
        os.symlink('/nowhere', folder / 'volumes/broken')
        os.mkfifo(folder / 'volumes/pipe')
        self.assertEqual(list(ats_restore_test._only_files(str(folder))), ['volumes/a'])
        self.assertEqual((os.listdir(folder / 'volumes'), (outside / 'mine').read_text()), (['a'], 'mine'))

    def test_a_test_restore_opens_the_archive(self):
        self.render({})
        folder = self.data / 'volumes/data'
        with sqlite3.connect(folder / 'app.db') as db:
            db.execute('CREATE TABLE notes(n)')
            db.executemany('INSERT INTO notes VALUES (?)', [(n,) for n in range(7)])
        db.close()
        (folder / 'private').write_text('x')
        os.chmod(folder / 'private', 0o600)
        os.symlink('private', folder / 'link')
        os.mkfifo(folder / 'pipe')
        backup = lambda: self.app.create_local_backup(self.row(), retain_legacy=False)
        self.assertTrue(backup())
        tested = lambda: ats_restore_test.test_service(self.app, self.row(), ats_restore_test.newest(self.app, self.row()))
        with mock.patch.object(ats_restore_test, '_left_out', wraps=ats_restore_test._left_out) as left:
            result = tested()
        self.assertEqual(left.call_args[0][2], {'volumes/data/app.db', 'volumes/data/private'})
        self.assertEqual((result['state'], result['message']), ('passed', '1 database with 1 table and 7 rows, and 1 other file came back'))
        path = folder / 'app.db'
        raw = bytearray(path.read_bytes())
        raw[5000:] = b'\xff' * (len(raw) - 5000)
        path.write_bytes(raw)
        time.sleep(1.1)                                                                            # a backup's name has the second it was made
        self.assertTrue(backup())
        self.assertEqual(tested()['state'], 'failed')

    def test_settings_are_checked(self):
        good = dict(runtime='compose', compose_file='deploy/prod.yml', compose_service='web')
        self.assertEqual(compose.validate(dict(good))['compose_file'], 'deploy/prod.yml')
        for key, value in (('compose_file', '../x.yml'), ('compose_file', '/etc/x.yml'), ('compose_file', 'x.json'), ('compose_file', '-x.yml'), ('compose_service', 'a b'), ('compose_service', '--x')):
            with self.assertRaises(ValueError, msg=value):
                compose.validate(dict(good, **{key: value}))
        with self.assertRaisesRegex(ValueError, 'only applies to a Compose service'):
            compose.validate(dict(good, runtime='python'))

    def test_the_package_with_compose(self):
        for policy, package in (({'docker-compose-plugin': '5:2.29.1'}, 'docker-compose-plugin'), ({'docker-compose-v2': '2.24.6+ds1'}, 'docker-compose-v2'), ({'docker-compose': '2.26.1-4'}, 'docker-compose'), ({'docker-compose': '1.29.2-3'}, None)):
            def run(argv, **k):
                return subprocess.CompletedProcess(argv, 0, f"  Candidate: {policy.get(argv[2], '(none)')}\n", '')
            with mock.patch.object(runtime.subprocess, 'run', run):
                if package:
                    self.assertEqual(runtime.compose_package(self.app, 'apt'), [package])
                else:
                    with self.assertRaisesRegex(self.app.ServiceOpError, 'no Docker Compose'):
                        runtime.compose_package(self.app, 'apt')


if __name__ == '__main__':
    unittest.main()
