"""The app store (ats_store.py): the apps themselves, the repository made for them, which folders they may be given, and installing, updating and
moving one. tests/store_real.py starts the real apps in a real Docker."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path[:0] = [str(Path(__file__).resolve().parents[1]), str(Path(__file__).resolve().parent)]
import ats_apps  # noqa: E402
import ats_store  # noqa: E402
import fake_docker  # noqa: E402
import test_manage_integration as base  # noqa: E402
import yaml  # noqa: E402

GIVEN = {'ATS_APP_URL', 'ATS_APP_HOST', 'ATS_APP_TZ'}


class Catalog(unittest.TestCase):
    def test_every_app_says_what_it_is_and_its_file_asks_for_nothing_that_nobody_gives(self):
        found = ats_store.apps()
        self.assertGreater(len(found), 10)
        self.assertEqual(set(os.listdir(ats_store.HERE)), set(found))                     # none was left out because its file is broken
        for ident, app in found.items():
            with self.subTest(app=ident):
                self.assertIn(app['kind'], ats_store.KINDS)
                self.assertTrue(app['site'].startswith('https://'))
                self.assertLess(len(app['what']), 110)
                self.assertIn(app['first'], ('admin', 'open', 'made', 'none'))
                self.assertLessEqual({'amd64', 'arm64'}, set(app['arch']))
                self.assertEqual(app['first'] == 'made', bool(app.get('login')))           # the name and password ATS makes are shown, and only then
                own = {f['key'] for f in app.get('folders') or ()} | set(app.get('env') or {}) | set(app.get('secrets') or ())
                files = ats_store.versions(ident)
                self.assertEqual([os.path.basename(f) for f in files], [f'{n}.yaml' for n in range(1, len(files) + 1)])
                for path in files:
                    text = Path(path).read_text()
                    self.assertLessEqual(set(re.findall(r'\$\{(\w+)', text)), GIVEN | own)
                    for name in app.get('secrets') or ():
                        self.assertIn('${%s:?}' % name, text)                              # never started with an empty password
                    model = yaml.safe_load(text)
                    (part,) = model['services'].values()
                    self.assertRegex(part['image'], r'^[a-z0-9./-]+:[a-z0-9.]+$')
                    self.assertEqual(len(part['ports']), 1)
                    mounts = [m.split(':') for m in part.get('volumes') or ()]
                    self.assertEqual({m[0] for m in mounts if not m[0].startswith('${')}, set(model.get('volumes') or ()))
                    self.assertEqual({m[0]: m[1:] for m in mounts if m[0].startswith('${')}, {'${%s}' % f['key']: [f['inside'], 'ro'] for f in app.get('folders') or ()})

    def test_the_repository_is_the_same_on_every_server_and_grows_by_a_commit(self):
        import types
        a = types.SimpleNamespace(SERVICE_USER=str(os.getuid()), SERVICE_GROUP=str(os.getgid()), ServiceOpError=RuntimeError)
        store = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, store)
        os.mkdir(store + '/x')
        Path(store, 'x/app.json').write_text(json.dumps({'name': 'X', 'kind': 'Tools'}))
        Path(store, 'x/1.yaml').write_text('services: {a: 1}\n')
        target = store + '/clone'

        def run(argv, where='/'):
            return subprocess.run(argv, cwd=where, check=True, capture_output=True, text=True).stdout.strip()
        with mock.patch.object(ats_store, 'HERE', store):
            ats_store.git(a, 'x', run, ['git', 'clone', '--branch', 'main', '--single-branch', '--', 'ats-app:x', target])
            first = run(['git', 'rev-parse', 'HEAD'], target)
            self.assertEqual(run(['git', 'remote', 'get-url', 'origin'], target), 'ats-app:x')
            Path(store, 'x/2.yaml').write_text('services: {a: 2}\n')
            ats_store.git(a, 'x', lambda argv: run(argv, target), ['git', 'pull', '--ff-only', 'origin', 'main'])
            self.assertEqual(Path(target, 'compose.yaml').read_text(), 'services: {a: 2}\n')
            self.assertEqual(run(['git', 'rev-parse', 'HEAD~1'], target), first)
            with ats_store.repository(a, 'x') as again:
                self.assertEqual(run(['git', '-C', again, 'rev-parse', 'main~1']), first)
            self.assertFalse(os.path.exists(again))


class Installing(base.HostAPI):
    def setUp(self):
        super().setUp()
        self.fake('docker', fake_docker.TOOL % {'python': sys.executable})
        git = subprocess.run(['sh', '-c', 'PATH=/usr/local/bin:/usr/bin:/bin command -v git'], capture_output=True, text=True).stdout.strip()
        self.fake('git', f'''#!/bin/sh
echo "git $*" >> "$FAKE_STATE/calls.log"
case "$1 $*" in clone*github.com*)                          # somebody's repository: nothing is asked over the internet here
  for last; do :; done
  {git} init --quiet --initial-branch=main "$last" && cd "$last" && echo '{{}}' > package.json && {git} add . && exec {git} -c user.name=t -c user.email=t@localhost commit --quiet -m one;;
esac
exec {git} "$@"
''')
        # Folders under /tmp are not for apps, and that is where the tests are.
        fixture = Path(self.env.root) / 'fixture.py'
        fixture.write_text(fixture.read_text() + "import ats_store\nats_store.CLOSED = ('/etc', '/var')\n")
        self.media = tempfile.mkdtemp(prefix='media-')
        self.addCleanup(shutil.rmtree, self.media, True)

    def install(self, app, ok=True, **more):
        return self.api('store.install', dict({'app': app, 'name': app, 'domain': app + '.example.com'}, **more), ok)

    def model(self, name):
        return json.loads(Path(self.env.storage, 'api', name, '.ats.compose.json').read_text())

    def test_an_app_is_installed_as_a_service_that_knows_its_address(self):
        listed = {x['id']: x for x in self.api('store.list')['apps']}
        self.assertEqual(listed['linkding']['installed'], [])
        made = self.install('linkding')
        self.assertEqual((made['url'], made['login']['name'], made['private']), ('https://linkding.example.com', 'admin', False))
        d = self.api('services.get', {'name': 'linkding'})
        word = d['env'][made['login']['variable']]
        self.assertRegex(word, r'^([0-9a-f]{6}-){3}[0-9a-f]{6}$')
        self.assertNotIn(word, json.dumps(made))
        self.assertEqual((d['app'], d['runtime'], d['auto_update'], d['repo_url'], d['git']['branch']), ('linkding', 'compose', False, 'ats-app:linkding', 'main'))
        part = self.model('linkding')['services']['linkding']
        self.assertEqual((part['environment']['LD_CSRF_TRUSTED_ORIGINS'], part['environment']['LD_SUPERUSER_PASSWORD'], part['ports'][0]['target'], part['ports'][0]['host_ip']), ('https://linkding.example.com', word, 9090, '127.0.0.1'))
        self.assertEqual({x['id']: [y['name'] for y in x['installed']] for x in self.api('store.list')['apps'] if x['installed']}, {'linkding': ['linkding']})
        self.assertNotIn(word, json.dumps(self.api('log.list')))
        # It is told its new address, and only an app from the store restarts for that.
        self.api('services.config.set', {'name': 'linkding', 'domain': 'links.example.com'})
        self.assertEqual(self.model('linkding')['services']['linkding']['environment']['LD_CSRF_TRUSTED_ORIGINS'], 'https://links.example.com')
        # A second one beside it has its own data.
        self.install('linkding', name='other', domain='other.example.com')
        self.assertNotEqual(self.model('other')['volumes'], self.model('linkding')['volumes'])

    def test_it_reads_the_folder_it_was_given_and_no_other(self):
        for folders, words in (({}, 'needs a folder'), ({'MUSIC': '/etc/x'}, 'belongs to the system'), ({'MUSIC': '/'}, 'whole path'), ({'MUSIC': '/home'}, 'as a whole'), ({'MUSIC': '/home/me'}, 'as a whole'), ({'MUSIC': '/home/me/.ssh'}, 'as a whole'),
                               ({'MUSIC': self.env.storage}, 'belongs to'), ({'MUSIC': os.path.dirname(self.env.storage)}, 'belongs to'), ({'MUSIC': self.media + '/no'}, 'There is no folder'), ({'MUSIC': 'music'}, 'whole path'),
                               ({'MUSIC': self.media + ':/x'}, 'whole path'), ({'MUSIC': self.media + '/../x'}, 'whole path'), ({'MUSIC': self.media, 'OTHER': '/mnt'}, 'no folder named')):
            self.assertIn(words, self.install('navidrome', ok=False, folders=folders)['error'], folders)
        link = self.media + '-link'
        os.symlink('/etc', link)
        self.addCleanup(os.unlink, link)
        self.assertIn('belongs to the system', self.install('navidrome', ok=False, folders={'MUSIC': link})['error'])
        self.install('navidrome', folders={'MUSIC': self.media})
        mounts = {m['target']: m for m in self.model('navidrome')['services']['navidrome']['volumes']}
        self.assertEqual(mounts['/music'], {'type': 'bind', 'source': os.path.realpath(self.media), 'target': '/music', 'read_only': True, 'bind': {'create_host_path': False}})
        self.assertEqual(mounts['/data']['type'], 'volume')
        other = tempfile.mkdtemp(prefix='media-')
        self.addCleanup(shutil.rmtree, other, True)
        self.assertEqual(self.api('store.folders', {'name': 'navidrome', 'folders': {'MUSIC': other}})['folders'], {'MUSIC': other})
        self.assertEqual({m['target']: m['source'] for m in self.model('navidrome')['services']['navidrome']['volumes']}['/music'], os.path.realpath(other))
        # A variable of the service cannot lead it to another folder.
        self.assertIn('outside the repository', self.api('services.config.set', {'name': 'navidrome', 'env': {'MUSIC': '/mnt'}}, ok=False)['error'])

    def test_a_repository_of_somebody_gets_no_folder_of_the_server(self):
        self.assertIn('has no nothing', self.api('services.deploy', dict(name='x', domain='x.example.com', repo_url='ats-app:nothing', runtime='compose'), ok=False)['error'])
        self.deploy('demo')
        for repo in ('ats-app:it-tools',):
            self.assertEqual(self.api('services.redeploy', {'name': 'demo', 'repo_url': repo}, ok=False)['code'], 'conflict')
            self.api('services.config.set', {'name': 'demo', 'repo_url': repo}, ok=False)

    def test_an_update_makes_a_backup_first_and_gets_the_newest_images(self):
        self.install('it-tools')
        self.install('memos')
        calls = Path(self.env.state, 'docker', 'calls.log')
        calls.write_text('')
        self.assertIsNone(self.api('store.update', {'name': 'it-tools'})['backup'])          # it keeps nothing
        Path(self.env.storage, 'database/memos/volumes/data/memos.db').write_text('x')
        done = self.api('store.update', {'name': 'memos'})
        self.assertTrue(done['backup'].endswith('.zip'))
        self.assertIn(' pull --quiet memos', calls.read_text())
        self.assertEqual(len(self.api('backups.list', {'name': 'memos'})['backups']), 1)
        self.deploy('demo')
        self.assertIn('not from the app store', self.api('store.update', {'name': 'demo'}, ok=False)['error'])
        self.assertIn('no branch of it', self.api('preview.plan', {'name': 'memos'})['problems'][0])

    def test_what_stands_in_the_way_is_said(self):
        self.assertIn('no such app', self.install('../x', ok=False)['error'])
        self.assertIn('no nothing', self.install('nothing', ok=False)['error'])
        with mock.patch('platform.machine', lambda: 'riscv64'):
            self.assertFalse(any(x['fits'] for x in ats_store.listing(self.a)['apps']))

    def test_another_server_has_to_know_the_store(self):
        self.install('memos')
        row = dict(self.a.db.query('SELECT * FROM services WHERE name=?', ('memos',), fetch_one=True))
        self.assertIn('store', ats_apps.features(row))


for name in [n for n in dir(base.HostAPI) if n.startswith('test_')]:          # those of the class it builds on ran already
    setattr(Installing, name, None)
del name

if __name__ == '__main__':
    unittest.main()
