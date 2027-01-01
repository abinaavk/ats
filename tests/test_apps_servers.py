"""A site that ATS builds (docs/app-types.md) changes servers, between disposable servers that really run (tests/machine.py)."""
import unittest

import machine
import test_copies
import test_move

BUILD = {'build.py': "import os\nos.makedirs('dist', exist_ok=True)\nopen('dist/made', 'w').write(open('version').read() + ' ' + os.environ.get('SECRET', '-'))\n", '.gitignore': 'dist/\nnode_modules/\n'}


class Built:
    def release(self, version):
        for name, text in dict(BUILD, version=str(version)).items():
            (self.world.origin / name).write_text(text)
        return self.world.push(version)

    def built(self, m, *what):
        self.assertEqual((m.root / 'storage/api/demo/dist/made').read_text().split(), [str(x) for x in what], m.name)

    def site(self):
        self.home.api('services.deploy', dict(name='demo', domain='demo.example.com', repo_url=machine.REPO, runtime='node', env={'SECRET': 'only-here'}, build_command='python3 build.py'))


class MovedBuilds(Built, test_move.MoveCase):
    def test_a_built_site_moves_with_its_build_and_is_built_there_from_then_on(self):
        self.release(1)
        self.site()
        self.built(self.home, 1, 'only-here')
        self.move()
        self.one(self.cloud)
        self.built(self.cloud, 1, 'only-here')
        self.assertEqual(self.cloud.api('services.get', {'name': 'demo'})['build_command'], 'python3 build.py')
        self.release(2)
        self.cloud.api('services.action', {'name': 'demo', 'action': 'update'})
        self.assertEqual(self.state()['version'], 2)
        self.built(self.cloud, 2, 'only-here')


class CopiedBuilds(Built, test_copies.CopyCase):
    def test_a_live_copy_follows_an_update_with_its_build(self):
        self.release(1)
        for m in (self.home, self.cloud):
            m.api('databases.setup')
        self.site()
        self.introduce()
        self.copy()
        self.in_step(self.home)
        self.release(2)
        self.home.api('services.action', {'name': 'demo', 'action': 'update'})
        made = self.cloud.root / 'storage/api/demo/dist/made'
        self.until(lambda: made.exists() and made.read_text().startswith('2'), 60, 'the new build over there')
        self.switch(self.cloud)
        self.one(self.cloud)
        self.assertEqual(self.state()['version'], 2)
        self.built(self.cloud, 2, 'only-here')


if __name__ == '__main__':
    unittest.main()
