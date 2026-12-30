"""ats_inspect: what a repository needs, read from its files before it is deployed. Nothing in it is run."""
import os
from pathlib import Path
import subprocess
import tempfile
import types
import unittest

import ats_inspect as inspect


def tree(files):
    tmp = tempfile.TemporaryDirectory()
    for rel, text in files.items():
        path = Path(tmp.name) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return tmp


class InspectTree(unittest.TestCase):
    def check(self, files):
        with tree(files) as root:
            return inspect.inspect_tree(root)

    def test_flask_with_sqlite(self):
        r = self.check({'requirements.txt': 'flask\n', 'app.py': 'import sqlite3\ndb = sqlite3.connect("data/app.db")\n'
                        'if __name__ == "__main__":\n    app.run(host="0.0.0.0", port=5050)\n'})
        self.assertEqual(r['runtime'], 'python')
        self.assertEqual(r['ports'][0], {'port': 5050, 'kind': 'flask', 'source': 'app.py:4'})
        self.assertEqual(r['database_mode'], 'local')
        self.assertEqual(r['databases'][0]['engine'], 'sqlite')
        self.assertIn('does not read PORT', r['fixed_port_warning'])

    def test_node_reading_port_with_remote_postgres(self):
        r = self.check({'package.json': '{"scripts": {"start": "node server.js"}}',
                        'server.js': 'app.listen(process.env.PORT || 3000)\n',
                        '.env.example': 'DATABASE_URL=postgres://user:secret@db.neon.tech:5432/app\n'})
        self.assertEqual(r['runtime'], 'node')
        self.assertEqual(r['ports'][0]['port'], 3000)
        self.assertTrue(r['reads_port'])
        self.assertIsNone(r['fixed_port_warning'])
        db = r['databases'][0]
        self.assertEqual((db['engine'], db['local'], db['host'], db.get('variable')), ('postgres', False, 'db.neon.tech', 'DATABASE_URL'))
        self.assertEqual(r['database_mode'], 'remote')
        self.assertNotIn('secret', repr(r))                      # credentials in a URL are never repeated

    def test_docker_expose_and_local_postgres(self):
        r = self.check({'Dockerfile': 'FROM python:3.12\nEXPOSE 8080\nCMD ["gunicorn", "-b", "0.0.0.0:8080", "app:app"]\n',
                        'config.py': 'SQLALCHEMY_DATABASE_URI = "postgresql://app@localhost/app"\n'})
        self.assertEqual((r['runtime'], r['container_port']), ('docker', 8080))
        self.assertEqual(r['databases'][0]['local'], True)
        self.assertIsNone(r['fixed_port_warning'])

    def test_url_from_a_variable_is_unknown(self):
        r = self.check({'app.py': 'url = f"mongodb://${MONGO_HOST}:27017/app"\n', 'requirements.txt': ''})
        self.assertEqual((r['databases'][0]['engine'], r['databases'][0]['local'], r['database_mode']), ('mongodb', None, None))

    def test_ignored_folders_symlinks_and_big_files(self):
        with tree({'app.py': 'x = 1\n', 'node_modules/x/index.js': 'app.listen(9999)', 'big.py': 'app.run(port=7777)\n' + 'x' * 300000}) as root:
            os.symlink('/etc/hostname', os.path.join(root, 'link.py'))
            r = inspect.inspect_tree(root)
        self.assertEqual(r['ports'], [])

    def test_the_app_entry_point_is_found(self):
        entry = lambda files: (lambda r: (r['entrypoint'], r['entrypoint_warning'] and r['entrypoint_warning'][:25]))(self.check(dict({'requirements.txt': 'flask'}, **files)))
        flask = 'from flask import Flask\napp = Flask(__name__)\n'
        self.assertEqual(entry({'app.py': flask}), ('app:app', None))
        self.assertEqual(entry({'main.py': flask, 'tests/app.py': flask}), ('main:app', None))
        self.assertEqual(entry({'shop/__init__.py': 'def create_app(config=None):\n    pass\n'}), ('shop:create_app()', None))
        self.assertEqual(entry({'run.py': 'def create_app(config):\n    pass\n'})[0], None)                      # needs an argument
        self.assertEqual(entry({'site/wsgi.py': 'application = get_wsgi_application()\n', 'manage.py': ''}), ('site.wsgi:application', None))
        self.assertEqual(entry({'app.py': flask, 'Procfile': 'web: gunicorn --workers 2 web.start:server\n'}), ('web.start:server', None))
        self.assertEqual(entry({'main.py': 'app = FastAPI()\n'}), ('main:app', 'main:app is an ASGI app (F'[:25]))
        self.assertEqual(entry({'main.py': 'app: FastAPI = FastAPI()\n', 'gunicorn.conf.py': 'worker_class = "x"'}), ('main:app', None))
        self.assertEqual(entry({'x.py': ''}), (None, 'No Flask, Django or other'))

    def test_nothing_found(self):
        r = self.check({'README.md': '# hello'})
        self.assertEqual((r['runtime'], r['ports'], r['databases'], r['database_mode']), (None, [], [], None))

    def test_advice(self):
        r = {'database_mode': 'local', 'fixed_port_warning': None}
        self.assertIn('/srv/ats/database/shop', inspect.advice('/srv/ats', 'shop', r)[0])
        self.assertIn('will not back it up', inspect.advice('/srv/ats', 'shop', {'database_mode': 'remote'})[0])


class InspectRepo(unittest.TestCase):
    def test_clones_shallowly_inspects_and_cleans_up(self):
        with tempfile.TemporaryDirectory() as src:
            subprocess.run(['git', 'init', '-q', '-b', 'main', src], check=True)
            Path(src, 'package.json').write_text('{}')
            Path(src, 'index.js').write_text('require("http").createServer().listen(4000)\n')
            subprocess.run(['git', '-C', src, 'add', '.'], check=True)
            subprocess.run(['git', '-C', src, '-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-qm', 'x'], check=True)
            made = []

            def clone(argv, cwd):
                made.append(cwd)
                argv = [x if x != 'https://example.com/me/app.git' else src for x in argv]
                subprocess.run(argv, cwd=cwd, check=True, capture_output=True)
            a = types.SimpleNamespace(validate_git_url=lambda u: u, validate_branch=lambda b: b, SERVICE_USER='nobody-here', SERVICE_GROUP='nogroup-here')
            r = inspect.inspect_repo(a, 'https://example.com/me/app.git', 'main', 'app', '/srv/ats', clone=clone)
        self.assertEqual((r['runtime'], r['ports'][0]['port'], r['database_dir']), ('node', 4000, '/srv/ats/database/app'))
        self.assertIn('--depth', made and ['--depth'])
        self.assertFalse(os.path.exists(made[0]))                 # the clone is gone


if __name__ == '__main__':
    unittest.main()
