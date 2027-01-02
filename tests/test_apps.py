"""App types (docs/app-types.md): what is found in a repository, the settings, the units, builds beside the running version, and the web server
of static sites. git is the real one; npm is a small stand-in that writes what a build tool would."""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')
import http.client
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import test_findings as base
import ats_apps
import ats_inspect
import ats_static

ENV = dict(os.environ, GIT_AUTHOR_NAME='t', GIT_AUTHOR_EMAIL='t@example.com', GIT_COMMITTER_NAME='t', GIT_COMMITTER_EMAIL='t@example.com')
NPM = r'''#!%s
import json, os, sys
open(os.environ['FAKE_STATE'] + '/calls.log', 'a').write('npm ' + ' '.join(sys.argv[1:]) + ' in ' + os.path.basename(os.getcwd()) + '\n')
if sys.argv[1] in ('ci', 'install'):
    os.makedirs('node_modules', exist_ok=True); open('node_modules/made-in', 'w').write(open('version').read())
elif sys.argv[1:3] == ['run', 'build']:
    version = open('version').read().strip()
    if 'broken' in version: print('SyntaxError: unexpected token'); sys.exit(1)
    os.makedirs('dist/assets', exist_ok=True)
    open('dist/index.html', 'w').write('built ' + version + ' ' + os.environ.get('COLOUR', '-'))
    open('dist/assets/app-%%s.js' %% version, 'w').write('x')
''' % sys.executable


def git(cwd, *args):
    return subprocess.run(['git', '-C', str(cwd), *args], check=True, capture_output=True, text=True, env=ENV).stdout.strip()


class Commands(unittest.TestCase):
    def test_a_command_is_a_list_of_words_and_never_needs_a_shell(self):
        self.assertEqual(ats_apps.command('npm run build -- --base "/my app/"'), ['npm', 'run', 'build', '--', '--base', '/my app/'])
        for bad in ('npm ci && npm run build', 'a | b', 'a;b', 'a > b', 'X=1 npm start', 'cd web', 'sudo x', '"open', '', 'a\nb', '-x', 'a &'):
            with self.assertRaises(ValueError, msg=bad):
                ats_apps.command(bad)

    def test_systemd_reads_no_variables_or_specifiers_in_a_command(self):
        self.assertEqual(ats_apps.quoted(['node', 'a b', '100%', '$HOME', 'say "x"', 'back\\slash']), 'node "a b" "100%%" "$$HOME" "say \\"x\\"" "back\\\\slash"')

    def test_the_folder_stays_inside_the_repository(self):
        self.assertEqual([ats_apps.folder(x) for x in ('dist', './dist/', 'a/b', '.', '.output/public')], ['dist', 'dist', 'a/b', '.', '.output/public'])
        for bad in ('/etc', '../x', 'a/../../b', '.git', '.ssh/x', ''):
            with self.assertRaises(ValueError, msg=bad):
                ats_apps.folder(bad)

    def test_settings_only_apply_to_their_own_runtime(self):
        ok = lambda **x: ats_apps.validate(dict({'runtime': 'node'}, **x))
        self.assertEqual(ok(runtime='static')['static_dir'], '.')
        self.assertEqual(ok(runtime='static', build_command='npm run build')['static_dir'], 'dist')
        self.assertIsNone(ok(runtime='python', app_server='wsgi')['app_server'])
        for bad in (dict(app_server='asgi'), dict(static_dir='dist'), dict(runtime='python', start_command='x'), dict(runtime='docker', build_command='x'), dict(runtime='python', app_server='x')):
            with self.assertRaises(ValueError, msg=bad):
                ok(**bad)

    def test_node_versions_against_what_packages_ask_for(self):
        for version, wanted, fits in (('v18.19.1', '>=20.9.0', False), ('v20.9.0', '>=20.9.0', True), ('v22.24.0', '^20.19.0 || >=22.12.0', True), ('v21.0.0', '^20.19.0 || >=22.12.0', False),
                                      ('v20.18.0', '^20.19.0', False), ('v18.1.0', '18.x', True), ('v18.1.0', '18', True), ('v19.0.0', '18', False), ('v18.5.0', '>=14 <18', False),
                                      ('v16.0.0', '14 - 18', True), ('v18.9.0', '~18.8.0', False), ('v18.9.0', '*', True), ('v18.9.0', 'something else', True), ('v24.0.0', '>22', True), ('v22.9.0', '>22', False)):
            self.assertEqual(ats_apps.satisfies(version, wanted), fits, (version, wanted))


class Found(unittest.TestCase):
    def look(self, files):
        with tempfile.TemporaryDirectory() as root:
            for name, text in files.items():
                path = Path(root, name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text if isinstance(text, str) else json.dumps(text))
            return ats_inspect.inspect_tree(root)

    def app(self, package, **files):
        app = self.look(dict({'package.json': package}, **files))['app']
        return tuple(app[k] for k in ('runtime', 'build_command', 'start_command', 'static_dir'))

    def test_frameworks(self):
        pack = lambda *deps, **scripts: {'dependencies': {d: '1' for d in deps}, 'scripts': scripts}
        for want, got in (
                (('node', 'npm run build', 'next start -H 127.0.0.1', None), self.app(pack('next', build='next build', start='next start -p 3000'))),
                (('node', 'npm run build', None, None), self.app(pack('next', build='next build', start='node server.js'))),
                (('static', 'npm run build', None, 'out'), self.app(pack('next', build='next build'), **{'next.config.mjs': "export default { output: 'export' }"})),
                (('static', 'npm run build', None, 'dist'), self.app(pack('vite', dev='vite', build='vite build', start='vite'))),
                (('static', 'vite build', None, 'public_html'), self.app(pack('vite'), **{'vite.config.ts': "export default { build: { outDir: './public_html/' } }"})),
                (('node', 'npm run build', None, None), self.app(pack('vite', 'express', build='vite build', start='node server.js'))),
                (('static', 'npm run build', None, 'build'), self.app(pack('react-scripts', start='react-scripts start', build='react-scripts build'))),
                (('static', 'astro build', None, 'dist'), self.app(pack('astro'))),
                (('node', 'astro build', 'node ./dist/server/entry.mjs', None), self.app(pack('astro', '@astrojs/node'))),
                (('node', 'npm run build', 'node .output/server/index.mjs', None), self.app(pack('nuxt', build='nuxt build'))),
                (('node', 'npm run build', 'node dist/main', None), self.app(pack('@nestjs/core', build='nest build', start='nest start'))),
                (('static', 'ng build', None, 'dist/shop/browser'), self.app(pack('@angular/cli'), **{'angular.json': '{"projects":{"shop":{}}}'})),
                (('node', None, None, None), self.app(pack('express', start='node index.js')))):
            self.assertEqual(want, got)
        self.assertIn('adapter-node', self.look({'package.json': pack('@sveltejs/kit')})['app']['note'])

    def test_plain_html_and_tools_beside_python(self):
        self.assertEqual((lambda r: (r['runtime'], r['app']['static_dir']))(self.look({'index.html': 'x'})), ('static', '.'))
        self.assertEqual(self.look({'requirements.txt': 'flask', 'app.py': 'app = Flask(__name__)', 'package.json': {'devDependencies': {'tailwindcss': '3'}}})['runtime'], 'python')

    def test_asgi_apps(self):
        found = self.look({'requirements.txt': 'fastapi', 'main.py': 'app = FastAPI()\n'})
        self.assertEqual((found['entrypoint'], found['app']['app_server'], found['app']['workers'], found['entrypoint_warning']), ('main:app', 'asgi', 2, None))
        self.assertEqual(self.look({'requirements.txt': 'fastapi', 'main.py': 'app = FastAPI()\n@app.websocket("/ws")\n'})['app']['workers'], 1)
        own = self.look({'requirements.txt': 'fastapi', 'main.py': 'app = FastAPI()\n', 'gunicorn.conf.py': "worker_class = 'uvicorn.workers.UvicornWorker'"})
        self.assertIsNone(own['app']['app_server'])                                     # it says itself how it runs
        django = self.look({'requirements.txt': 'django', 'site1/wsgi.py': 'application = get_wsgi_application()', 'site1/asgi.py': 'application = get_asgi_application()'})
        self.assertEqual((django['entrypoint'], django['app']['app_server']), ('site1.wsgi:application', None))


class StaticServer(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name, 'site')
        for name, text in {'index.html': 'home', 'about/index.html': 'about', 'team.html': 'team', 'assets/app-D2Ad9_qg.js': 'js', 'logo.png': '0123456789', '.env': 'SECRET', '.git/config': 'x',
                           '.well-known/x': 'ok', 'node_modules/a.js': 'x'}.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        Path(tmp.name, 'outside').write_text('outside')
        (self.root / 'link').symlink_to(Path(tmp.name, 'outside'))

    def serve(self, app=True, most=None):
        handler = type('H', (ats_static.Handler,), {'site': ats_static.Site(str(self.root), ['node_modules'], app)})
        server = type('S', (ats_static.Server,), {'MOST': most or ats_static.Server.MOST})(('127.0.0.1', 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.port = server.server_address[1]

    def ask(self, path, method='GET', **headers):
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        self.addCleanup(conn.close)
        conn.request(method, path, headers={k.replace('_', '-'): v for k, v in headers.items()})
        answer = conn.getresponse()
        return answer.status, answer.read().decode(), answer.headers

    def test_pages_and_what_stays_hidden(self):
        self.serve()
        look = lambda path: self.ask(path)[:2]
        self.assertEqual([look(p) for p in ('/', '/about/', '/team', '/assets/app-D2Ad9_qg.js', '/.well-known/x', '/some/route')],
                         [(200, 'home'), (200, 'about'), (200, 'team'), (200, 'js'), (200, 'ok'), (200, 'home')])
        status, _, headers = self.ask('/about?x=1')
        self.assertEqual((status, headers['Location']), (301, '/about/?x=1'))
        self.assertEqual(self.ask('//evil.example/about')[2].get('Location'), None)
        for path in ('/link', '/../outside', '/%2e%2e/outside', '/.env', '/%2Eenv', '/.git/config', '/node_modules/a.js', '/a/..%2f..%2foutside', '/missing.js'):
            self.assertNotIn(look(path)[1], ('outside', 'SECRET', 'x'), path)
        self.assertEqual(look('/missing.js')[0], 404)

    def test_slow_connections_take_a_limited_number_of_threads(self):
        self.serve(most=3)
        before = threading.active_count()
        idle = [socket.create_connection(('127.0.0.1', self.port)) for _ in range(6)]       # they say nothing, and each holds its thread
        for s in idle:
            self.addCleanup(s.close)
        time.sleep(.3)
        self.assertLessEqual(threading.active_count() - before, 3)
        waiting = socket.create_connection(('127.0.0.1', self.port), timeout=5)
        self.addCleanup(waiting.close)
        waiting.sendall(b'GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n')
        for s in idle:
            s.close()                                                 # threads come free, and the ones that waited are served
        self.assertIn(b'home', waiting.recv(4096) + waiting.recv(4096))

    def test_a_site_of_plain_pages_says_404(self):
        self.serve(app=False)
        self.assertEqual(self.ask('/some/route')[0], 404)
        (self.root / '404.html').write_text('own')
        self.assertEqual(self.ask('/some/route')[:2], (404, 'own'))

    def test_caching_ranges_and_methods(self):
        self.serve()
        self.assertIn('immutable', self.ask('/assets/app-D2Ad9_qg.js')[2]['Cache-Control'])
        self.assertEqual(self.ask('/')[2]['Cache-Control'], 'no-cache')
        tag = self.ask('/logo.png')[2]['ETag']
        self.assertEqual(self.ask('/logo.png', If_None_Match=tag)[:2], (304, ''))
        status, text, headers = self.ask('/logo.png', Range='bytes=2-4')
        self.assertEqual((status, text, headers['Content-Range']), (206, '234', 'bytes 2-4/10'))
        self.assertEqual(self.ask('/logo.png', Range='bytes=-3')[1], '789')
        self.assertEqual(self.ask('/logo.png', Range='bytes=50-')[0], 416)
        self.assertEqual(self.ask('/', 'HEAD')[:2], (200, ''))
        self.assertEqual(self.ask('/', 'POST')[0], 405)


@unittest.skipUnless(shutil.which('git'), 'git is not installed')
class Built(base.AppTestCase):
    """A static site with a build, updated from a real repository."""
    def setUp(self):
        super().setUp()
        (Path(self.env.bin) / 'git').unlink(missing_ok=True)
        npm = Path(self.env.bin, 'npm')
        npm.write_text(NPM)
        npm.chmod(0o755)
        for key in ('ATS_STATIC_LIB', 'ATS_NODE_ROOT'):
            patch = mock.patch.dict(os.environ, {key: os.path.join(self.env.root, key.lower())})
            patch.start()
            self.addCleanup(patch.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = mock.patch.object(ats_apps, 'SYSTEM_PATH', self.env.bin + ':/usr/local/bin:/usr/bin:/bin')      # the stand-ins of the harness
        path.start()
        self.addCleanup(path.stop)
        self.origin = Path(tmp.name, 'origin')
        Path(self.env.state, 'calls.log').unlink(missing_ok=True)
        self.origin.mkdir()
        git(self.origin, 'init', '-q', '-b', 'main')
        self.commit('1', **{'package.json': '{"scripts":{"build":"x"}}', '.gitignore': 'node_modules\ndist\n'})
        self.svc = self.add_service(runtime='static')
        self.dir = Path(self.env.storage, 'api', 'svc')
        shutil.rmtree(self.dir)
        subprocess.run(['git', 'clone', '-q', str(self.origin), str(self.dir)], check=True, env=ENV)
        (self.dir / 'logs').mkdir()
        (self.dir / '.ats.env').write_text('COLOUR="sea green"\n')
        (self.dir / 'uploads').mkdir()
        (self.dir / 'uploads/cat.png').write_text('cat')
        import ats_manage_runtime as runtime
        self.runtime = runtime
        self.change(build_command='npm run build', static_dir='dist')
        s = self.row()
        runtime.dependencies(self.app, s)
        Path(self.systemd_dir, 'svc.service').write_text(runtime.unit(self.app, s))
        self.seen = []

    def change(self, **values):
        self.runtime.sql(self.app, 'UPDATE services SET ' + ','.join(k + '=?' for k in values) + ' WHERE name=?', (*values.values(), 'svc'))

    def row(self):
        return self.runtime.row(self.app, 'svc')

    def commit(self, version, **files):
        for name, text in dict(files, version=version).items():
            (self.origin / name).write_text(text)
        git(self.origin, 'add', '-A')
        git(self.origin, 'commit', '-q', '-m', version)

    def page(self):
        return (self.dir / 'dist/index.html').read_text()

    def update(self, healthy=True, **more):
        def check(name, port):
            self.seen.append(self.page())
            return healthy
        with mock.patch.object(self.app, 'health_check_deployment', side_effect=check):
            return self.runtime.update(self.app, 'svc', self.row(), **more)

    def left(self):
        return sorted(x for x in os.listdir(self.dir.parent) if x != 'svc')

    def test_an_update_builds_beside_the_running_version_and_switches(self):
        self.assertEqual(self.page(), 'built 1 sea green')
        self.commit('2')
        self.update()
        self.assertEqual(self.page(), 'built 2 sea green')
        self.assertEqual(sorted(os.listdir(self.dir / 'dist/assets')), ['app-2.js'])           # nothing of the old build stays
        self.assertEqual((self.dir / 'node_modules/made-in').read_text(), '2')
        self.assertEqual((self.dir / 'uploads/cat.png').read_text(), 'cat')
        builds = [line.rsplit(' in ', 1)[1] for line in self.env.calls().splitlines() if line.startswith('npm run build')]
        self.assertEqual(builds[0], 'svc')                                                     # the first one, in setUp
        self.assertTrue(builds[1].startswith('.svc.build-'), builds)
        self.assertEqual(self.left(), [])
        self.assertEqual(self.env.calls().count('systemctl restart svc'), 1)

    def test_a_push_whose_checks_passed_builds_that_commit_and_not_the_ones_after_it(self):
        head = lambda: git(self.origin, 'rev-parse', 'HEAD').strip()
        self.commit('2')
        checked = head()
        self.commit('3')
        self.assertTrue(self.update(commit=checked)['updated'])
        self.assertEqual(self.page(), 'built 2 sea green')
        newest = head()
        self.update(commit=newest)
        self.assertFalse(self.update(commit=checked)['updated'])                               # its checks ended late: what runs is newer already
        self.assertEqual(self.page(), 'built 3 sea green')
        self.commit('4')
        gone = head()
        git(self.origin, 'reset', '-q', '--hard', newest)
        self.commit('5')
        with self.assertRaisesRegex(self.app.ServiceOpError, 'not on main any more'):
            self.update(commit=gone)
        git(self.dir, 'checkout', '-q', '--detach', checked)                                   # what a rollback leaves
        self.assertTrue(self.update(commit=head())['updated'])
        self.assertEqual((self.page(), self.left()), ('built 5 sea green', []))

    def test_nothing_new_builds_nothing(self):
        before = self.env.calls().count('npm')
        self.assertFalse(self.update()['updated'])
        self.assertEqual(self.env.calls().count('npm'), before)
        self.assertTrue(self.update(rebuild=True)['updated'])
        self.assertGreater(self.env.calls().count('npm'), before)

    def test_a_build_that_fails_changes_nothing(self):
        head = git(self.dir, 'rev-parse', 'HEAD')
        self.commit('broken')
        with self.assertRaisesRegex(Exception, 'unexpected token'):
            self.update()
        self.assertEqual((self.page(), git(self.dir, 'rev-parse', 'HEAD'), self.left()), ('built 1 sea green', head, []))
        self.assertNotIn('systemctl restart svc', self.env.calls())

    def test_a_version_that_does_not_answer_is_taken_back(self):
        head = git(self.dir, 'rev-parse', 'HEAD')
        self.commit('2')
        with self.assertRaisesRegex(Exception, 'put back'):
            self.update(healthy=False)
        self.assertEqual(self.seen, ['built 2 sea green'])                                     # it was tried
        self.assertEqual((self.page(), git(self.dir, 'rev-parse', 'HEAD'), self.left()), ('built 1 sea green', head, []))
        self.assertEqual((self.dir / 'node_modules/made-in').read_text(), '1')
        self.update()                                                                          # and the next try works
        self.assertEqual(self.page(), 'built 2 sea green')

    def test_going_back_builds_the_old_version(self):
        import ats_operations
        self.commit('2')
        first = git(self.dir, 'rev-parse', 'HEAD')
        self.update()
        with mock.patch.object(self.app, 'health_check_deployment', return_value=True):
            ats_operations.checkout(self.app, self.row(), first, 'rollback')
        self.assertEqual((self.page(), self.left()), ('built 1 sea green', []))

    def test_new_build_settings_take_effect_or_nothing_does(self):
        unit = Path(self.systemd_dir, 'svc.service')
        before = unit.read_text()
        with mock.patch.object(self.app, 'health_check_deployment', return_value=True):
            with self.assertRaisesRegex(Exception, 'There is one in dist/'):
                self.runtime.build_settings(self.app, {'name': 'svc', 'static_dir': 'elsewhere'})
            self.assertEqual((unit.read_text(), self.row()['static_dir'], self.page()), (before, 'dist', 'built 1 sea green'))
            with self.assertRaises(ValueError):
                self.runtime.build_settings(self.app, {'name': 'svc', 'node': '24'})
        with mock.patch.object(self.app, 'health_check_deployment', return_value=False), self.assertRaisesRegex(Exception, 'previous version was put back'):
            self.runtime.build_settings(self.app, {'name': 'svc', 'build_command': 'npm run build -- --mode x'})
        self.assertEqual((unit.read_text(), self.row()['build_command'], self.page(), self.left()), (before, 'npm run build', 'built 1 sea green', []))

    def test_a_build_is_not_the_apps_data(self):
        import ats_move
        self.assertEqual(ats_move._app_paths(self.app, str(self.dir)), ['uploads'])

    def test_a_service_from_before_keeps_its_unit(self):
        for runtime in ('python', 'node'):
            s = dict(self.row(), runtime=runtime, **{k: None for k in ats_apps.FIELDS})
            text = self.runtime.unit(self.app, s)
            self.assertIn('--worker-class sync' if runtime == 'python' else 'ExecStart=/usr/bin/npm start\n', text)
            self.assertFalse(ats_apps.new_style(s))

    def test_the_units(self):
        s = self.row()
        self.assertIn('--root %s/dist' % self.dir, self.runtime.unit(self.app, s))
        node = self.runtime.unit(self.app, dict(s, runtime='node', static_dir=None, start_command='next start -H 127.0.0.1', node='24'))
        self.assertIn('ExecStart=/usr/bin/env next start -H 127.0.0.1\n', node)
        self.assertIn('/24/bin:', node)
        self.assertIn('"HOST=127.0.0.1"', node)
        asgi = self.runtime.unit(self.app, dict(s, runtime='python', static_dir=None, build_command=None, app_server='asgi'))
        self.assertIn('--worker-class uvicorn_worker.UvicornWorker', asgi)
        self.assertNotIn('--max-requests', asgi)

    def test_an_older_server_is_not_sent_what_it_does_not_know(self):
        import ats_move
        rec = {'id': 'x', 'names': ['svc'], 'peer': {'id': 'n'}, 'state': 'open'}
        with mock.patch.object(ats_move, '_get', return_value=rec), self.assertRaisesRegex(Exception, 'too old'):
            ats_move.ask(self.app, {'id': 'x', 'from': 'n', 'what': 'describe'})


if __name__ == '__main__':
    unittest.main()
