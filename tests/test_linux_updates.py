"""Linux updates (ats_patches.py): what apt's own words are read as, and a real apt with packages and a package source made here."""
import hashlib
import logging
import os
import shutil
import subprocess
import tempfile
import time
import types
import unittest
from unittest import mock

import ats_fleet
import ats_manage_runtime
import ats_notify
import ats_patches

SIMULATED = '''Reading package lists...
Inst libssl3t64 [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.6 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst curl [8.5.0-2ubuntu10.5] (8.5.0-2ubuntu10.6 Ubuntu:24.04/noble-updates [amd64]) []
Inst linux-image-6.8.0-52-generic (6.8.0-52.53 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst libc6:arm64 [2.36-9+deb12u8] (2.36-9+deb12u9 Debian-Security:12/stable-security [arm64])
Inst docker-ce [5:27.3.1-1~ubuntu.24.04~noble] (5:27.4.0-1~ubuntu.24.04~noble Docker CE:noble [amd64])
Conf libssl3t64 (3.0.13-0ubuntu3.6 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
'''
POLICY = '''curl:
  Installed: 8.5.0-2ubuntu10.5
  Candidate: 8.5.0-2ubuntu10.6
  Version table:
     8.5.0-2ubuntu10.6 500
        500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages
     8.5.0-2ubuntu10.5a 500
        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages
 *** 8.5.0-2ubuntu10.5 100
        100 /var/lib/dpkg/status
nano:
  Installed: 7.2-2
  Candidate: 7.2-3
  Version table:
     7.2-3 500
        500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages
 *** 7.2-2 500
        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages
        100 /var/lib/dpkg/status
'''


class ServiceOpError(Exception):
    def __init__(self, text, code='internal'):
        super().__init__(text)
        self.code = code


class Case(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix='ats-linux-')
        self.addCleanup(shutil.rmtree, self.home)
        self.log, self.audit = [], []
        self.a = types.SimpleNamespace(ATS_HOME=self.home, logger=logging.getLogger('test'), ServiceOpError=ServiceOpError, ServiceBusyError=ServiceOpError, api_log=lambda m, level='info': self.log.append(m),
                                       audit_log=lambda *what: self.audit.append(what), db=types.SimpleNamespace(query=lambda *_, **__: []))


class ReadingTests(Case):
    def test_apts_words(self):
        found = ats_patches.parse(SIMULATED)
        self.assertEqual([(p['name'], p['from'], p['security']) for p in found],
                         [('libssl3t64', '3.0.13-0ubuntu3.4', True), ('curl', '8.5.0-2ubuntu10.5', False), ('linux-image-6.8.0-52-generic', None, True), ('libc6', '2.36-9+deb12u8', True),
                          ('docker-ce', '5:27.3.1-1~ubuntu.24.04~noble', False)])
        self.assertEqual(found[-1]['to'], '5:27.4.0-1~ubuntu.24.04~noble')

    def test_a_security_update_inside_a_newer_ordinary_one_is_seen(self):
        with mock.patch.object(ats_patches, '_ask', return_value=POLICY):
            self.assertEqual(ats_patches._fixed(['curl', 'nano']), {'curl'})       # nano has its security update already

    def test_where_it_is_not_for_ats(self):
        path = os.path.join(self.home, 'os-release')
        for text, word in (('NAME="umbrelOS"\n', 'as a whole'), ('NAME="Fedora Linux"\n', 'Debian, Ubuntu')):
            with open(path, 'w') as stream:
                stream.write(text)
            with mock.patch.object(ats_patches.shutil, 'which', return_value=None):
                self.assertIn(word, ats_patches.unsupported(path))

    def test_a_new_kernel_asks_for_a_restart(self):
        with mock.patch.object(ats_patches, 'RESTART_FILE', os.path.join(self.home, 'none')):
            open(os.path.join(self.home, 'vmlinuz-6.8.0-52-generic'), 'w').close()
            self.assertEqual(ats_patches.restart_needed('6.8.0-51-generic', self.home)['packages'], ['linux-image-6.8.0-52-generic'])
            self.assertIsNone(ats_patches.restart_needed('6.8.0-52-generic', self.home))
            self.assertIsNone(ats_patches.restart_needed('6.6.51+rpt-rpi-v8', self.home))          # another kind of kernel, which this machine does not start

    def test_sites_with_replaced_files_are_named(self):
        root = os.path.join(self.home, 'proc')
        for pid, unit, maps in (('10', 'shop', '7f r-xp 00:00 1 /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)'), ('11', 'blog', '7f r-xp 00:00 1 /usr/lib/x86_64-linux-gnu/libssl.so.3'),
                                ('12', 'wiki', '7f rw-s 00:00 1 /tmp/cache (deleted)'), ('13', 'cron', '7f r-xp 00:00 1 /lib/x86_64-linux-gnu/libc.so.6 (deleted)')):
            os.makedirs(os.path.join(root, pid))
            for name, text in (('cgroup', f'0::/system.slice/{unit}.service\n'), ('maps', maps + '\n')):
                with open(os.path.join(root, pid, name), 'w') as stream:
                    stream.write(text)
        self.a.db.query = lambda *_, **__: [{'name': n} for n in ('blog', 'shop', 'wiki')]
        self.assertEqual(ats_patches.stale(self.a, root), ['shop'])

    def test_what_an_install_may_be_asked(self):
        for args in ({'what': 'everything'}, {'packages': ['x']}, {'what': None}):
            with self.assertRaises(ServiceOpError) as caught:
                ats_patches.install(self.a, args)
            self.assertEqual(caught.exception.code, 'validation')


class AlertTests(unittest.TestCase):
    DAY = 86400

    def test_a_message_after_three_days_and_one_when_they_are_in(self):
        entry, watch, now = {}, ats_notify.DEFAULT['watch'], 1_800_000_000
        at = lambda days, n=4: ats_fleet.linux(entry, 'pi', {'linux': {'security': n, 'since': now - days * self.DAY}}, watch, now)
        self.assertEqual(at(1), [])
        self.assertEqual([f[1] for f in at(4)], ['pi: 4 Linux security updates have waited for 4 days. Install them in Settings > This server'])
        self.assertEqual(at(5), [])
        self.assertEqual([f[0] for f in at(0, 0)], ['recovered'])
        self.assertEqual(ats_fleet.linux(entry, 'old', {}, watch, now) + ats_fleet.linux({}, 'pi', {'linux': {'security': 1, 'since': 1}}, dict(watch, linux=False), now), [])
        self.assertIn('linux:security', ats_fleet.present_keys({'linux': {'security': 1}}))


@unittest.skipUnless(os.geteuid() == 0 and all(shutil.which(x) for x in ('apt-get', 'dpkg-deb', 'dpkg-scanpackages')), 'needs root, apt and dpkg-dev')
class RealAptTests(Case):
    """The machine's own apt and dpkg, pointed at a small system and two package sources in a folder of this test. Nothing of the machine is read or changed."""

    def setUp(self):
        super().setUp()
        self.root = os.path.join(self.home, 'root')
        for folder in ('etc/apt/apt.conf.d', 'etc/apt/preferences.d', 'etc/apt/trusted.gpg.d', 'var/lib/apt/lists/partial', 'var/cache/apt/archives/partial', 'var/lib/dpkg/info', 'var/lib/dpkg/updates',
                       'var/lib/dpkg/triggers', 'var/log/apt', 'repo/updates', 'repo/security', 'tmp'):
            os.makedirs(os.path.join(self.root, folder))
        open(os.path.join(self.root, 'var/lib/dpkg/status'), 'w').close()
        conf = os.path.join(self.home, 'apt.conf')
        with open(conf, 'w') as stream:
            stream.write(f'''Dir "{self.root}";
Dir::State::status "{self.root}/var/lib/dpkg/status";
Dir::Etc::main "none";
Dir::Etc::parts "{self.root}/etc/apt/apt.conf.d";
Dir::Bin::dpkg "/usr/bin/dpkg";
Dir::Bin::methods "/usr/lib/apt/methods";
DPkg::Options {{ "--root={self.root}"; "--force-not-root"; }};
APT::Sandbox::User "root";
''')
        for patcher in (mock.patch.dict(os.environ, {'APT_CONFIG': conf, 'DPKG_ROOT': '', 'DPKG_ADMINDIR': f'{self.root}/var/lib/dpkg'}), mock.patch.object(ats_patches, 'RESTART_FILE', os.path.join(self.home, 'reboot')),
                        mock.patch.object(ats_patches, 'restart_needed', lambda *_: None), mock.patch.object(ats_manage_runtime, 'step', lambda a, name, fn: fn())):
            patcher.start()
            self.addCleanup(patcher.stop)
        for name in ('wash', 'iron', 'fold', 'press'):
            self.make(name, '1.0', 'updates')
        self.make('wash', '1.1', 'security')
        self.sources()
        self.apt('update')
        self.apt('-y', 'install', 'wash=1.0', 'iron=1.0', 'fold=1.0', 'press=1.0')

    def make(self, name, version, where, depends='', conffile=None, extra=''):
        folder = os.path.join(self.home, 'build', f'{name}-{version}')
        os.makedirs(os.path.join(folder, 'DEBIAN'))
        os.makedirs(os.path.join(folder, 'etc', name))
        with open(os.path.join(folder, 'DEBIAN', 'control'), 'w') as stream:
            stream.write(f'Package: {name}\nVersion: {version}\nArchitecture: all\nMaintainer: Test <test@example.com>\n{f"Depends: {depends}" + chr(10) if depends else ""}{extra}Description: a test\n')
        with open(os.path.join(folder, 'DEBIAN', 'conffiles'), 'w') as stream:
            stream.write(f'/etc/{name}/settings\n')
        with open(os.path.join(folder, 'etc', name, 'settings'), 'w') as stream:
            stream.write(f'from {version}\n')
        subprocess.run(['dpkg-deb', '--root-owner-group', '-b', folder, os.path.join(self.root, 'repo', where, f'{name}_{version}_all.deb')], check=True, capture_output=True)

    def sources(self):
        repo = os.path.join(self.root, 'repo')
        for where in ('updates', 'security'):
            suite = os.path.join(repo, 'dists', 'noble-' + where)
            os.makedirs(os.path.join(suite, 'main/binary-amd64'), exist_ok=True)
            data = subprocess.run(['dpkg-scanpackages', '-m', where], cwd=repo, capture_output=True, text=True, check=True).stdout.encode()
            with open(os.path.join(suite, 'main/binary-amd64/Packages'), 'wb') as stream:
                stream.write(data)
            with open(os.path.join(suite, 'Release'), 'w') as stream:
                stream.write(f'Origin: Ubuntu\nLabel: Ubuntu\nSuite: noble-{where}\nVersion: 24.04\nCodename: noble\nComponents: main\nArchitectures: amd64\n'
                             f'Date: {time.strftime("%a, %d %b %Y %H:%M:%S UTC", time.gmtime())}\nSHA256:\n {hashlib.sha256(data).hexdigest()} {len(data)} main/binary-amd64/Packages\n')
        with open(os.path.join(self.root, 'etc/apt/sources.list'), 'w') as stream:
            stream.write(''.join(f'deb [trusted=yes arch=amd64] file:{repo} noble-{where} main\n' for where in ('updates', 'security')))

    def apt(self, *args):
        done = subprocess.run(['apt-get', '-q', *args], capture_output=True, text=True, env=dict(os.environ, DEBIAN_FRONTEND='noninteractive', LC_ALL='C'))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def versions(self):
        text = subprocess.run(['dpkg-query', f'--admindir={self.root}/var/lib/dpkg', '-W', '-f', '${Package} ${Version}\n'], capture_output=True, text=True, check=True).stdout
        return dict(line.split() for line in text.splitlines())

    def newer(self):
        self.make('iron', '2.0', 'updates')
        self.make('press', '1.1', 'security')               # its fix, and a newer one in the ordinary updates that contains it
        self.make('press', '2.0', 'updates')
        self.sources()

    def test_only_the_security_updates_are_installed(self):
        self.newer()
        state = ats_patches.look(self.a, refresh=True)
        self.assertIsNone(state['problem'])
        self.assertEqual({p['name']: p['security'] for p in state['packages']}, {'wash': True, 'iron': False, 'press': True})
        self.assertTrue(state['marked'] and state['since'])
        with open(os.path.join(self.root, 'etc/wash/settings'), 'w') as stream:
            stream.write('mine\n')
        done = ats_patches.install(self.a, {})
        self.assertEqual(self.versions(), {'wash': '1.1', 'iron': '1.0', 'fold': '1.0', 'press': '2.0'})
        self.assertEqual(sorted(p['name'] for p in done['installed']), ['press', 'wash'])
        self.assertEqual([p['name'] for p in done['packages']], ['iron'])
        self.assertIsNone(done['since'])
        with open(os.path.join(self.root, 'etc/wash/settings')) as stream:
            self.assertEqual(stream.read(), 'mine\n')                                  # the owner's settings stay
        self.assertEqual(self.audit, [('LINUX_UPDATES', 'SYSTEM', {'what': 'security', 'count': 2})])
        ats_patches.install(self.a, {'what': 'all'})
        self.assertEqual(self.versions()['iron'], '2.0')
        self.assertEqual(ats_patches.install(self.a, {'what': 'all'})['installed'], [])
        self.assertEqual(ats_patches.read(ats_patches._path(self.a))['last']['names'], ['iron'])

    def test_a_held_package_stays_and_is_named(self):
        self.newer()
        subprocess.run(['dpkg', f'--admindir={self.root}/var/lib/dpkg', '--set-selections'], input='wash hold\n', text=True, check=True)
        state = ats_patches.look(self.a, refresh=True)
        self.assertEqual([h['name'] for h in state['held']], ['wash'])
        ats_patches.install(self.a, {'what': 'all'})
        self.assertEqual(self.versions()['wash'], '1.0')

    def test_what_would_remove_a_package_is_left_out_and_named(self):
        self.make('wash', '1.2', 'security', extra='Conflicts: fold\n')
        self.sources()
        self.assertEqual(ats_patches.look(self.a, refresh=True)['left'], ['wash'])
        for what in ('security', 'all'):
            self.assertEqual(ats_patches.install(self.a, {'what': what})['installed'], [])
        self.assertIn('fold', self.versions())
        self.assertEqual(self.versions()['wash'], '1.0')

    def test_a_failed_package_is_said_in_words(self):
        folder = os.path.join(self.home, 'build', 'wash-1.3')
        self.make('wash', '1.3', 'security')
        with open(os.path.join(folder, 'DEBIAN', 'preinst'), 'w') as stream:
            stream.write('#!/bin/false\n')
        os.chmod(os.path.join(folder, 'DEBIAN', 'preinst'), 0o755)
        subprocess.run(['dpkg-deb', '--root-owner-group', '-b', folder, os.path.join(self.root, 'repo/security/wash_1.3_all.deb')], check=True, capture_output=True)
        self.sources()
        with self.assertRaises(ServiceOpError) as caught:
            ats_patches.install(self.a, {})
        self.assertIn('apt could not finish', str(caught.exception))
        self.assertIn('apt could not finish', ats_patches.read(ats_patches._path(self.a))['last']['error'])


if __name__ == '__main__':
    unittest.main()
