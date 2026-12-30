"""Upgrade/startup setup runs before background tasks; all storage is temporary."""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')      # the host's own gh login must not change what these tests see
import asyncio
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ats_cluster import Store
from ats_server_cli import ensure_startup_configuration as ready


class StartupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.store = Store(self.root / 'cluster.db')
        self.cf = self.root / 'tunnel.yml'
        self.cf.write_text('ingress: []\n')
        self.env = patch.dict(os.environ, {'ATS_CONFIG_FILE': str(self.root / 'config.yml')})
        self.export = patch('ats_server_cli.default_pairing_path', return_value=self.root / 'files' / 'pairing.json')
        self.export.start()
        self.addCleanup(self.export.stop)
        self.env.start()
        self.addCleanup(self.env.stop)

    def launch(self, answers):
        with patch('builtins.input', side_effect=answers):
            return ready(interactive=True, cloudflare_config=str(self.cf), store=self.store)

    def local(self):
        return self.store.configure('local', 'Primary', webhook='hooks.example.com')

    def test_a_new_server_joins_a_monitor_on_first_launch_and_reuses_its_identity(self):
        import ats_agent
        asked = []

        def join(store, origin, code, name=None):
            asked.append((origin, code, name))
            if len(asked) == 1:
                raise ats_agent.AgentError('The Monitor did not accept the code')
            store.configure_outbound(name)
            store.kv_set('monitor', {'url': origin, 'id': 'a' * 32, 'name': 'Monitor'})
            return ats_agent.monitor(store)
        with patch('ats_agent.join', join), patch('ats_server_cli.first_address', return_value=''):
            node = self.launch(['https://m.example.com', 'BAD', '', 'https://m.example.com', 'ABCD', 'web-1'])
        self.assertEqual(asked, [('https://m.example.com', 'BAD', None), ('https://m.example.com', 'ABCD', 'web-1')])
        self.assertEqual((node['role'], node['name'], node['domain']), ('global', 'web-1', None))

    def test_a_server_of_an_earlier_setup_starts_as_before(self):
        node = self.local()
        with patch('builtins.input', side_effect=AssertionError('must not prompt')):
            self.assertEqual(ready(interactive=True, store=self.store), node)
            self.assertEqual(ready(interactive=False, store=self.store), node)

    def test_missing_field_preserves_identity_secret_and_existing_name(self):
        old = self.store.configure('local', 'Existing', webhook='hooks.example.com')
        with self.store.db() as db:
            db.execute('UPDATE node SET webhook=NULL')
        node = self.launch(['new-hooks.example.com'])
        for key in ('id', 'secret', 'name', 'role'):
            self.assertEqual(old[key], node[key])
        self.assertEqual(node['webhook'], 'new-hooks.example.com')

    def test_a_new_server_never_becomes_a_primary_local(self):
        import argparse
        from ats_server_cli import configure
        args = argparse.Namespace(role='local', name='New', api_domain=None, webhook_host='hooks.example.com', cloudflare_config=str(self.cf), confirm_existing_route=False)
        with self.assertRaisesRegex(ValueError, 'Set up a Monitor in Docker'):
            configure(self.store, args, False)
        self.assertIsNone(self.store.node())

    def test_noninteractive_missing_config_never_prompts(self):
        with patch('builtins.input', side_effect=AssertionError('must not prompt')):
            with self.assertRaisesRegex(ValueError, 'ATS_CLUSTER_DB'):
                ready(interactive=False, store=self.store)
        self.assertIsNone(self.store.node())

    def test_cancel_leaves_no_node(self):
        with self.assertRaisesRegex(ValueError, 'cancelled'):
            self.launch([EOFError])
        self.assertIsNone(self.store.node())

    def earlier(self, host='hooks.example.com', confirm=False):
        """"server configure" on a primary Local that was set up with an earlier version."""
        import argparse
        from ats_server_cli import configure
        args = argparse.Namespace(role='local', name='Primary', api_domain=None, webhook_host=host, cloudflare_config=str(self.cf), confirm_existing_route=confirm)
        configure(self.store, args, False)
        return self.store.node()

    def test_existing_route_needs_confirmation_and_never_changes_tunnel(self):
        for config in ('ingress:\n- hostname: hooks.example.com\n  service: http://localhost:9999\n', 'ingress:\n- hostname: "*.example.com"\n  service: http://localhost:9999\n'):
            self.local()
            self.cf.write_text(config)
            with self.assertRaisesRegex(ValueError, 'confirm'):
                self.earlier()
            self.assertEqual(self.earlier(confirm=True)['webhook'], 'hooks.example.com')
            self.assertEqual(self.cf.read_text(), config)

    def test_duplicate_route_rejected_before_save(self):
        self.local()
        self.cf.write_text('ingress:\n- hostname: new.example.com\n- hostname: new.example.com\n')
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            self.earlier('new.example.com', confirm=True)
        self.assertEqual(self.store.node()['webhook'], 'hooks.example.com')

    def paired_the_old_way(self):
        import argparse
        from ats_server_cli import configure
        args = argparse.Namespace(role='global', name='Remote', api_domain='https://remote.example.com', webhook_host=None, cloudflare_config=None, pairing_file=None)
        configure(self.store, args, False)
        return self.store.node()

    def test_global_automatically_exports_without_webhook(self):
        path = self.root / 'files' / 'pairing.json'
        node = self.paired_the_old_way()
        self.assertIsNone(node['webhook'])
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        import json
        self.assertEqual(json.loads(path.read_text()), node)

    def test_owned_public_directory_is_secured_during_global_setup(self):
        directory = self.root / 'files'
        directory.mkdir(mode=0o755)
        node = self.paired_the_old_way()
        self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.store.node(), node)
        self.assertTrue((directory / 'pairing.json').exists())

    def test_corrupt_credentials_are_not_silently_regenerated(self):
        self.store.configure('local', 'Primary', webhook='hooks.example.com')
        with self.store.db() as db:
            db.execute("UPDATE node SET secret='' ")
        with self.assertRaisesRegex(ValueError, 'restore the private'):
            self.launch([])

    def test_startup_checks_precede_menu_and_daemon_workers(self):
        # Harness prevents any real service, database or config access.
        from harness import load_app
        env = load_app()
        self.addCleanup(env.close)
        app = env.app
        with patch('ats_server_cli.ensure_startup_configuration', side_effect=ValueError('incomplete')):
            with patch('asyncio.create_task', side_effect=AssertionError('worker started')):
                for entry in (app.mainmenu, app.run_daemon):
                    with self.assertRaisesRegex(ValueError, 'incomplete'):
                        asyncio.run(entry())

    def test_service_preview_preserves_runtime_paths_and_starts_daemon(self):
        from ats_server_cli import service_unit
        self.store.configure('global','Remote','https://remote.example.com')
        with patch.dict(os.environ, {'ATS_MONITOR_ADAPTER':'/opt/monitor/remote_host.py','ATS_REMOTE_PORT':'9997'}):
            unit=service_unit(self.store)
        self.assertIn(' --daemon', unit)
        self.assertIn('Restart=always', unit)
        self.assertIn('ATS_CLUSTER_DB='+str(self.root / 'cluster.db'), unit)
        self.assertIn('ATS_MONITOR_ADAPTER=/opt/monitor/remote_host.py', unit)
        self.assertIn('ATS_REMOTE_PORT=9997', unit)
        self.assertIn('ATS_CONFIG_FILE='+str(self.root / 'config.yml'), unit)
        self.assertNotIn(self.store.node()['secret'], unit)

    def test_role_specific_menu(self):
        from ats_server_cli import menu
        from contextlib import redirect_stdout
        import io
        for role in ('local','global'):
            store=Store(self.root / (role+'.db'))
            store.configure(role,role,api_domain='https://remote.example.com' if role=='global' else None,
                            webhook='hooks.example.com' if role=='local' else None)
            output=io.StringIO()
            with patch('builtins.input',return_value='0'),redirect_stdout(output):
                menu(store)
            self.assertEqual('Export pairing file' in output.getvalue(), role=='global')
            self.assertEqual('Disconnect Global' in output.getvalue(), role=='local')

    def test_the_daemon_receives_pushes_only_on_a_primary_local(self):
        from harness import load_app
        env = load_app()
        self.addCleanup(env.close)
        import ats_old_receiver
        self.store.configure('global', 'Remote', 'https://remote.example.com')
        with patch('ats_cluster.Store', return_value=self.store), self.assertRaisesRegex(ValueError, 'the Monitor does'):
            asyncio.run(ats_old_receiver.start(env.app))


if __name__ == '__main__':
    unittest.main()
