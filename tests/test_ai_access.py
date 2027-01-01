"""AI access: the rules the owner sets in Monitor, what AI sessions see, approvals, and the socket they talk to."""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')
import asyncio
import json
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path

import ats_cluster as cluster
import ats_ai_access as ai
import ats_manage_runtime as runtime

ROOT = Path(__file__).resolve().parent.parent


class Recorder:
    def __init__(self, result=None):
        self.calls = []
        self.result = result or {'t': 'result', 'ok': True, 'data': {'name': 'shop', 'env': {'KEY': 'v'}, 'webhook': {'secret': 's3'}}}

    async def __call__(self, op, args, emit):
        self.calls.append((op, args))
        await emit({'t': 'log', 'm': f'running {op}'})
        return self.result


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.store = cluster.Store(Path(self.tmp.name) / 'local.sqlite3')
        self.store.configure('local', 'Local', webhook='hooks.example.com')

    def enable(self, **rules):
        ai.save(self.store, {'enabled': True, 'rules': rules, 'never': []})


class RulesTests(Base):
    def test_off_until_the_owner_turns_it_on(self):
        self.assertFalse(ai.load(self.store)['enabled'])
        self.enable()
        self.assertTrue(ai.load(self.store)['enabled'])
        self.assertEqual(ai.load(self.store)['rules']['delete'], 'ask')

    def test_partial_save_keeps_the_rest(self):
        self.enable(delete='off')
        ai.save(self.store, {'rules': {'create': 'ask'}})
        rules = ai.load(self.store)['rules']
        self.assertEqual((rules['create'], rules['delete'], rules['read']), ('ask', 'off', 'allow'))

    def test_bad_settings_refused(self):
        for bad in ({'enabled': 'yes'}, {'rules': {'everything': 'allow'}}, {'rules': {'create': 'maybe'}},
                    {'rules': {'secrets': 'ask'}}, {'rules': []}, []):
            with self.assertRaises(ValueError, msg=bad):
                ai.save(self.store, bad)

    def test_dangerous_operations_are_not_in_any_group(self):
        for op in ('ats.update', 'ai.start', 'ai.send', 'settings.set', 'cloudflare.config.set', 'cloudflare.config.restore',
                   'system.install', 'backups.restore', 'backups.delete', 'operations.set', 'cloudflare.restart'):
            self.assertIsNone(ai.group_of(op), op)
        self.assertEqual(ai.group_of('services.deploy'), 'create')
        self.assertEqual(ai.group_of('services.delete'), 'delete')

    def test_every_group_operation_is_a_real_ats_operation(self):
        source = (ROOT / 'ats_api.py').read_text() + (ROOT / 'ats_manage_runtime.py').read_text() + (ROOT / 'ats_operations.py').read_text() + (ROOT / 'ats_background.py').read_text() + (ROOT / 'ats_previews.py').read_text()
        for group, (_, ops) in ai.GROUPS.items():
            for op in ops:
                if op != 'services.env.set':          # handled by the socket itself (see merged_env)
                    self.assertIn(f"'{op}'", source, op)


class RedactTests(unittest.TestCase):
    def test_env_values_and_secrets_hidden(self):
        data = {'services': [{'name': 'a', 'env': {'K': 'v', 'E': ''}, 'webhook': {'secret': 'x', 'url': 'u'}}]}
        shown = ai.redact(data, False)
        self.assertEqual(shown['services'][0]['env'], {'K': ai.HIDDEN, 'E': ''})
        self.assertEqual(shown['services'][0]['webhook'], {'secret': ai.HIDDEN, 'url': 'u'})
        self.assertEqual(ai.redact(data, True), data)

    def test_preview_never_shows_values(self):
        text = ai.preview('services.env.set', {'name': 'a', 'set': {'RAZORPAY_SECRET': 'rzp_live_abc'}})
        self.assertNotIn('rzp_live_abc', text)
        self.assertIn('RAZORPAY_SECRET', text)
        self.assertNotIn('hunter2', ai.preview('services.deploy', {'name': 'a', 'env': {'P': 'hunter2'}}))

    def test_env_merge(self):
        self.assertEqual(ai.merged_env({'A': '1', 'B': '2'}, {'set': {'B': '3', 'C': '4'}, 'unset': ['A']}), {'B': '3', 'C': '4'})
        with self.assertRaises(ValueError):
            ai.merged_env({}, {'set': {'A': 1}})


class ServerTests(Base):
    def run_one(self, server, request):
        events = []

        async def emit(event):
            events.append(event)

        async def go():
            try:
                events.append(await server.serve_one(json.dumps(request).encode(), emit))
            except ai.Refused as e:
                events.append({'t': 'result', 'ok': False, 'code': e.code, 'error': str(e)})
        asyncio.run(go())
        return events

    def test_off_refuses_everything(self):
        events = self.run_one(ai.Server(self.store, Recorder(), {os.getuid()}), {'op': 'services.list'})
        self.assertEqual(events[-1]['code'], 'off')

    def test_allowed_runs_and_hides_secrets(self):
        self.enable()
        runner = Recorder()
        events = self.run_one(ai.Server(self.store, runner, {os.getuid()}), {'op': 'services.get', 'args': {'name': 'shop'}, 'who': 'claude-code'})
        self.assertEqual(runner.calls, [('services.get', {'name': 'shop'})])
        self.assertEqual(events[0], {'t': 'log', 'm': 'running services.get'})
        self.assertEqual(events[-1]['data']['env'], {'KEY': ai.HIDDEN})
        self.assertEqual(events[-1]['data']['webhook']['secret'], ai.HIDDEN)
        last = ai.history(self.store)[0]
        self.assertEqual((last['op'], last['status'], last['who'], last['service']), ('services.get', 'done', 'AI session "claude-code"', 'shop'))

    def test_secrets_allowed_shows_values(self):
        self.enable(secrets='allow')
        events = self.run_one(ai.Server(self.store, Recorder(), {os.getuid()}), {'op': 'services.get', 'args': {'name': 'shop'}})
        self.assertEqual(events[-1]['data']['env'], {'KEY': 'v'})

    def test_unknown_and_turned_off_operations_refused_and_recorded(self):
        self.enable(delete='off')
        server = ai.Server(self.store, Recorder(), {os.getuid()})
        self.assertEqual(self.run_one(server, {'op': 'ats.update'})[-1]['code'], 'unsupported')
        self.assertEqual(self.run_one(server, {'op': 'services.delete', 'args': {'name': 'shop'}})[-1]['code'], 'denied')
        self.assertEqual([h['status'] for h in ai.history(self.store)], ['refused', 'refused'])

    def test_policy_is_always_readable_when_on(self):
        self.enable(create='ask')
        data = self.run_one(ai.Server(self.store, Recorder(), {os.getuid()}), {'op': 'ai.policy'})[-1]['data']
        self.assertEqual({g['id']: g['rule'] for g in data['groups']}['create'], 'ask')

    def test_ask_waits_for_approval(self):
        self.enable(create='ask')
        runner = Recorder()
        server = ai.Server(self.store, runner, {os.getuid()}, poll=0.02)
        events = []

        async def emit(event):
            events.append(event)
            if event['t'] == 'pending':
                self.assertEqual([p['id'] for p in ai.pending(self.store)], [event['id']])
                self.assertEqual(runner.calls, [])
                ai.decide(self.store, event['id'], True, 'owner')

        async def go():
            events.append(await server.serve_one(json.dumps({'op': 'services.deploy', 'args': {'name': 'shop'}}).encode(), emit))
        asyncio.run(go())
        self.assertTrue(events[-1]['ok'])
        self.assertEqual(runner.calls, [('services.deploy', {'name': 'shop'})])
        self.assertEqual(ai.history(self.store)[0]['status'], 'done')

    def test_ask_denied_or_expired(self):
        self.enable(create='ask')
        runner = Recorder()
        server = ai.Server(self.store, runner, {os.getuid()}, poll=0.02)

        async def deny(event):
            if event['t'] == 'pending':
                ai.decide(self.store, event['id'], False)

        async def go(emit):
            try:
                await server.serve_one(json.dumps({'op': 'services.deploy', 'args': {'name': 'x'}}).encode(), emit)
            except ai.Refused as e:
                return e
        self.assertIn('denied', str(asyncio.run(go(deny))))
        server.ask_timeout = 0.1

        async def ignore(event):
            pass
        self.assertIn('in time', str(asyncio.run(go(ignore))))
        self.assertEqual(runner.calls, [])
        self.assertEqual([h['status'] for h in ai.history(self.store)], ['expired', 'denied'])
        with self.assertRaises(ValueError):
            ai.decide(self.store, ai.history(self.store)[0]['id'], True)     # already decided

    def test_env_set_changes_only_named_variables(self):
        self.enable()
        runner = Recorder({'t': 'result', 'ok': True, 'data': {}})
        server = ai.Server(self.store, runner, {os.getuid()}, read_env=lambda name: {'KEEP': 'secret', 'OLD': '1'})
        self.run_one(server, {'op': 'services.env.set', 'args': {'name': 'shop', 'set': {'NEW': '2'}, 'unset': ['OLD']}})
        self.assertEqual(runner.calls, [('services.config.set', {'name': 'shop', 'env': {'KEEP': 'secret', 'NEW': '2'}})])
        self.assertNotIn('2"', ai.history(self.store)[0]['args'])

    def test_failed_operation_is_recorded(self):
        self.enable()
        runner = Recorder({'t': 'result', 'ok': False, 'code': 'failed', 'error': 'Service start failed'})
        events = self.run_one(ai.Server(self.store, runner, {os.getuid()}), {'op': 'services.redeploy', 'args': {'name': 'shop'}})
        self.assertFalse(events[-1]['ok'])
        self.assertEqual((ai.history(self.store)[0]['status'], ai.history(self.store)[0]['error']), ('failed', 'Service start failed'))


class SocketTests(Base):
    """The real socket and the real ats-ai client, run as this user."""

    def client(self, sock_dir, *args):
        env = dict(os.environ, ATS_AI_SOCKET_DIR=sock_dir)
        return subprocess.run([sys.executable, str(ROOT / 'tools' / 'ats-ai'), *args], env=env, capture_output=True, text=True, timeout=20)

    def serve_while(self, server, work):
        sock_dir = os.path.join(self.tmp.name, 'run')

        async def main():
            unix = await ai.listen(server, os.path.join(sock_dir, ai.SOCKET_NAME))
            async with unix:
                return await asyncio.get_running_loop().run_in_executor(None, work, sock_dir)
        return asyncio.run(main())

    def test_client_round_trip(self):
        self.enable()
        modes = []                                           # looked at while serving: Python 3.13 removes the socket on close

        def work(d):
            modes.append(oct(os.stat(os.path.join(d, ai.SOCKET_NAME)).st_mode & 0o777))
            return self.client(d, 'services.get', '{"name": "shop"}')
        result = self.serve_while(ai.Server(self.store, Recorder(), {os.getuid()}), work)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)['env'], {'KEY': ai.HIDDEN})
        self.assertIn('running services.get', result.stderr)
        self.assertEqual(modes, ['0o660'])

    def test_other_users_are_refused(self):
        self.enable()
        result = self.serve_while(ai.Server(self.store, Recorder(), {os.getuid() + 12345}),
                                  lambda d: self.client(d, 'services.list'))
        self.assertEqual(result.returncode, 2)
        self.assertIn('Only the AI sessions account', result.stderr)

    def test_unreachable_and_refused_exit_codes(self):
        self.assertEqual(self.client(os.path.join(self.tmp.name, 'nowhere'), 'services.list').returncode, 3)
        result = self.serve_while(ai.Server(self.store, Recorder(), {os.getuid()}), lambda d: self.client(d, 'services.list'))
        self.assertEqual(result.returncode, 2)
        self.assertIn('AI access is off', result.stderr)


class StartupEvidenceTests(unittest.TestCase):
    def test_failed_deploy_keeps_the_apps_last_log_lines(self):
        with tempfile.TemporaryDirectory() as d:
            os.mkdir(os.path.join(d, 'logs'))
            Path(d, 'logs', 'error.log').write_text('[INFO] Starting gunicorn\nModuleNotFoundError: No module named \'app\'\n')
            Path(d, 'logs', 'stderr.log').write_text('')
            a = types.SimpleNamespace(redact_repo_url=lambda s: s)
            text = runtime.startup_evidence(a, d)
            self.assertIn("No module named 'app'", text)
            self.assertIn('logs/error.log', text)
            self.assertNotIn('stderr.log', text)
            self.assertEqual(runtime.startup_evidence(a, os.path.join(d, 'missing')), '')


if __name__ == '__main__':
    unittest.main()


class ThroughTheMonitorTests(Base):
    """Once the server has joined a Monitor, requests go through it; the Monitor's handover runs with this server's rules."""
    run_one = ServerTests.run_one

    def test_joined_requests_are_relayed_with_their_target(self):
        self.enable()
        seen, runner = [], Recorder()

        async def relay(op, args, target, who, emit):
            seen.append((op, args, target, who))
            return {'t': 'result', 'ok': True, 'data': {'via': 'monitor'}}
        events = self.run_one(ai.Server(self.store, runner, {os.getuid()}, relay=relay),
                              {'op': 'services.list', 'server': 'web-2', 'who': 'claude-code'})
        self.assertEqual(seen, [('services.list', {}, 'web-2', 'AI session "claude-code"')])
        self.assertEqual(events[-1]['data'], {'via': 'monitor'})
        self.assertEqual(runner.calls, [])                      # nothing ran here

    def test_ai_access_off_here_stops_before_the_monitor(self):
        seen = []

        async def relay(*a):
            seen.append(a)
        events = self.run_one(ai.Server(self.store, Recorder(), {os.getuid()}, relay=relay), {'op': 'services.list'})
        self.assertEqual((events[-1]['code'], seen), ('off', []))

    def test_another_server_needs_a_monitor(self):
        self.enable()

        async def not_joined(*a):
            return None
        for relay in (None, not_joined):
            events = self.run_one(ai.Server(self.store, Recorder(), {os.getuid()}, relay=relay), {'op': 'services.list', 'server': 'web-2'})
            self.assertEqual(events[-1]['code'], 'unsupported')
        events = self.run_one(ai.Server(self.store, Recorder(), {os.getuid()}, relay=not_joined), {'op': 'services.list'})
        self.assertTrue(events[-1]['ok'])                       # not joined: this server, as before

    def test_handover_from_the_monitor_follows_this_servers_rules_and_names_the_source(self):
        self.enable(delete='off')
        runner = Recorder()
        server = ai.Server(self.store, runner, {os.getuid()})
        ok = asyncio.run(server.remote('services.get', {'name': 'shop'}, 'claude-code', 'web-1'))
        self.assertTrue(ok['ok'])
        self.assertEqual(ok['log'], ['running services.get'])
        self.assertEqual(ok['data']['env'], {'KEY': ai.HIDDEN})
        self.assertEqual(ai.history(self.store)[0]['who'], 'claude-code via web-1')
        with self.assertRaises(ai.Refused):
            asyncio.run(server.remote('services.delete', {'name': 'shop'}, 'claude-code', 'web-1'))
        self.assertEqual([c[0] for c in runner.calls], ['services.get'])

    def test_run_remote_without_the_daemon(self):
        ai.REMOTE.clear()
        self.assertEqual(ai.run_remote('services.list', {}, '', 'web-1')['code'], 'unsupported')
