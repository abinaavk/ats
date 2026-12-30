"""A push that arrives at a bad moment (the service is busy, its server is offline, the port is taken) waits instead of being lost."""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')      # the host's own gh login must not change what these tests see
import asyncio
import json
import logging
from pathlib import Path
import socket
import tempfile
import time
import unittest
from unittest import mock

import test_findings as base
import ats_cluster as cluster
import ats_routing


class ServiceBusyError(RuntimeError):
    pass


class RoutingRetryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        patcher = mock.patch.dict(os.environ, {'ATS_CLUSTER_DB': str(Path(self.tmp.name) / 'registry.db')})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.store = cluster.Store()
        self.store.configure('local', 'Primary', webhook='hooks.example.com')
        self.a = mock.Mock()
        self.a.logger = logging.getLogger('test-push-waiting')
        self.a.redact_repo_url = lambda text: text
        self.a.record_webhook_event.return_value = 7
        self.a.get_service_by_name.return_value = {'repo_url': 'https://git.example.org/me/shop.git', 'branch': 'main', 'auto_update': 1}
        data = json.dumps({'route': {'service': 'shop', 'server_id': 'x', 'repository': 'me/shop', 'branch': 'main'},
                           'payload': {'ref': 'refs/heads/main', 'after': 'a' * 40}, 'delivery': 'd1', 'fingerprint': 'f1'})
        with self.store.db() as db:
            for nonce in ('d1', 'f1'):
                db.execute("INSERT INTO seen(scope, nonce, created, state, result) VALUES('webhook', ?, ?, 'pending', ?)", (nonce, time.time(), data))
        self.slept = []

    def state(self):
        with self.store.db() as db:
            return {r['nonce']: r['state'] for r in db.execute('SELECT nonce,state FROM seen')}

    def run_it(self, server, clock=lambda: 0):
        async def sleep(seconds):
            self.slept.append(seconds)
            self.assertEqual(self.state()['d1'], 'pending')                    # a restart now would pick it up again
        with mock.patch.object(cluster.Store, 'server', lambda *_: server):
            asyncio.run(ats_routing.process(self.a, self.store, 'd1', sleep=sleep, clock=clock))

    def test_a_push_waits_for_the_update_that_is_already_running(self):
        self.a.service_git_update.side_effect = [ServiceBusyError('busy'), ServiceBusyError('busy'), {'updated': True}]
        self.run_it({'local': True, 'name': 'here'})
        self.assertEqual(len(self.slept), 2)
        self.assertEqual(self.state(), {'d1': 'updated', 'f1': 'updated'})
        self.assertEqual(self.a.record_webhook_event.call_count, 1)             # one history line, updated in place
        self.assertEqual(self.a.update_webhook_event.call_args[0][:2], (7, 'updated'))

    def test_a_push_waits_for_a_server_that_is_offline(self):
        with mock.patch.object(ats_routing, 'remote', side_effect=[cluster.TransportError('offline', 'unavailable'), {'status': 200, 'body': {}}]):
            self.run_it({'local': False, 'name': 'pi'})
        self.assertEqual((self.slept, self.state()['d1']), ([ats_routing.OFFLINE_INTERVAL], 'dispatched'))

    def test_waiting_ends_and_other_failures_are_not_repeated(self):
        clock = iter([0, 10, ats_routing.RETRY_LIMIT + 1]).__next__
        self.a.service_git_update.side_effect = ServiceBusyError('busy')
        self.run_it({'local': True, 'name': 'here'}, clock)
        self.assertEqual((len(self.slept), self.state()['d1']), (1, 'busy'))

    def test_a_real_failure_is_reported_at_once(self):
        self.a.service_git_update.side_effect = ValueError('git pull failed')
        self.run_it({'local': True, 'name': 'here'})
        self.assertEqual((self.slept, self.state()['d1']), ([], 'failed'))

    def test_a_clone_url_of_any_git_host_names_its_repository(self):
        for url in ('https://git.example.org/me/shop.git', 'https://u:t@example.org/git/me/shop', 'git@example.org:me/shop.git', 'ssh://git@example.org:2222/me/shop.git',
                    'https://github.com/me/shop', 'git@github.com:me/shop.git'):
            self.assertEqual(cluster.clone_repository(url), 'me/shop', url)
        for url in ('', 'https://example.org/shop', '/srv/shop', None):
            with self.assertRaises(ValueError):
                cluster.clone_repository(url)


class HostTests(base.AppTestCase):
    def test_a_forwarded_push_waits_for_the_running_update(self):
        import ats_manage_runtime as runtime
        self.add_service()
        answers = [self.app.ServiceBusyError('busy'), {'ok': True, 'message': 'done', 'updated': True}]

        def update(*a, **k):
            answer = answers.pop(0)
            if isinstance(answer, Exception):
                raise answer
            return answer
        with mock.patch.object(runtime, 'update', update), mock.patch.object(runtime.time, 'sleep') as sleep:
            self.assertTrue(runtime.run(self.app, 'webhook.deliver', {'name': 'svc', 'delivery': 'd1', 'commit': 'a' * 40})['updated'])
        self.assertEqual(sleep.call_count, 1)
        self.assertEqual(self.app.list_webhook_events('svc', 5)[0]['result'], 'updated')

    def test_the_webhook_listener_waits_for_its_port_and_says_so(self):
        import ats_cluster
        import ats_old_receiver
        import ats_operations
        holder = socket.socket()
        holder.bind(('127.0.0.1', 0))
        holder.listen()
        port = holder.getsockname()[1]
        alerts = lambda: [x for x in ats_operations.get(self.app, {})['alerts'] if x['kind'] == 'webhook' and x['active']]

        async def scenario():
            task = asyncio.create_task(ats_old_receiver.start(self.app, '127.0.0.1', port))
            await asyncio.sleep(0.3)
            self.assertFalse(task.done())
            self.assertIn('not received', alerts()[0]['message'])
            holder.close()
            for _ in range(50):
                await asyncio.sleep(0.05)
                try:
                    (await asyncio.open_connection('127.0.0.1', port))[1].close()
                    break
                except OSError:
                    pass
            else:
                self.fail('the listener never started')
            self.assertEqual(alerts(), [])
            task.cancel()
        with mock.patch.object(ats_cluster.Store, 'node', lambda *_: {'role': 'local'}), mock.patch.object(ats_old_receiver, 'BIND_RETRY', 0.1):
            asyncio.run(scenario())


if __name__ == '__main__':
    unittest.main()
