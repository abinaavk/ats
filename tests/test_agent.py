import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')
os.environ['ATS_AGENT_ALLOW_HTTP'] = '1'
import hashlib
import hmac
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import secrets
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import ats_agent
import ats_cluster as c
import ats_server_cli as cli

MONITOR_ID = 'a' * 32


class FakeMonitor:
    """Just enough of the Monitor's /agent/v1 endpoints to drive a real agent: it checks the poll signature the same way
    the Monitor does and signs what it queues with the server's key."""

    def __init__(self):
        self.servers, self.queue, self.results, self.codes = {}, [], [], {'GOOD-CODE-1234'}
        self.monitor_id = MONITOR_ID
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def reply(self, code, value):
                data = json.dumps(value).encode()
                self.send_response(code)
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                body = self.rfile.read(int(self.headers['Content-Length']))
                if self.path == ats_agent.JOIN_PATH:
                    data = json.loads(body)
                    if not data.get('code'):
                        saved = fake.servers.get(self.headers.get('X-ATS-Server', ''))
                        message = c.canonical('POST', ats_agent.JOIN_PATH, body, data['id'], self.headers.get('X-ATS-Time', ''), self.headers.get('X-ATS-Nonce', ''))
                        if not saved or not hmac.compare_digest(hmac.new(saved['secret'].encode(), message, hashlib.sha256).hexdigest(), self.headers.get('X-ATS-Signature', '')):
                            return self.reply(403, {'ok': False})
                        return self.reply(200, {'ok': True, 'monitor': {'id': fake.monitor_id, 'name': 'Test Monitor'}})
                    if data.get('code') not in fake.codes:
                        return self.reply(403, {'ok': False})
                    fake.codes.discard(data['code'])
                    fake.servers[data['id']] = data
                    return self.reply(200, {'ok': True, 'monitor': {'id': fake.monitor_id, 'name': 'Test Monitor'}})
                if self.path != ats_agent.POLL_PATH:
                    return self.reply(404, {})
                sid = self.headers['X-ATS-Server']
                saved = fake.servers.get(sid)
                if not saved:
                    return self.reply(401, {'ok': False})
                message = c.canonical('POST', ats_agent.POLL_PATH, body, sid, self.headers['X-ATS-Time'], self.headers['X-ATS-Nonce'])
                if not hmac.compare_digest(hmac.new(saved['secret'].encode(), message, hashlib.sha256).hexdigest(), self.headers['X-ATS-Signature']):
                    return self.reply(401, {'ok': False})
                if self.headers.get('X-ATS-Monitor') != fake.monitor_id:
                    return self.reply(409, {'ok': False})
                fake.results.extend(json.loads(body)['results'])
                out, fake.queue = fake.queue, []
                return self.reply(200, {'ok': True, 'monitor_id': fake.monitor_id, 'requests': out})

        self.http = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.url = f'http://127.0.0.1:{self.http.server_address[1]}'

    def send(self, sid, payload, secret=None):
        body = json.dumps(payload).encode()
        rid = secrets.token_hex(16)
        self.queue.append({'id': rid, 'body': body.decode(), 'headers': c.signed_headers(secret or self.servers[sid]['secret'], sid, body)})
        return rid


class AgentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.store = c.Store(Path(self.temp.name) / 'cluster.db')
        self.monitor = FakeMonitor(); self.addCleanup(self.monitor.http.shutdown)

    def joined(self):
        return ats_agent.join(self.store, self.monitor.url, 'GOOD-CODE-1234', name='build')

    def test_join_creates_an_outbound_global_and_remembers_which_monitor(self):
        saved = self.joined()
        node = self.store.node()
        self.assertEqual((node['role'], node['name'], node['domain']), ('global', 'build', None))
        self.assertEqual(saved['id'], MONITOR_ID)
        self.assertEqual(ats_agent.monitor(self.store)['name'], 'Test Monitor')
        self.assertEqual(self.monitor.servers[node['id']]['secret'], node['secret'])
        self.assertEqual(cli.configuration_issues(node, outbound=True), [])
        self.assertTrue(cli.configuration_issues(node))            # without a Monitor it would need an API address

    def test_a_question_for_a_move_ends_at_once_on_a_server_that_never_joined(self):
        # Waiting for a connection that is not there kept such a move at "Preparing" for half an hour, with nothing to press.
        with self.assertRaisesRegex(ats_agent.Refused, 'server join --monitor'):
            ats_agent.move_request(self.store, 'a' * 16, 'state', {})

    def test_a_code_works_once(self):
        self.joined()
        with self.assertRaisesRegex(ats_agent.AgentError, 'did not accept the code'):
            ats_agent.join(self.store, self.monitor.url, 'GOOD-CODE-1234')

    def test_requests_from_the_monitor_run_through_the_signed_dispatch_and_reply(self):
        self.joined()
        sid = self.store.node()['id']
        seen = []
        agent = ats_agent.Agent(self.store, dispatch=lambda store, data, auth: seen.append(data) or {'pong': data['n']})
        rid = self.monitor.send(sid, {'kind': 'ping', 'n': 7})
        agent.spawn(agent._poll([], False))
        deadline = time.time() + 5
        while not self.monitor.results and time.time() < deadline:
            time.sleep(0.02)
        self.assertEqual(seen, [{'kind': 'ping', 'n': 7}])
        self.assertEqual(self.monitor.results[0]['id'], rid)
        self.assertEqual(self.monitor.results[0]['status'], 200)
        self.assertEqual(self.monitor.results[0]['reply'], {'ok': True, 'server_id': sid, 'data': {'pong': 7}})

    def test_the_answer_to_a_request_that_changes_the_key_reaches_a_monitor_that_still_has_the_old_one(self):
        # "Rotate key" and "Revoke" from a server's card: the answer used to be signed with the new key, which the Monitor learns only from
        # that answer. It was refused, and the server was cut off until someone joined it again by hand.
        self.joined()
        sid, old = self.store.node()['id'], self.store.node()['secret']
        agent = ats_agent.Agent(self.store)
        for kind in ('rotate', 'revoke'):
            self.monitor.results.clear()
            rid = self.monitor.send(sid, {'kind': kind})
            agent.spawn(agent._poll([], False))
            deadline = time.time() + 5
            while not self.monitor.results and time.time() < deadline:
                time.sleep(0.02)
            self.assertEqual([(r['id'], r['status']) for r in self.monitor.results], [(rid, 200)], kind)
            if kind == 'rotate':
                fresh = self.monitor.results[0]['reply']['data']['secret']
                self.assertTrue(fresh == self.store.node()['secret'] != old)
                self.assertEqual(agent._poll([], False), [])                       # the Monitor has not saved it yet: still in touch
                self.monitor.servers[sid]['secret'] = fresh
                self.assertEqual(agent._poll([], False), [])
        with self.assertRaisesRegex(ats_agent.AgentError, 'rejected this server'):  # revoked: the old key is gone for good
            agent._poll([], False)

    def test_a_request_signed_with_another_key_or_replayed_is_refused_without_running(self):
        self.joined()
        sid = self.store.node()['id']
        ran = []
        agent = ats_agent.Agent(self.store, dispatch=lambda *a: ran.append(a) or {})
        body = json.dumps({'kind': 'ping'}).encode()
        forged = {'id': 'b' * 32, 'body': body.decode(), 'headers': c.signed_headers(secrets.token_hex(32), sid, body)}
        self.assertEqual(agent.handle(forged)['status'], 401)
        good = {'id': 'c' * 32, 'body': body.decode(), 'headers': c.signed_headers(self.store.node()['secret'], sid, body)}
        self.assertEqual(agent.handle(good)['status'], 200)
        self.assertEqual(agent.handle(good)['status'], 401)          # same nonce again
        self.assertEqual(len(ran), 1)

    def test_a_different_monitor_at_the_address_is_refused(self):
        self.joined()
        self.monitor.monitor_id = 'b' * 32
        with self.assertRaisesRegex(ats_agent.AgentError, 'different Monitor'):
            ats_agent.Agent(self.store)._poll([], False)

    def test_a_removed_server_is_told_its_key_was_rejected(self):
        self.joined()
        self.monitor.servers.clear()
        with self.assertRaisesRegex(ats_agent.AgentError, 'rejected this server'):
            ats_agent.Agent(self.store)._poll([], False)

    def test_plain_http_is_refused_unless_loopback_testing_is_allowed(self):
        with patch.dict(os.environ, {'ATS_AGENT_ALLOW_HTTP': '0'}):
            with self.assertRaises(ats_agent.AgentError):
                ats_agent.monitor_origin(self.monitor.url)
        with self.assertRaises(ats_agent.AgentError):
            ats_agent.monitor_origin('http://monitor.example.com')
        self.assertEqual(ats_agent.monitor_origin('https://Monitor.Example.com/'), 'https://monitor.example.com')

    def test_the_local_converts_to_a_global_with_the_same_identity_and_keeps_its_registry(self):
        local = self.store.configure('local', 'Primary', webhook='hooks.example.com')
        with self.assertRaisesRegex(ats_agent.AgentError, 'still a primary Local'):
            self.joined()
        converted = self.store.convert_to_global()
        self.assertEqual((converted['id'], converted['role'], converted['webhook']), (local['id'], 'global', None))
        self.assertNotEqual(converted['secret'], local['secret'])
        self.assertEqual(len(self.store.servers()), 1)                # kept for the Monitor's migrate command
        self.assertEqual(self.store.kv_get('converted_from_local')['webhook'], 'hooks.example.com')
        with self.assertRaisesRegex(ValueError, 'already a Global'):
            self.store.convert_to_global()
        self.joined()
        self.assertEqual(self.store.node()['id'], local['id'])

    def test_a_known_global_switches_to_the_outbound_connection_without_a_code_and_without_sending_its_key(self):
        node = self.store.configure('global', 'old-global', 'https://old.example.com')
        with self.assertRaisesRegex(ats_agent.AgentError, 'does not know this server'):
            ats_agent.join(self.store, self.monitor.url)
        self.monitor.servers[node['id']] = {'id': node['id'], 'secret': node['secret']}     # as the Monitor's migrate leaves it
        self.assertEqual(ats_agent.join(self.store, self.monitor.url)['id'], MONITOR_ID)
        self.assertEqual(self.store.node()['domain'], 'https://old.example.com')            # the inbound address stays as a fallback

    def test_a_new_server_cannot_join_without_a_code(self):
        with self.assertRaisesRegex(ats_agent.AgentError, 'without a code'):
            ats_agent.join(self.store, self.monitor.url)
        self.assertIsNone(self.store.node())

    def test_health_names_the_monitor(self):
        import ats_remote
        self.joined()
        health = ats_remote.dispatch(self.store, {'kind': 'health'})
        self.assertEqual(health['monitor'], {'id': MONITOR_ID, 'name': 'Test Monitor'})
        self.assertEqual(health['agent_protocol'], ats_agent.PROTOCOL)


if __name__ == '__main__':
    unittest.main()
