"""The deploy/update health check needs a working HTTP answer, not just an open port."""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')      # the host's own gh login must not change what these tests see
import http.server
import socket
import threading
import unittest
from unittest import mock

import harness


class Handler(http.server.BaseHTTPRequestHandler):
    statuses = {}

    def do_GET(self):
        self.send_response(self.statuses.get(self.path, 404))
        self.send_header('Content-Length', '0')
        self.end_headers()

    def log_message(self, *args):
        pass


class DeployHealthTests(unittest.TestCase):
    def setUp(self):
        self.env = harness.load_app()
        self.addCleanup(self.env.close)
        self.app = self.env.app
        sleep = mock.patch.object(self.app.time, 'sleep', lambda s: None)
        sleep.start()
        self.addCleanup(sleep.stop)
        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.port = self.server.server_address[1]
        Handler.statuses = {}

    def healthy(self):
        return self.app.health_check_deployment('web', self.port, max_retries=2)

    def test_an_app_that_answers_is_healthy_even_without_a_home_page(self):
        Handler.statuses = {'/': 200}
        self.assertTrue(self.healthy())
        Handler.statuses = {}                                            # 404 at /
        self.assertTrue(self.healthy())

    def test_an_app_that_answers_every_request_with_an_error_is_not_healthy(self):
        Handler.statuses = {'/': 500}
        self.assertFalse(self.healthy())

    def test_an_open_port_that_does_not_speak_http_is_not_healthy(self):
        silent = socket.socket()
        silent.bind(('127.0.0.1', 0))
        silent.listen(4)                                                 # accepts, never answers
        self.addCleanup(silent.close)
        ok, seen = self.app.check_http_health(silent.getsockname()[1], '/', None, timeout=0.3)
        self.assertFalse(ok)
        self.assertIn('no HTTP answer', seen)

    def test_the_services_own_health_check_settings_are_used(self):
        import ats_operations
        ats_operations.init(self.app)
        with ats_operations.connection(self.app) as c:
            c.execute('INSERT INTO ops_config(name,config,next_backup) VALUES (?,?,NULL)',
                      ('web', '{"health_enabled": true, "health_path": "/healthz", "expected_status": 204}'))
        Handler.statuses = {'/': 200, '/healthz': 200}
        self.assertFalse(self.healthy())                                 # / answers, but /healthz must answer 204
        Handler.statuses = {'/healthz': 204}
        self.assertTrue(self.healthy())

    def test_a_port_that_is_closed_is_not_healthy(self):
        self.server.shutdown()
        self.server.server_close()
        self.assertFalse(self.healthy())


if __name__ == '__main__':
    unittest.main()
