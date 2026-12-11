"""A service's environment variables reach the app exactly as typed, through systemd and through Docker.

ATS writes them twice: `.ats.env` (systemd EnvironmentFile=, double-quoted) and `.ats.docker.env` (docker --env-file, literal).
The parsers below follow systemd's env-file rules (src/basic/env-file.c: inside double quotes a backslash escapes " \\ ` $, any
other backslash is kept; EnvironmentFile= does no $-expansion or %-specifiers) and docker's (opts/envfile.go: the line is
left-trimmed, '#' starts a comment, the value after the first '=' is literal).
"""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')      # the host's own gh login must not change what these tests see
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ats_api
import ats_manage_runtime as runtime

AWKWARD = {'PLAIN': 'hello', 'SPACES': '  lead and trail  ', 'DQ': 'say "hi"', 'SQ': "it's", 'DOLLAR': 'pa$$word$HOME${X}', 'BACKTICK': 'a`b`c',
           'BACKSLASH': r'C:\path\n\t', 'TRAILING_BS': 'ends\\', 'HASH': '#notacomment', 'EQ': 'a=b=c', 'PCT': '100%d %n',
           'URL': 'postgres://u:p@h:5432/db?x=1&y=2', 'EMPTY': '', 'UNI': 'naïve ✓ 日本', 'JSON': '{"a": [1, 2], "b": "c"}',
           'SEMI': ';semicolon', 'TAB': 'a\tb'}


def systemd_parse(text):
    out = {}
    for line in text.splitlines():
        key, _, rest = line.partition('=')
        assert rest.startswith('"') and rest.endswith('"') and len(rest) >= 2, line
        body, value, i = rest[1:-1], [], 0
        while i < len(body):
            c = body[i]
            if c == '\\':
                n = body[i + 1]
                value.append(n if n in '"\\`$' else '\\' + n)
                i += 2
                continue
            assert c != '"', ('unescaped quote ends the value early', line)
            value.append(c)
            i += 1
        out[key] = ''.join(value)
    return out


def docker_parse(text):
    out = {}
    for line in text.splitlines():
        line = line.lstrip()
        if line and not line.startswith('#'):
            key, _, value = line.partition('=')
            out[key] = value
    return out


class EnvFileTests(unittest.TestCase):
    def test_every_value_reaches_systemd_docker_and_the_monitor_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            a = types.SimpleNamespace(SERVICE_USER=os.getuid(), SERVICE_GROUP=os.getgid(), get_service_path=lambda storage, name: directory)
            service = {'storage_path': '/x', 'name': 'svc'}
            runtime.write_env(a, service, AWKWARD)
            self.assertEqual(systemd_parse(Path(directory, '.ats.env').read_text()), AWKWARD)
            self.assertEqual(docker_parse(Path(directory, '.ats.docker.env').read_text()), AWKWARD)
            self.assertEqual(ats_api.read_env(a, service), AWKWARD)                       # what the Monitor shows and edits
            for name in ('.ats.env', '.ats.docker.env'):
                self.assertEqual(os.stat(Path(directory, name)).st_mode & 0o777, 0o600)  # values are often secrets

    def test_values_that_cannot_be_represented_are_refused_not_mangled(self):
        for bad in ({'K': 'two\nlines'}, {'K': 'cr\r'}, {'K': 'nul\x00'}, {'K': 'x' * 4097}, {'1BAD': 'v'}, {'BAD-NAME': 'v'}, {'K': 5}):
            with self.assertRaises(ValueError, msg=bad):
                runtime.environment(bad)


if __name__ == '__main__':
    unittest.main()
