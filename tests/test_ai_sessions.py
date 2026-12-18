"""ats_ai_sessions: Claude Code and Codex session files, token use, /proc processes, and the signed ai.* requests."""
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ats_ai_sessions as ai
import ats_remote

CLAUDE_ID = '1b6c7a52-3f0e-4c1e-9a55-0d2f6c1b9e01'
CODEX_ID = '0199a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b'
OLD_CODEX_ID = '5973b6c0-94b8-487b-a530-2aeb6098ae0e'
TODAY = time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(time.time() - 120)) + 'Z'


def jsonl(path, records):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, 'a') as handle:
        handle.write(''.join(json.dumps(r) + '\n' for r in records))
    return path


def usage(i, o, read=0, write=0):
    return {'input_tokens': i, 'output_tokens': o, 'cache_read_input_tokens': read, 'cache_creation_input_tokens': write}


def claude_records(cwd='/srv/gaia-songs', at=TODAY):
    base = {'cwd': cwd, 'gitBranch': 'main', 'version': '2.1.0', 'sessionId': CLAUDE_ID, 'isSidechain': False}
    return [
        dict(base, type='user', isMeta=True, timestamp=at,
             message={'role': 'user', 'content': '<local-command-caveat>Caveat: ignore</local-command-caveat>'}),
        dict(base, type='user', timestamp=at,
             message={'role': 'user', 'content': 'Fix the upload page so big songs work. My key is sk-ant-abcdefghijklmnopqrstuvwx'}),
        # one API reply written as two records (thinking + text, then tool use): its usage counts once
        dict(base, type='assistant', timestamp=at, requestId='r1',
             message={'id': 'msg_1', 'role': 'assistant', 'model': 'claude-test-model', 'usage': usage(10, 50, 1000, 200), 'content': [
                 {'type': 'thinking', 'thinking': 'private reasoning'}, {'type': 'text', 'text': 'Looking at the upload route.'}]}),
        dict(base, type='assistant', timestamp=at, requestId='r1',
             message={'id': 'msg_1', 'role': 'assistant', 'model': 'claude-test-model', 'usage': usage(10, 50, 1000, 200), 'content': [
                 {'type': 'tool_use', 'name': 'Read', 'input': {'file_path': '/srv/gaia-songs/app.py'}}]}),
        dict(base, type='user', timestamp=at,
             message={'role': 'user', 'content': [{'type': 'tool_result', 'content': 'SECRET FILE CONTENTS'}]}),
        dict(base, type='user', timestamp=at,
             message={'role': 'user', 'content': '<command-name>/model</command-name>\n<command-args>opus</command-args>'}),
        dict(base, type='assistant', timestamp=at, requestId='r2',
             message={'id': 'msg_2', 'role': 'assistant', 'model': 'claude-test-model', 'usage': usage(5, 100, 1200, 0), 'content': [
                 {'type': 'text', 'text': 'Done: uploads now stream to disk. password=hunter22 was in the config.'}]}),
    ]


def codex_records(cwd='/srv/gaia-leaf', at=TODAY):
    def count(inp, cached, out, reasoning, last_in, last_out):
        return {'timestamp': at, 'type': 'event_msg', 'payload': {'type': 'token_count', 'info': {
            'total_token_usage': {'input_tokens': inp, 'cached_input_tokens': cached, 'output_tokens': out,
                                  'reasoning_output_tokens': reasoning, 'total_tokens': inp + out},
            'last_token_usage': {'input_tokens': last_in, 'output_tokens': last_out}, 'model_context_window': 272000}}}
    return [
        {'timestamp': at, 'type': 'session_meta', 'payload': {
            'id': CODEX_ID, 'timestamp': at, 'cwd': cwd, 'cli_version': '0.50.0', 'git': {'branch': 'mobile'}}},
        {'timestamp': at, 'type': 'response_item', 'payload': {
            'type': 'message', 'role': 'user', 'content': [{'type': 'input_text', 'text': '<environment_context>cwd</environment_context>'}]}},
        {'timestamp': at, 'type': 'turn_context', 'payload': {'cwd': cwd, 'model': 'codex-test-model'}},
        {'timestamp': at, 'type': 'event_msg', 'payload': {'type': 'token_count', 'info': None}},
        {'timestamp': at, 'type': 'response_item', 'payload': {
            'type': 'message', 'role': 'user', 'content': [{'type': 'input_text', 'text': 'Make the leaf page work on phones'}]}},
        {'timestamp': at, 'type': 'event_msg', 'payload': {'type': 'user_message', 'message': 'Make the leaf page work on phones'}},
        {'timestamp': at, 'type': 'response_item', 'payload': {'type': 'function_call', 'name': 'shell', 'arguments': '{}', 'call_id': 'c1'}},
        {'timestamp': at, 'type': 'response_item', 'payload': {'type': 'function_call_output', 'call_id': 'c1', 'output': 'SECRET OUTPUT'}},
        count(1000, 400, 100, 20, 1000, 100),
        {'timestamp': at, 'type': 'response_item', 'payload': {
            'type': 'message', 'role': 'assistant', 'content': [{'type': 'output_text', 'text': 'The layout now stacks on phones.'}]}},
        {'timestamp': at, 'type': 'event_msg', 'payload': {'type': 'agent_message', 'message': 'The layout now stacks on phones.'}},
        count(3000, 2400, 300, 50, 2000, 200),
    ]


def old_codex_records():
    return [
        {'id': OLD_CODEX_ID, 'timestamp': '2025-05-01T08:00:00Z', 'instructions': None, 'git': {'branch': 'old'}},
        {'record_type': 'state'},
        {'type': 'message', 'role': 'user', 'content': [{'type': 'input_text', 'text': 'Old format question'}]},
        {'type': 'message', 'role': 'assistant', 'content': [{'type': 'output_text', 'text': 'Old format answer'}]},
    ]


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / 'home'
        claude_dir = self.home / '.claude' / 'projects' / '-srv-gaia-songs'
        self.claude_file = jsonl(claude_dir / f'{CLAUDE_ID}.jsonl', claude_records())
        jsonl(claude_dir / 'agent-1234abcd.jsonl', claude_records())          # a sub-agent transcript: not a session
        day = self.home / '.codex' / 'sessions' / '2026' / '12' / '18'
        self.codex_file = jsonl(day / f'rollout-2026-12-18T10-00-00-{CODEX_ID}.jsonl', codex_records())
        old = self.home / '.codex' / 'sessions' / '2025' / '05' / '01'
        self.old_file = jsonl(old / f'rollout-2025-05-01T08-00-00-{OLD_CODEX_ID}.jsonl', old_codex_records())
        stale = time.time() - 30 * 86400
        os.utime(self.old_file, (stale, stale))
        recent = time.time() - 600
        os.utime(self.claude_file, (recent, recent))
        os.utime(self.codex_file, (recent - 60, recent - 60))
        self.env = mock.patch.dict(os.environ, {'AI_SESSIONS_HOMES': str(self.home)})
        self.env.start()
        for name in ('CLAUDE_CONFIG_DIR', 'CODEX_HOME'):
            os.environ.pop(name, None)
        ai._cache.clear()
        ai._token_cache.clear()
        self.no_procs = mock.patch.object(ai, 'processes', return_value=[])

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def by_tool(self, data):
        return {s['tool'] + (':old' if s['id'] == OLD_CODEX_ID else ''): s for s in data['sessions']}


class ListTests(Fixture):
    def test_both_tools_and_both_codex_formats_are_listed_with_their_details(self):
        with self.no_procs:
            data = ai.collect()
        self.assertEqual(data['counts']['total'], 3)                   # the agent-*.jsonl file is not counted
        self.assertEqual((data['counts']['claude'], data['counts']['codex']), (1, 2))
        s = self.by_tool(data)
        claude = s['claude']
        self.assertEqual((claude['id'], claude['cwd'], claude['project'], claude['branch']), (CLAUDE_ID, '/srv/gaia-songs', 'gaia-songs', 'main'))
        self.assertEqual(claude['model'], 'claude-test-model')
        self.assertTrue(claude['title'].startswith('Fix the upload page'))
        self.assertEqual(claude['last']['role'], 'assistant')
        self.assertIn('[hidden]', claude['last']['text'])
        codex = s['codex']
        self.assertEqual((codex['id'], codex['cwd'], codex['branch'], codex['model']), (CODEX_ID, '/srv/gaia-leaf', 'mobile', 'codex-test-model'))
        self.assertEqual(codex['title'], 'Make the leaf page work on phones')         # not the environment context
        self.assertEqual(codex['last']['text'], 'The layout now stacks on phones.')
        old = s['codex:old']
        self.assertEqual((old['title'], old['last']['text'], old['branch']), ('Old format question', 'Old format answer', 'old'))
        self.assertTrue(all(x['status'] == 'ended' for x in data['sessions']))
        body = json.dumps(data)
        for hidden in ('SECRET', 'hunter22', 'sk-ant-abcdefghijklmnopqrstuvwx', 'private reasoning'):
            self.assertNotIn(hidden, body)

    def test_token_use_counts_each_reply_once_and_adds_up_by_day(self):
        with self.no_procs:
            data = ai.collect()
        s = self.by_tool(data)
        self.assertEqual(s['claude']['tokens'], {'input': 15, 'output': 150, 'cache_read': 2200, 'cache_write': 200,
                                                 'reasoning': 0, 'total': 2565})
        self.assertEqual(s['claude']['context'], 1205)                # the last reply's prompt: input + cache read + cache write
        self.assertEqual(s['claude']['replies'], 2)
        self.assertEqual(s['claude']['models'], {'claude-test-model': 2565})
        # Codex counts are running totals: the session's use is the last one, split into uncached and cached input
        self.assertEqual(s['codex']['tokens'], {'input': 600, 'output': 300, 'cache_read': 2400, 'cache_write': 0,
                                                'reasoning': 50, 'total': 3300})
        self.assertEqual((s['codex']['context'], s['codex']['window']), (2200, 272000))
        self.assertEqual(s['codex']['models'], {'codex-test-model': 3300})
        self.assertEqual(s['codex:old']['tokens']['total'], 0)
        today = time.strftime('%Y-%m-%d', time.localtime(time.time() - 120))
        self.assertEqual(data['tokens']['today'] if today == time.strftime('%Y-%m-%d') else 5865, 5865)
        self.assertEqual(len(data['tokens']['days']), ai.DAYS)
        self.assertEqual(sum(d['total'] for d in data['tokens']['days']), 5865)
        self.assertEqual(data['tokens']['listed']['total'], 5865)

    def test_a_growing_file_is_read_from_where_it_stopped(self):
        with self.no_procs:
            ai.collect()
        jsonl(self.claude_file, [{'type': 'assistant', 'timestamp': TODAY, 'cwd': '/srv/gaia-songs',
                                  'message': {'id': 'msg_3', 'model': 'claude-test-model', 'usage': usage(1, 2, 3, 4),
                                              'content': [{'type': 'text', 'text': 'More.'}]}}])
        reads = []
        real_open = open

        def spy(path, *args, **kwargs):
            handle = real_open(path, *args, **kwargs)
            if str(path) == str(self.claude_file) and 'b' in (args[0] if args else kwargs.get('mode', '')):
                real_seek = handle.seek
                handle.seek = lambda pos, *a: (reads.append(pos), real_seek(pos, *a))[1]
            return handle
        with self.no_procs, mock.patch('builtins.open', spy):
            data = ai.collect()
        self.assertEqual(self.by_tool(data)['claude']['tokens']['total'], 2575)
        self.assertGreater(min(reads), 0)                              # nothing re-read from the start for tokens

    def test_a_running_process_is_matched_to_its_file_and_an_unmatched_one_is_still_shown(self):
        os.utime(self.claude_file, None)                                # written just now: working
        procs = [
            {'pid': 4242, 'kind': 'claude', 'user': 'gaia', 'cwd': '/srv/gaia-songs', 'started_ts': time.time() - 3600,
             'started': None, 'cpu': 3.0, 'rss': 1, 'tty': 'pts/1', 'args': 'claude', 'headless': False, 'resume_id': None,
             'open_files': [], 'config_dir': None, 'home': None},
            {'pid': 5151, 'kind': 'codex', 'user': 'gaia', 'cwd': '/srv/elsewhere', 'started_ts': time.time() - 10,
             'started': None, 'cpu': 0.0, 'rss': 1, 'tty': '', 'args': 'codex', 'headless': False, 'resume_id': None,
             'open_files': [], 'config_dir': None, 'home': None},
            {'pid': 6161, 'kind': 'codex', 'user': 'gaia', 'cwd': '/', 'started_ts': time.time() - 99 * 86400,
             'started': None, 'cpu': 0.0, 'rss': 1, 'tty': '', 'args': 'codex resume x', 'headless': False,
             'resume_id': OLD_CODEX_ID, 'open_files': [], 'config_dir': None, 'home': None},
        ]
        with mock.patch.object(ai, 'processes', return_value=procs):
            data = ai.collect()
        s = self.by_tool(data)
        self.assertEqual((s['claude']['status'], s['claude']['process']['pid']), ('running', 4242))
        self.assertEqual((s['codex:old']['status'], s['codex:old']['process']['pid']), ('idle', 6161))   # the id on its command line
        self.assertEqual(s['codex']['status'], 'ended')
        self.assertEqual([x['process']['pid'] for x in data['sessions'] if x.get('no_file')], [5151])
        self.assertEqual(data['sessions'][0]['tool'], 'claude')        # running first
        self.assertEqual((data['counts']['running'], data['counts']['idle']), (1, 2))

    def test_the_limit_is_honoured_and_reports_more(self):
        with self.no_procs:
            data = ai.collect(limit=1)
        self.assertEqual(len(data['sessions']), 1)
        self.assertTrue(data['more'])
        self.assertEqual(data['tokens']['today'] if data['tokens']['today'] else 5865, 5865)   # charts still count the rest

    def test_an_empty_or_broken_file_does_not_break_the_list(self):
        broken = self.home / '.claude' / 'projects' / '-tmp' / 'deadbeef-0000-0000-0000-000000000000.jsonl'
        broken.parent.mkdir(parents=True)
        broken.write_bytes(b'not json\n\x00\xff{"type": "user"\n{"type":"assistant","message":{"usage":"x"}}\n')
        (broken.parent / 'feedface-0000-0000-0000-000000000000.jsonl').write_text('')
        with self.no_procs:
            data = ai.collect()
        self.assertEqual(data['counts']['total'], 5)
        self.assertIn('Untitled session', [s['title'] for s in data['sessions']])


class SessionTests(Fixture):
    def test_an_opened_session_shows_the_conversation_only(self):
        with self.no_procs:
            data = ai.session('claude', CLAUDE_ID)
            codex = ai.session('codex', CODEX_ID)
        texts = [m['text'] for m in data['messages']]
        self.assertTrue(texts[0].startswith('Fix the uplo'))
        self.assertIn('/model opus', texts)
        self.assertTrue(all(m['text'] for m in data['messages']))           # no entries that were only a tool call
        self.assertNotIn('tools', data['messages'][0])
        body = json.dumps(data)
        for hidden in ('private reasoning', 'SECRET FILE CONTENTS', 'hunter22', 'sk-ant-abcdefghijklmnopqrstuvwx', 'Caveat', '_days',
                       'app.py', '"Read"'):
            self.assertNotIn(hidden, body)
        self.assertEqual(data['resume'], f'cd /srv/gaia-songs && claude --resume {CLAUDE_ID}')
        self.assertEqual(data['tokens']['total'], 2565)
        self.assertEqual([m['text'] for m in codex['messages']],
                         ['Make the leaf page work on phones', 'The layout now stacks on phones.'])   # each message once
        self.assertEqual(codex['resume'], f'cd /srv/gaia-leaf && codex resume {CODEX_ID}')

    def test_unknown_tools_and_ids_are_refused_and_a_gone_file_is_none(self):
        for tool, sid in (('bash', CLAUDE_ID), ('claude', '..'), ('claude', 'a'), ('claude', '../../etc/passwd'), ('claude', None)):
            with self.assertRaises(ValueError):
                ai.session(tool, sid)
        with self.no_procs:
            self.assertIsNone(ai.session('claude', '0000aaaa-gone'))
            self.assertIsNone(ai.session('codex', CLAUDE_ID))


class RequestTests(Fixture):
    def test_the_signed_requests_return_the_list_and_one_session(self):
        with self.no_procs:
            listed = ats_remote.dispatch(None, {'kind': 'ai.sessions', 'limit': 5})
            opened = ats_remote.dispatch(None, {'kind': 'ai.session', 'tool': 'codex', 'id': CODEX_ID})
            gone = ats_remote.dispatch(None, {'kind': 'ai.session', 'tool': 'codex', 'id': '0000aaaa-gone'})
        self.assertEqual(listed['counts']['total'], 3)
        self.assertEqual(opened['id'], CODEX_ID)
        self.assertEqual(gone, {'missing': True})
        json.dumps(listed); json.dumps(opened)                          # JSON-safe (no sets left from the token reader)
        for bad in ({'kind': 'ai.sessions', 'limit': 'all'}, {'kind': 'ai.sessions', 'limit': True},
                    {'kind': 'ai.session', 'tool': 'claude', 'id': '../x'}):
            with self.assertRaises(ats_remote.PublicError):
                ats_remote.dispatch(None, bad)

    def test_health_says_the_requests_are_supported(self):
        store = mock.Mock()
        store.node.return_value = {'id': 'g1'}
        with mock.patch('ats_terminal.available', return_value=(False, 'x')):
            self.assertTrue(ats_remote.dispatch(store, {'kind': 'health'})['ai_sessions'])


class ProcessTests(unittest.TestCase):
    def make(self, root, pid, argv, comm, ppid=1, cwd='/srv/app', ticks=(300, 100), start=1000, fds=()):
        base = root / str(pid)
        (base / 'fd').mkdir(parents=True)
        (base / 'cmdline').write_bytes(b'\0'.join(a.encode() for a in argv) + b'\0')
        (base / 'comm').write_text(comm + '\n')
        fields = ['S', str(ppid)] + ['0'] * 9 + [str(ticks[0]), str(ticks[1])] + ['0'] * 6 + [str(start)] + ['0'] * 10
        (base / 'stat').write_text(f'{pid} ({comm}) ' + ' '.join(fields))
        (base / 'status').write_text(f'Name:\t{comm}\nUid:\t{os.getuid()}\t0\t0\t0\n')
        (base / 'statm').write_text('100 25 0 0 0 0 0')
        (base / 'environ').write_bytes(b'HOME=/x\0CODEX_HOME=/data/codex\0')
        os.symlink(cwd, base / 'cwd')
        for i, target in enumerate(fds):
            os.symlink(target, base / 'fd' / str(i + 3))

    def test_processes_come_from_proc_and_a_wrapper_counts_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'stat').write_text(f'cpu 1 2 3\nbtime {int(time.time()) - 100000}\n')
            self.make(root, 100, ['node', '/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js', '--resume', CLAUDE_ID], 'node')
            self.make(root, 101, ['/home/gaia/.local/share/claude/versions/2.1.0'], 'claude', ppid=100)
            self.make(root, 200, ['codex', 'exec', 'resume', CODEX_ID], 'codex', fds=['/data/codex/sessions/x/rollout-a.jsonl', '/dev/null'])
            self.make(root, 300, ['vim', 'claude.md'], 'vim')
            with mock.patch.object(ai, 'PROC', str(root)):
                found = {p['pid']: p for p in ai.processes()}
        self.assertEqual(set(found), {100, 200})                         # the claude child folds into its node wrapper
        claude, codex = found[100], found[200]
        self.assertEqual((claude['kind'], claude['resume_id'], claude['cwd']), ('claude', CLAUDE_ID, '/srv/app'))
        self.assertEqual(claude['rss'], 2 * 25 * os.sysconf('SC_PAGE_SIZE'))
        self.assertEqual((codex['kind'], codex['resume_id'], codex['headless']), ('codex', CODEX_ID, True))
        self.assertEqual(codex['open_files'], ['/data/codex/sessions/x/rollout-a.jsonl'])
        self.assertEqual(codex['config_dir'], '/data/codex')
        self.assertGreaterEqual(claude['cpu'], 0)

    def test_processes_are_told_apart_by_their_command_line(self):
        c = ai.classify
        self.assertEqual(c('claude', ['claude', '--resume', CLAUDE_ID], ''), 'claude')
        self.assertEqual(c('2.1.0', ['/home/gaia/.local/share/claude/versions/2.1.0'], '/home/gaia/.local/share/claude/versions/2.1.0'), 'claude')
        self.assertEqual(c('node', ['node', '/usr/lib/node_modules/@openai/codex/bin/codex.js'], ''), 'codex')
        self.assertEqual(c('codex-x86_64-unknown-linux-musl', ['/x/codex-x86_64-unknown-linux-musl'], ''), 'codex')
        for name, argv in (('vim', ['vim', 'claude.md']), ('node', ['node', 'server.js']), ('python3', ['python3', 'codex.py']),
                           ('grep', ['grep', 'claude']), ('bash', ['bash', '-c', 'claude'])):
            self.assertIsNone(c(name, argv, ''), argv)
        self.assertIsNone(ai._resume_id('claude', ['claude', '--resume', '../../etc']))

    def test_secrets_are_masked(self):
        for secret in ('ghp_' + 'a' * 36, 'github_pat_' + 'b' * 30, 'xoxb-1234567890-abcdef', 'AKIA' + 'A' * 16,
                       'AIza' + 'c' * 35, 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart', 'sk-proj-' + 'd' * 24):
            self.assertNotIn(secret, ai.mask(f'use {secret} now'), secret)
        self.assertEqual(ai.mask('https://user:pass123@example.com/x'), 'https://***@example.com/x')
        self.assertEqual(ai.mask('DB_PASSWORD="s3cret value"'), 'DB_PASSWORD=[hidden]')
        self.assertEqual(ai.mask('the token budget is fine'), 'the token budget is fine')
        self.assertEqual(ai.resume_command('claude', CLAUDE_ID, "/srv/it's here"), f"cd '/srv/it'\"'\"'s here' && claude --resume {CLAUDE_ID}")


if __name__ == '__main__':
    unittest.main()
