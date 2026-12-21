"""Which running process is which conversation, when several run in one folder (the Monitor showed the wrong ones)."""
import json
import os
import tempfile
import time
import unittest
from pathlib import Path

import ats_ai_sessions as ai

NOW = time.time()
A, B, C, OLD = ('e32c6ec1-1308-4f6a-90eb-24a564031b6c', '5d888fe5-ed68-418e-ac91-c5953090fdd4',
                '590fd417-ec51-49b3-9269-2410324d3c0b', '4ccb245e-9ce2-460f-862b-613c26a77ff9')
FOLDER = '/home/gaia/.claude/projects/-home-gaia'


def proc(pid, started_ago, session_id=None, state=None, **extra):
    return dict({'pid': pid, 'kind': 'claude', 'user': 'gaia', 'cwd': '/home/gaia', 'started_ts': NOW - started_ago,
                 'resume_id': None, 'open_files': [], 'session_id': session_id, 'state': state}, **extra)


def conversation(sid, began_ago, written_ago):
    path = f'{FOLDER}/{sid}.jsonl'
    return ({'tool': 'claude', 'path': path, 'mtime': NOW - written_ago},
            path, {'cwd': '/home/gaia', 'started': ai.iso(NOW - began_ago)})


class MatchingTests(unittest.TestCase):
    def run_match(self, procs, convs):
        files = [c[0] for c in convs]
        return ai.match(procs, files, {c[1]: c[2] for c in convs})

    def test_claudes_own_records_decide_even_when_every_process_shares_a_folder(self):
        # today on server1: 23311 (19:54) is A, 27209 (20:08) is B, 90141 (21:19, tmux, nothing typed yet) is C;
        # OLD (BEVHUB) ended at 19:57. Newest-process-takes-newest-file paired 90141 with A and 23311 with OLD.
        convs = [conversation(A, 4 * 3600, 1), conversation(B, 3.7 * 3600, 30), conversation(OLD, 5 * 3600, 3.9 * 3600)]
        procs = [proc(23311, 4 * 3600 + 20, A, 'busy'), proc(27209, 3.7 * 3600 + 20, B, 'shell'), proc(90141, 2.5 * 3600, C, 'idle')]
        self.assertEqual(self.run_match(procs, convs), {23311: convs[0][1], 27209: convs[1][1]})

    def test_a_process_without_a_record_never_takes_an_older_conversation(self):
        convs = [conversation(OLD, 5 * 3600, 60)]                       # began before the process, written to after
        self.assertEqual(self.run_match([proc(1, 3600)], convs), {})

    def test_a_guess_never_takes_a_conversation_another_process_owns(self):
        convs = [conversation(A, 600, 1)]
        procs = [proc(1, 3600), proc(2, 900, A)]                        # 2 owns A by its record (its file appears later too)
        self.assertEqual(self.run_match(procs, convs), {2: convs[0][1]})
        procs = [proc(1, 3600), proc(2, 900, A)]
        self.assertEqual(self.run_match(procs, []), {})

    def test_the_guess_picks_the_conversation_that_began_closest_after_the_process(self):
        convs = [conversation(A, 3000, 5), conversation(B, 600, 1)]
        self.assertEqual(self.run_match([proc(1, 3100)], convs), {1: convs[0][1]})

    def test_open_files_and_resume_ids_still_link_exactly(self):
        convs = [conversation(A, 9 * 86400, 1)]
        self.assertEqual(self.run_match([proc(1, 60, resume_id=A)], convs), {1: convs[0][1]})
        codex = {'tool': 'codex', 'path': '/r/rollout.jsonl', 'mtime': NOW}
        p = dict(proc(2, 60), kind='codex', open_files=['/r/rollout.jsonl'])
        self.assertEqual(ai.match([p], [codex], {'/r/rollout.jsonl': {'cwd': '/', 'started': ai.iso(NOW - 99 * 86400)}}),
                         {2: '/r/rollout.jsonl'})


class RecordTests(unittest.TestCase):
    def test_a_record_counts_only_for_the_same_process_start(self):
        with tempfile.TemporaryDirectory() as home:
            folder = Path(home) / '.claude' / 'sessions'; folder.mkdir(parents=True)
            (folder / '23311.json').write_text(json.dumps({'pid': 23311, 'sessionId': A, 'procStart': '527915', 'status': 'busy'}))
            self.assertEqual(ai._claude_record(23311, 527915, None, home), (A, 'busy'))
            self.assertIsNone(ai._claude_record(23311, 999, None, home))           # the pid was reused by another process
            self.assertIsNone(ai._claude_record(4, 1, None, home))
            self.assertEqual(ai._claude_record(23311, 527915, str(Path(home) / '.claude'), None), (A, 'busy'))   # CLAUDE_CONFIG_DIR
            (folder / '5.json').write_text('{not json'); self.assertIsNone(ai._claude_record(5, 1, None, home))
            (folder / '6.json').write_text(json.dumps({'sessionId': '../x', 'procStart': 1})); self.assertIsNone(ai._claude_record(6, 1, None, home))


if __name__ == '__main__':
    unittest.main()
