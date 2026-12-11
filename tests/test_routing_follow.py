"""The Local follows a Global's update job, so a webhook delivery's record ends with the real outcome, not "dispatched"."""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')      # the host's own gh login must not change what these tests see
import asyncio
import unittest

import ats_cluster
import ats_routing

SERVER = {'name': 'Global A'}


def follow(replies, limit=None):
    calls, queue = [], list(replies)

    async def call(payload):
        calls.append(payload)
        item = queue.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    async def sleep(_):
        pass
    clock = iter(range(0, 10 ** 6, 10)).__next__ if limit is None else limit
    return asyncio.run(ats_routing.follow_remote_job(SERVER, 'a' * 16, call=call, sleep=sleep, clock=clock)), calls


def job(status, **result):
    return {'status': 200, 'body': {'ok': True, 'data': {'status': status, 'result': result or None}}}


class FollowTests(unittest.TestCase):
    def test_a_finished_update_is_recorded_as_updated_with_the_globals_message(self):
        (result, message), calls = follow([job('running'), job('done', ok=True, data={'message': 'Service restarted with new code'})])
        self.assertEqual(result, 'updated')
        self.assertEqual(message, 'On Global A: Service restarted with new code')
        self.assertEqual(calls[0]['path'], '/api/manage/jobs/' + 'a' * 16 + '?since=999999999')     # status only, no log lines

    def test_a_failed_update_on_the_global_is_a_failure_here_with_its_reason(self):
        (result, message), _ = follow([job('failed', ok=False, code='failed', error='git pull failed: not a fast-forward')])
        self.assertEqual((result, message), ('failed', 'On Global A: git pull failed: not a fast-forward'))

    def test_busy_and_skipped_keep_their_meaning(self):
        self.assertEqual(follow([job('failed', ok=False, code='busy', error='Another deployment is running')])[0][0], 'busy')
        self.assertEqual(follow([job('done', ok=True, data={'skipped': True, 'message': 'Auto update is turned off'})])[0][0], 'skipped')

    def test_a_short_network_problem_is_retried_but_a_lasting_one_gives_up_politely(self):
        blip = ats_cluster.TransportError('Timed out', 'timeout')
        self.assertEqual(follow([blip, blip, job('done', ok=True, data={})])[0][0], 'updated')
        (result, message), _ = follow([blip] * 5)
        self.assertEqual(result, 'dispatched')
        self.assertIn('could not be read', message)

    def test_an_answer_that_is_not_a_job_status_is_not_waited_on_for_45_minutes(self):
        # A 400 (for example a refused query) used to look like "still running" forever.
        refused = {'status': 400, 'body': {'ok': False, 'error': 'since must be an integer'}}
        (result, message), calls = follow([refused] * 5)
        self.assertEqual((result, len(calls)), ('dispatched', 5))
        self.assertIn('could not be read', message)

    def test_a_gone_job_or_a_very_long_one_stays_dispatched(self):
        self.assertEqual(follow([{'status': 404, 'body': {'ok': False}}])[0][0], 'dispatched')
        times = iter([0] + [ats_routing.FOLLOW_LIMIT + 1] * 3)
        (result, message), _ = follow([job('running')] * 3, limit=lambda: next(times))
        self.assertEqual(result, 'dispatched')
        self.assertIn('45 minutes', message)


if __name__ == '__main__':
    unittest.main()
