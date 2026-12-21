import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import ats_ai_sessions
import ats_update


class CheckWritesNothingTests(unittest.TestCase):
    def test_check_passes_when_pycache_is_not_writable(self):
        # server2: the root daemon owned /home/abi/ats/__pycache__, the check ran as abi, py_compile could not write there.
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / 'app.py').write_text('x = 1\n')
            cache = Path(root) / '__pycache__'; cache.mkdir(); cache.chmod(0o500)
            try:
                ats_update.check_code('companion', root)
                self.assertEqual(list(cache.iterdir()), [])
            finally:
                cache.chmod(0o700)

    def test_check_still_catches_broken_code(self):
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / 'app.py').write_text('def broken(:\n')
            with self.assertRaises(ats_update.UpdateError):
                ats_update.check_code('companion', root)


class LaunchStateTests(unittest.TestCase):
    def test_collect_uses_the_launch_state_it_is_given(self):
        given = ({'available': True, 'tools': {}}, [])
        with patch.object(ats_ai_sessions, '_launch_state', side_effect=AssertionError('must not run tmux here')), \
                patch.object(ats_ai_sessions, 'processes', return_value=[]), patch.object(ats_ai_sessions, 'session_files', return_value=[]):
            data = ats_ai_sessions.collect(5, launch=given)
        self.assertTrue(data['launch']['available'])


if __name__ == '__main__':
    unittest.main()
