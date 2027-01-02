"""The service list asks systemd once for all services, not once for each (ats_api.states)."""
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ats_api


class States(unittest.TestCase):
    def asked(self, names, refuses=()):
        calls = []

        def command(argv, timeout=20):
            units = argv[2:]
            calls.append(units)
            if len(units) > 1 and set(units) & set(refuses):
                return subprocess.CompletedProcess(argv, 1, '', 'Failed to expand names')
            return subprocess.CompletedProcess(argv, 3, ''.join(('active' if u == 'web' else 'failed' if u == 'bad' else 'inactive') + '\n' for u in units if u not in refuses), '')
        with patch.object(ats_api, 'command', command):
            return ats_api.states(names), calls

    def test_one_question_for_all(self):
        found, calls = self.asked(iter(['web', 'bad', 'off']))
        self.assertEqual((found, len(calls)), ({'web': 'active', 'bad': 'failed', 'off': 'inactive'}, 1))
        self.assertEqual(self.asked([]), ({}, []))

    def test_a_name_it_refuses_does_not_hide_the_others(self):
        found, calls = self.asked(['web', 'odd', 'off'], refuses=['odd'])
        self.assertEqual((found, len(calls)), ({'web': 'active', 'odd': '', 'off': 'inactive'}, 4))

    def test_no_systemd_is_no_error(self):
        with patch.object(ats_api, 'command', side_effect=OSError):
            self.assertEqual(ats_api.states(['web', 'off']), {'web': '', 'off': ''})


if __name__ == '__main__':
    unittest.main()
