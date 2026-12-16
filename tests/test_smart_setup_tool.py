"""tools/smart-setup.sh: the one command `server doctor` points at when a server has no smartmontools."""
import os
import subprocess
import unittest
from pathlib import Path

import ats_doctor

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'tools' / 'smart-setup.sh'


class SmartSetupToolTests(unittest.TestCase):
    def test_the_script_is_valid_bash_executable_and_tied_to_no_one_machine(self):
        self.assertTrue(os.access(SCRIPT, os.X_OK))
        subprocess.run(['bash', '-n', str(SCRIPT)], check=True)
        text = SCRIPT.read_text()
        for local in ('/home/gaia', '/opt/api', 'gaiaserver'):
            self.assertNotIn(local, text)
        self.assertIn('--no-install-recommends', text)       # no mail server pulled in on Debian/Ubuntu
        self.assertIn('-n standby', text)                     # never wakes a sleeping disk

    @unittest.skipIf(os.geteuid() == 0, 'checks the refusal of a non-root run')
    def test_it_refuses_to_run_without_root_and_rejects_unknown_options(self):
        run = subprocess.run(['bash', str(SCRIPT), '--check'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 1)
        self.assertIn('sudo', run.stdout)
        self.assertEqual(subprocess.run(['bash', str(SCRIPT), '--bogus'], capture_output=True).returncode, 2)

    def test_doctor_points_a_server_without_smartmontools_at_the_script(self):
        report = ats_doctor.Report() if hasattr(ats_doctor, 'Report') else None
        if report is None:
            self.skipTest('no Report class')
        ats_doctor.smart_line(report, 'This server', None)
        text = repr(vars(report))
        self.assertIn(str(SCRIPT), text)


if __name__ == '__main__':
    unittest.main()
