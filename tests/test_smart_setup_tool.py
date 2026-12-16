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


class NothingToWatchTests(unittest.TestCase):
    """A Raspberry Pi on a pendrive or SD card (or a VM) has no disk with SMART: it is not told to install smartmontools."""
    def sys_block(self, devices):
        import tempfile
        root = Path(tempfile.mkdtemp()); self.addCleanup(__import__('shutil').rmtree, root)
        (root / 'block').mkdir()
        for name, where in devices.items():
            target = root / 'devices' / where / 'block' / name
            target.mkdir(parents=True)
            (root / 'block' / name).symlink_to(target)
        return str(root / 'block')

    def setUp(self):
        import ats_status
        self.status = ats_status
        ats_status._smart_cache = None
        self.addCleanup(setattr, ats_status, '_smart_cache', None)

    def missing_tool(self, devices):
        from unittest import mock
        with mock.patch.object(self.status, 'smart_available', return_value=False):
            return self.status.smart_health(sys_block=self.sys_block(devices))

    def test_a_pi_on_a_pendrive_or_sd_card_has_nothing_to_watch(self):
        pendrive = {'sda': 'platform/scb/fd500000.pcie/pci0000:00/0000:01:00.0/usb2/2-2/2-2:1.0/host0/target0:0:0/0:0:0:0',
                    'mmcblk0': 'platform/emmc2bus/fe340000.mmc/mmc_host/mmc0/mmc0:0001',
                    'loop0': 'virtual', 'ram0': 'virtual', 'zram0': 'virtual'}
        self.assertEqual(self.missing_tool(pendrive), [])

    def test_a_virtual_machine_has_nothing_to_watch(self):
        self.assertEqual(self.missing_tool({'vda': 'pci0000:00/0000:00:04.0/virtio1', 'dm-0': 'virtual'}), [])

    def test_a_server_with_an_internal_disk_is_still_told_to_install_it(self):
        self.assertIsNone(self.missing_tool({'sda': 'pci0000:00/0000:00:1f.2/ata1/host0/target0:0:0/0:0:0:0',
                                             'sdc': 'pci0000:00/0000:00:1d.0/usb2/2-1/host5/target5:0:0/5:0:0:0'}))
        self.status._smart_cache = None
        self.assertIsNone(self.missing_tool({'nvme0n1': 'platform/axi/1000110000.pcie/pci0000:00/0000:01:00.0/nvme/nvme0',
                                             'sda': 'platform/usb3/3-1/host0/target0:0:0/0:0:0:0'}))

    def test_doctor_says_there_is_nothing_to_watch_instead_of_warning(self):
        report = ats_doctor.Report()
        ats_doctor.smart_line(report, 'This server', [])
        text = repr(vars(report))
        self.assertIn('nothing to watch', text)
        self.assertNotIn('not installed', text)
