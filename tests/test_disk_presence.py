"""Disk presence: every disk /etc/fstab expects is reported with whether it is mounted, and a missing one is alerted once."""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')
from pathlib import Path
import tempfile
import unittest

import ats_doctor
import ats_fleet
import ats_notify
import ats_status

FSTAB = """# /etc/fstab: static file system information.
/dev/disk/by-id/dm-uuid-LVM-abc / ext4 defaults 0 1
/dev/disk/by-uuid/aceb5cea-3a1c /boot ext4 defaults 0 1
UUID=FF3E-7BC3  /boot/efi  vfat  umask=0077  0 1
/swap.img	none	swap	sw	0	0
UUID=1111-2222 /mnt/data ext4 defaults,noatime,nofail 0 2
LABEL=backup /mnt/my\\040backup ext4 nofail 0 2
UUID=3333 /mnt/sometimes ext4 noauto 0 0
/mnt/data/share /srv/share none bind 0 0
//nas/user:secret@share /mnt/nas cifs credentials=/root/.smb 0 0
tmpfs /tmp tmpfs defaults 0 0
UUID=1111-2222 /mnt/data ext4 defaults 0 2
"""
MOUNTS = """/dev/mapper/vg-root / ext4 rw,relatime 0 0
/dev/sdb2 /boot ext4 rw,relatime 0 0
/dev/sdb1 /boot/efi vfat rw,relatime 0 0
/dev/sdc1 /mnt/my\\040backup ext4 rw 0 0
"""


def files(fstab=FSTAB, mounts=MOUNTS):
    folder = Path(tempfile.mkdtemp())
    (folder / 'fstab').write_text(fstab)
    (folder / 'mounts').write_text(mounts)
    return str(folder / 'fstab'), str(folder / 'mounts')


class ExpectedMountsTests(unittest.TestCase):
    def test_disks_are_listed_with_their_presence_and_nothing_else(self):
        found = {m['path']: m for m in ats_status.expected_mounts(*files())}
        self.assertEqual(sorted(found), ['/boot', '/boot/efi', '/mnt/data', '/mnt/my backup', '/mnt/nas'])
        self.assertTrue(found['/boot']['mounted'] and found['/boot/efi']['mounted'] and found['/mnt/my backup']['mounted'])
        self.assertFalse(found['/mnt/data']['mounted'])
        self.assertEqual(found['/mnt/data']['source'], 'UUID=1111-2222')
        self.assertEqual(found['/mnt/my backup']['source'], 'LABEL=backup')

    def test_a_network_share_never_reveals_its_source(self):
        found = {m['path']: m for m in ats_status.expected_mounts(*files())}
        self.assertEqual(found['/mnt/nas']['source'], '')
        self.assertNotIn('secret', repr(found))

    def test_unreadable_files_claim_nothing(self):
        fstab, mounts = files()
        self.assertEqual(ats_status.expected_mounts('/nonexistent/fstab', mounts), [])
        self.assertEqual(ats_status.expected_mounts(fstab, '/nonexistent/mounts'), [])

    def test_collect_reports_mounts_and_the_usage_of_mounted_ones(self):
        metrics = ats_status.collect()['metrics']
        self.assertIsInstance(metrics['mounts'], list)
        for mount in metrics['mounts']:
            self.assertEqual(set(mount), {'path', 'source', 'fstype', 'mounted'})


class MountAlertTests(unittest.TestCase):
    WATCH = ats_notify.validate({})['watch']

    @staticmethod
    def data(*missing, present=('/boot',)):
        return {'metrics': {'mounts': [{'path': p, 'source': 'UUID=1', 'fstype': 'ext4', 'mounted': False} for p in missing] +
                                      [{'path': p, 'source': '', 'fstype': 'ext4', 'mounted': True} for p in present]}}

    def test_a_missing_disk_is_announced_once_and_its_return_once(self):
        entry = {}
        first = ats_fleet.mounts(entry, 'gaia', self.data('/mnt/data'), self.WATCH)
        self.assertEqual([k for k, _ in first], ['warn'])
        self.assertIn('/mnt/data (UUID=1) is not mounted', first[0][1])
        self.assertEqual(ats_fleet.mounts(entry, 'gaia', self.data('/mnt/data'), self.WATCH), [])
        back = ats_fleet.mounts(entry, 'gaia', self.data(present=('/boot', '/mnt/data')), self.WATCH)
        self.assertEqual(back, [('recovered', 'gaia: disk /mnt/data is mounted again')])
        self.assertEqual(ats_fleet.mounts(entry, 'gaia', self.data(present=('/boot', '/mnt/data')), self.WATCH), [])

    def test_a_disk_taken_out_of_fstab_is_forgotten_quietly(self):
        entry = {}
        ats_fleet.mounts(entry, 'gaia', self.data('/mnt/data'), self.WATCH)
        self.assertEqual(ats_fleet.mounts(entry, 'gaia', self.data(), self.WATCH), [])
        self.assertEqual(entry['missing'], [])

    def test_older_servers_and_a_turned_off_watch_say_nothing(self):
        self.assertEqual(ats_fleet.mounts({}, 'old', {'metrics': {'disks': []}}, self.WATCH), [])
        self.assertEqual(ats_fleet.mounts({}, 'old', {'legacy': True}, self.WATCH), [])
        off = ats_notify.validate({'watch': {'mounts': False}})['watch']
        self.assertEqual(ats_fleet.mounts({}, 'gaia', self.data('/mnt/data'), off), [])

    def test_compact_lists_the_missing_disks(self):
        self.assertEqual(ats_fleet.compact(self.data('/mnt/data'), 1)['missing'], ['/mnt/data'])
        self.assertEqual(ats_fleet.compact({}, 1)['missing'], [])

    def test_the_watch_setting_defaults_on_and_must_be_a_boolean(self):
        self.assertTrue(ats_notify.validate({})['watch']['mounts'])
        with self.assertRaises(ValueError):
            ats_notify.validate({'watch': {'mounts': 'yes'}})


class DoctorTests(unittest.TestCase):
    def test_missing_disks_fail_and_present_ones_pass(self):
        report = ats_doctor.Report()
        ats_doctor.mount_line(report, 'This server', [{'path': '/mnt/data', 'source': 'UUID=1', 'mounted': False}, {'path': '/boot', 'source': '', 'mounted': True}])
        ats_doctor.mount_line(report, 'Other', [{'path': '/boot', 'source': '', 'mounted': True}])
        ats_doctor.mount_line(report, 'Empty', [])
        text = repr(report.__dict__)
        self.assertIn('not mounted: /mnt/data (UUID=1)', text)
        self.assertIn('all mounted: /boot', text)
        self.assertNotIn('Empty', text)


if __name__ == '__main__':
    unittest.main()


class NetworkShareTests(unittest.TestCase):
    def test_a_mounted_network_share_is_listed_but_never_measured(self):
        from unittest import mock
        mounts = [{'path': '/mnt/nas', 'source': '', 'fstype': 'nfs4', 'mounted': True},
                  {'path': '/mnt/data', 'source': 'UUID=ab', 'fstype': 'ext4', 'mounted': True}]
        with mock.patch.object(ats_status, 'expected_mounts', return_value=mounts), \
                mock.patch.object(ats_status, 'disks', return_value=[]) as disks:
            data = ats_status.collect()
        self.assertEqual(disks.call_args.args[0], ('/mnt/data',))            # a dead NFS server cannot hang statvfs here
        self.assertEqual([m['path'] for m in data['metrics']['mounts']], ['/mnt/nas', '/mnt/data'])
