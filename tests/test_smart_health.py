"""SMART disk health: read from smartctl's JSON, alerted when a disk starts to fail, and never a crash on odd output."""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')
import json
import subprocess
import unittest
from unittest import mock

import ats_doctor
import ats_fleet
import ats_notify
import ats_status


def attrs(**raw):
    ids = {'reallocated': 5, 'reported_uncorrect': 187, 'pending': 197, 'uncorrectable': 198, 'power_on': 9}
    return {'table': [{'id': ids[k], 'name': k, 'raw': {'value': v}} for k, v in raw.items()]}


SSD = {'model_name': 'BF9SSD240S', 'serial_number': 'SSD1', 'rotation_rate': 0, 'smart_status': {'passed': True},
       'temperature': {'current': 35}, 'power_on_time': {'hours': 9000}, 'ata_smart_attributes': attrs(reallocated=0, pending=0)}
HDD = {'model_name': 'ST1000LM048-2E71', 'serial_number': 'WKPLYYHH', 'rotation_rate': 5400, 'smart_status': {'passed': True},
       'temperature': {'current': 41}, 'power_on_time': {'hours': 20000}, 'ata_smart_attributes': attrs(reallocated=0, pending=0, uncorrectable=0),
       'ata_smart_self_test_log': {'standard': {'table': [{'status': {'passed': True, 'string': 'Completed without error'}}]}}}
ASLEEP = {'smartctl': {'messages': [{'string': 'Device is in STANDBY mode, exit(2)', 'severity': 'information'}]}}
SCAN = {'devices': [{'name': '/dev/sda', 'type': 'sat'}, {'name': '/dev/sdb', 'type': 'sat'}, {'name': '/dev/sdc; rm -rf /', 'type': 'sat'}]}


def runner(disks, scan=SCAN, calls=None):
    def run(argv, **kwargs):
        if calls is not None:
            calls.append(argv)
        data = scan if '--scan-open' in argv else disks.get(argv[-1], {})
        return subprocess.CompletedProcess(argv, 0, json.dumps(data) if not isinstance(data, str) else data, '')
    return run


def with_(base, **changes):
    data = json.loads(json.dumps(base))
    data.update(changes)
    return data


class ReadTests(unittest.TestCase):
    def setUp(self):
        ats_status._smart_cache = None
        self.addCleanup(setattr, ats_status, '_smart_cache', None)

    def test_healthy_disks_have_no_problems_and_junk_device_names_are_never_run(self):
        calls = []
        disks = ats_status.smart_health(runner({'/dev/sda': HDD, '/dev/sdb': SSD}, calls=calls))
        self.assertEqual([(d['device'], d['model'], d['rotational'], d['problems']) for d in disks],
                         [('/dev/sda', 'ST1000LM048-2E71', True, []), ('/dev/sdb', 'BF9SSD240S', False, [])])
        self.assertEqual(disks[0]['temperature'], 41)
        self.assertFalse(any('rm -rf' in ' '.join(c) for c in calls))
        self.assertTrue(all('standby' in c for c in calls if '--scan-open' not in c), 'a sleeping disk must never be woken')

    def test_bad_sectors_failing_status_failed_self_test_and_heat_are_problems(self):
        dying = with_(HDD, smart_status={'passed': False}, temperature={'current': 58}, ata_smart_attributes=attrs(reallocated=8, pending=2, uncorrectable=0),
                      ata_smart_self_test_log={'standard': {'table': [{'status': {'passed': False, 'string': 'Completed: read failure'}}]}})
        disk = ats_status.smart_disk('/dev/sda', 'sat', runner({'/dev/sda': dying}))
        self.assertEqual({p['key']: (p['level'], p['value']) for p in disk['problems']},
                         {'failing': ('bad', None), 'reallocated': ('bad', 8), 'pending': ('bad', 2), 'selftest': ('bad', None), 'hot': ('warn', 58)})
        self.assertIn('8 reallocated sectors', [p['text'] for p in disk['problems']])

    def test_an_ssd_is_not_hot_at_a_temperature_that_is_hot_for_a_spinning_disk(self):
        self.assertEqual(ats_status.smart_disk('/dev/sdb', 'sat', runner({'/dev/sdb': with_(SSD, temperature={'current': 58})}))['problems'], [])

    def test_nvme_errors_wear_and_critical_warnings(self):
        nvme = {'model_name': 'NVMe X', 'serial_number': 'N1', 'smart_status': {'passed': True},
                'nvme_smart_health_information_log': {'media_errors': 3, 'percentage_used': 95, 'critical_warning': 1}}
        keys = {p['key'] for p in ats_status.smart_disk('/dev/nvme0', 'nvme', runner({'/dev/nvme0': nvme}))['problems']}
        self.assertEqual(keys, {'media_errors', 'worn', 'critical'})

    def test_a_sleeping_disk_or_a_usb_stick_is_unavailable_not_failing(self):
        asleep = ats_status.smart_disk('/dev/sda', 'sat', runner({'/dev/sda': ASLEEP}))
        self.assertEqual((asleep['available'], asleep['reason'], asleep['problems']), (False, 'asleep', []))
        stick = ats_status.smart_disk('/dev/sdc', 'scsi', runner({'/dev/sdc': {'model_name': 'USB'}}))
        self.assertEqual((stick['available'], stick['reason']), (False, 'no SMART data'))

    def test_garbage_from_smartctl_never_crashes(self):
        for junk in ('not json', '[]', json.dumps({'smart_status': {'passed': True}, 'ata_smart_attributes': {'table': [5, {'id': 5}, {'id': 5, 'raw': {'value': 'x'}}]},
                                                    'temperature': 'hot', 'ata_smart_self_test_log': {'standard': {'table': ['x']}}})):
            ats_status._smart_cache = None
            self.assertIsInstance(ats_status.smart_health(runner({'/dev/sda': junk, '/dev/sdb': SSD})), list)
        def broken(argv, **kwargs):
            raise OSError('gone')
        ats_status._smart_cache = None
        self.assertEqual(ats_status.smart_health(broken), [])

    def test_results_are_cached_so_a_page_refresh_never_runs_smartctl(self):
        calls = []
        ats_status.smart_health(runner({'/dev/sda': HDD}, calls=calls))
        ats_status.smart_health(runner({'/dev/sda': HDD}, calls=calls))
        self.assertEqual(sum('--scan-open' in c for c in calls), 1)

    def test_without_smartmontools_health_is_none(self):
        with mock.patch.object(ats_status, 'smart_available', return_value=False):
            self.assertIsNone(ats_status.smart_health())


class AlertTests(unittest.TestCase):
    WATCH = ats_notify.validate({})['watch']

    @staticmethod
    def status(*disks):
        return {'metrics': {'smart': list(disks)}}

    @staticmethod
    def disk(**counters):
        problems = [{'key': k, 'level': 'bad', 'value': v, 'text': f'{v} {ats_status.WEAR_TEXT[k]}'} for k, v in counters.items()]
        return {'device': '/dev/sda', 'model': 'ST1000LM048', 'serial': 'WKPLYYHH', 'available': True, 'problems': problems}

    def test_first_bad_sectors_then_more_then_nothing_new(self):
        entry = {}
        self.assertEqual(ats_fleet.health(entry, 'gaia', self.status(self.disk()), self.WATCH), [])
        first = ats_fleet.health(entry, 'gaia', self.status(self.disk(reallocated=2)), self.WATCH)
        self.assertEqual(first, [('warn', 'gaia: disk ST1000LM048 (/dev/sda) 2 reallocated sectors: back up what is on it and plan to replace it')])
        self.assertEqual(ats_fleet.health(entry, 'gaia', self.status(self.disk(reallocated=2)), self.WATCH), [])
        worse = ats_fleet.health(entry, 'gaia', self.status(self.disk(reallocated=9)), self.WATCH)
        self.assertEqual(len(worse), 1)
        self.assertIn('getting worse: 9 reallocated sectors (was 2)', worse[0][1])

    def test_a_sleeping_disk_keeps_its_problems_and_a_cleared_one_is_announced(self):
        entry = {}
        ats_fleet.health(entry, 'gaia', self.status(self.disk(pending=1)), self.WATCH)
        asleep = {'device': '/dev/sda', 'serial': 'WKPLYYHH', 'available': False, 'problems': []}
        self.assertEqual(ats_fleet.health(entry, 'gaia', self.status(asleep), self.WATCH), [])
        cleared = ats_fleet.health(entry, 'gaia', self.status(self.disk()), self.WATCH)
        self.assertEqual([k for k, _ in cleared], ['recovered'])

    def test_older_servers_missing_smartmontools_and_the_setting_turned_off_say_nothing(self):
        self.assertEqual(ats_fleet.health({}, 'old', {'metrics': {}}, self.WATCH), [])
        self.assertEqual(ats_fleet.health({}, 'bare', {'metrics': {'smart': None}}, self.WATCH), [])
        off = ats_notify.validate({'watch': {'smart': False}})['watch']
        self.assertEqual(ats_fleet.health({}, 'gaia', self.status(self.disk(reallocated=1)), off), [])
        self.assertEqual(ats_fleet.health({}, 'odd', self.status('x', {'problems': ['y', {'key': 5}]}), self.WATCH), [])

    def test_compact_lists_each_problem(self):
        self.assertEqual(ats_fleet.compact(self.status(self.disk(reallocated=3)), 1)['disk_health'], ['/dev/sda: 3 reallocated sectors'])
        self.assertEqual(ats_fleet.compact({}, 1)['disk_health'], [])


class DoctorTests(unittest.TestCase):
    def test_lines(self):
        report = ats_doctor.Report()
        ats_doctor.smart_line(report, 'A', None)
        ats_doctor.smart_line(report, 'B', [AlertTests.disk(reallocated=4), {'device': '/dev/sdb', 'model': 'SSD', 'temperature': 30, 'available': True, 'problems': []},
                                            {'device': '/dev/sdc', 'available': False, 'reason': 'asleep', 'problems': []}])
        text = repr(report.__dict__)
        self.assertIn('smartmontools is not installed', text)
        self.assertIn('4 reallocated sectors', text)
        self.assertIn('SSD · 30 °C: healthy', text)
        self.assertIn('asleep', text)
        self.assertTrue(report.failed)


if __name__ == '__main__':
    unittest.main()
