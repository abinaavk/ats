"""CPU temperature: read from the CPU's own sensor (never a motherboard one), alerted at a threshold, shown by the doctor."""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')
from pathlib import Path
import tempfile
import unittest

import ats_doctor
import ats_fleet
import ats_notify
import ats_status


def sysfs(hwmon=(), zones=()):
    """hwmon: [(name, {file: value})]; zones: [(type, millidegrees)]. Returns the fake /sys/class root."""
    root = Path(tempfile.mkdtemp())
    for i, (name, files) in enumerate(hwmon):
        folder = root / 'hwmon' / f'hwmon{i}'
        folder.mkdir(parents=True)
        (folder / 'name').write_text(name + '\n')
        for file, value in files.items():
            (folder / file).write_text(f'{value}\n')
    for i, (kind, temp) in enumerate(zones):
        folder = root / 'thermal' / f'thermal_zone{i}'
        folder.mkdir(parents=True)
        (folder / 'type').write_text(kind + '\n')
        (folder / 'temp').write_text(f'{temp}\n')
    return str(root)


INTEL = ('coretemp', {'temp1_input': 37000, 'temp1_label': 'Package id 0', 'temp1_max': 85000, 'temp1_crit': 105000,
                      'temp2_input': 36000, 'temp2_label': 'Core 0', 'temp3_input': 38000, 'temp3_label': 'Core 1'})
ACPI = ('acpitz', {'temp1_input': 27800})


class ReadTests(unittest.TestCase):
    def test_intel_reports_the_package_its_cores_and_its_limits_not_the_motherboard(self):
        reading = ats_status.cpu_temperature(sysfs([ACPI, INTEL], [('acpitz', 27800), ('x86_pkg_temp', 37000)]))
        self.assertEqual(reading, {'celsius': 37.0, 'high': 85.0, 'critical': 105.0, 'sensor': 'coretemp', 'cores': [36.0, 38.0]})

    def test_amd_uses_tctl(self):
        amd = ('k10temp', {'temp1_input': 51250, 'temp1_label': 'Tctl', 'temp3_input': 44000, 'temp3_label': 'Tccd1'})
        self.assertEqual(ats_status.cpu_temperature(sysfs([amd]))['celsius'], 51.2)

    def test_amd_prefers_tdie_over_the_offset_tctl(self):
        ryzen = ('k10temp', {'temp1_input': 87000, 'temp1_label': 'Tctl', 'temp2_input': 60000, 'temp2_label': 'Tdie'})
        self.assertEqual(ats_status.cpu_temperature(sysfs([ryzen]))['celsius'], 60.0)

    def test_more_than_nine_sensors_keep_core_order(self):
        files = {'temp1_input': 50000, 'temp1_label': 'Package id 0'}
        for n in range(12):
            files[f'temp{n + 2}_input'], files[f'temp{n + 2}_label'] = 30000 + n * 1000, f'Core {n}'
        self.assertEqual(ats_status.cpu_temperature(sysfs([('coretemp', files)]))['cores'], [30.0 + n for n in range(12)])

    def test_escaped_and_other_unit_types_count_as_failed_units(self):
        out = 'mnt-my\\x2ddisk.mount loaded failed failed My disk\ndev-sda2.swap loaded failed failed Swap\nbad name.service x\n'
        run = lambda *a, **k: __import__('subprocess').CompletedProcess(a, 0, out, '')
        self.assertEqual(ats_status.failed_units(run), ['mnt-my\\x2ddisk.mount', 'dev-sda2.swap'])

    def test_a_board_with_only_a_cpu_thermal_zone(self):
        self.assertEqual(ats_status.cpu_temperature(sysfs(zones=[('cpu-thermal', 48312)]))['celsius'], 48.3)

    def test_a_motherboard_sensor_alone_is_not_a_cpu_and_junk_is_ignored(self):
        self.assertIsNone(ats_status.cpu_temperature(sysfs([ACPI], [('acpitz', 27800)])))
        self.assertIsNone(ats_status.cpu_temperature(sysfs([('coretemp', {'temp1_input': 'x', 'temp2_input': 999999})])))
        self.assertIsNone(ats_status.cpu_temperature('/nonexistent'))

    def test_collect_carries_the_reading(self):
        metrics = ats_status.collect()['metrics']
        self.assertIn('cpu_temp', metrics)
        if metrics['cpu_temp']:
            self.assertEqual(metrics['temperature_c'], metrics['cpu_temp']['celsius'])


class AlertTests(unittest.TestCase):
    THRESHOLDS = ats_notify.validate({})['thresholds']

    @staticmethod
    def at(celsius):
        return {'metrics': {'cpu_temp': {'celsius': celsius, 'high': 85.0, 'critical': 105.0, 'sensor': 'coretemp', 'cores': []}}}

    def test_hot_once_then_recovered_once_with_hysteresis(self):
        entry = {}
        self.assertEqual(ats_fleet.cpu_heat(entry, 'gaia', self.at(60), self.THRESHOLDS), [])
        hot = ats_fleet.cpu_heat(entry, 'gaia', self.at(88), self.THRESHOLDS)
        self.assertEqual(hot, [('warn', 'gaia: CPU is at 88 °C (alert threshold 85 °C): check its fan, dust and airflow')])
        self.assertEqual(ats_fleet.cpu_heat(entry, 'gaia', self.at(90), self.THRESHOLDS), [])
        self.assertEqual(ats_fleet.cpu_heat(entry, 'gaia', self.at(82), self.THRESHOLDS), [])      # within 5 °C: still hot
        self.assertEqual(ats_fleet.cpu_heat(entry, 'gaia', self.at(70), self.THRESHOLDS), [('recovered', 'gaia: CPU is back down to 70 °C')])

    def test_no_sensor_an_older_ats_and_junk_say_nothing(self):
        for data in ({'metrics': {'cpu_temp': None}}, {'metrics': {}}, {}, None, {'metrics': {'cpu_temp': {'celsius': 'hot'}}}, {'metrics': {'cpu_temp': 'x'}}):
            self.assertEqual(ats_fleet.cpu_heat({}, 'gaia', data, self.THRESHOLDS), [])

    def test_compact_carries_the_figure(self):
        self.assertEqual(ats_fleet.compact(self.at(41.5), 1)['cpu_temp'], 41.5)
        self.assertIsNone(ats_fleet.compact({}, 1)['cpu_temp'])

    def test_the_threshold_defaults_to_85_and_is_bounded(self):
        self.assertEqual(self.THRESHOLDS['cpu_temp'], 85)
        self.assertEqual(ats_notify.validate({'thresholds': {'cpu_temp': 75}})['thresholds']['cpu_temp'], 75)
        for bad in (40, 110, '80', True):
            with self.assertRaisesRegex(ValueError, 'CPU temperature'):
                ats_notify.validate({'thresholds': {'cpu_temp': bad}})


class DoctorTests(unittest.TestCase):
    def test_lines(self):
        report = ats_doctor.Report()
        ats_doctor.cpu_temp_line(report, 'Cool', AlertTests.at(40)['metrics']['cpu_temp'])
        ats_doctor.cpu_temp_line(report, 'Hot', AlertTests.at(90)['metrics']['cpu_temp'])
        ats_doctor.cpu_temp_line(report, 'None', None)
        text = repr(report.__dict__)
        self.assertIn('40 °C (coretemp, critical at 105 °C)', text)
        self.assertIn('check the CPU fan', text)
        self.assertNotIn('None:', text)
        self.assertFalse(report.failed)
        ats_doctor.cpu_temp_line(report, 'Burning', AlertTests.at(102)['metrics']['cpu_temp'])
        self.assertTrue(report.failed)


if __name__ == '__main__':
    unittest.main()
