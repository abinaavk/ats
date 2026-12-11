"""Times ATS writes for people to read carry their UTC offset, so the Monitor shows the real moment in any time zone."""
import os
os.environ.setdefault('ATS_GITHUB_CLI', 'off')      # the host's own gh login must not change what these tests see
import datetime
import json

import test_findings as base


class ZonedTimestampTests(base.AppTestCase):
    def test_audit_entries_carry_the_servers_offset(self):
        before = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
        self.app.audit_log('RESTART', 'web')
        entry = json.loads(open(self.app.AUDIT_FILE).read().splitlines()[-1])
        stamp = datetime.datetime.fromisoformat(entry['timestamp'])
        self.assertIsNotNone(stamp.tzinfo, entry['timestamp'])                 # "2026-12-11T15:58:00+00:00", not a bare local time
        self.assertLessEqual(abs((stamp - before).total_seconds()), 5)          # and it is the real moment


if __name__ == '__main__':
    import unittest
    unittest.main()
