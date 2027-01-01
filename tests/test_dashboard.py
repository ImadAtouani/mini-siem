import unittest
from datetime import datetime, timedelta, timezone

from minisiem.dashboard import MAX_BARS, activity, severities, timeline, top_sources
from minisiem.store import StoredAlert

START = datetime(2027, 1, 2, 9, 7, tzinfo=timezone.utc)


def alert(minutes=0, severity="high", source="203.0.113.7", **data):
    first = (START + timedelta(minutes=minutes)).isoformat()
    return StoredAlert(1, severity, "brute_force", source, first, first, [], "", data)


class DashboardTest(unittest.TestCase):
    def test_severities(self):
        self.assertEqual(severities([alert(), alert(severity="critical")]),
                         {"critical": 1, "high": 1, "medium": 0})

    def test_timeline_keeps_quiet_periods(self):
        bars, step = timeline([alert(0), alert(1, "critical"), alert(150)])
        self.assertEqual(step, timedelta(minutes=10))
        self.assertEqual((bars[0].start, bars[0].counts),
                         (START.replace(minute=0), {"critical": 1, "high": 1, "medium": 0}))
        self.assertEqual([bar.total for bar in bars], [2] + [0] * 14 + [1])

    def test_every_span_fits(self):
        self.assertEqual(timeline([]), ([], timedelta(minutes=1)))
        for minutes in (0, 29, 30, 31, 1000, 50_000, 10**6, 4 * 10**8, 4 * 10**9):
            for sign in (1, -1):
                if sign < 0 and minutes > 10**9:
                    continue
                bars, _ = timeline([alert(0), alert(sign * minutes)])
                self.assertLessEqual(len(bars), MAX_BARS, minutes)
                self.assertEqual(sum(bar.total for bar in bars), 2)

    def test_other_time_zone(self):
        odd = StoredAlert(1, "high", "x", "x", "2027-01-02T10:00:00+01:00", "", [], "", {})
        self.assertEqual(timeline([odd])[0][0].start, START.replace(minute=0))

    def test_top_sources(self):
        alerts = [alert(failures=10), alert(severity="critical", requests=5),
                  alert(source="b", incidents=[{"failures": 20}, {"requests": 3}]),
                  *(alert(source=str(i), failures=1) for i in range(9))]
        found = top_sources(alerts)
        self.assertEqual(found[:2], [("b", 23, "high"), ("203.0.113.7", 15, "critical")])
        self.assertEqual(len(found), 5)
        self.assertEqual(activity({}), 0)


if __name__ == "__main__":
    unittest.main()
