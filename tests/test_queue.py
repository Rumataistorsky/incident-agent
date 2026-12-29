import tempfile
import unittest
from pathlib import Path

from incident_agent.queue import DAY, IncidentQueue


class QueueTest(unittest.TestCase):
    def setUp(self):
        self.now = 0.0
        self.firing = {"web-1": {"DiskAlmostFull", "ServiceDown"}, "app-1": {"MemoryHigh"}}
        self.queue = self.make()

    def make(self, **options):
        return IncidentQueue(lambda: self.now, lambda host: self.firing[host], **options)

    def start(self, target="web-1", alert="ServiceDown"):
        self.queue.receive(target, alert)
        self.now += 90
        return self.queue.next_due()

    def test_related_and_repeated_alerts_become_one_incident(self):
        ids = {self.queue.receive("web-1", a).id for a in ("DiskAlmostFull", "ServiceDown", "ServiceDown")}
        self.assertEqual(len(ids), 1)
        self.assertEqual(self.queue.incidents[0].alerts, ["DiskAlmostFull", "ServiceDown"])

    def test_it_waits_for_related_alerts(self):
        self.queue.receive("web-1", "ServiceDown")
        self.now = 89
        self.assertIsNone(self.queue.next_due())
        self.now = 90
        self.assertIsNotNone(self.queue.next_due())

    def test_one_investigation_at_a_time(self):
        first = self.start()
        self.assertIsNone(self.start("app-1", "MemoryHigh"))
        self.queue.finish(first, "fixed")
        self.assertEqual(self.queue.next_due().target, "app-1")

    def test_an_alert_that_went_away_is_not_investigated(self):
        self.firing["web-1"] = set()
        self.assertIsNone(self.start())
        self.assertEqual(self.queue.incidents[0].state, "cleared")

    def test_when_monitoring_is_down_the_incident_still_runs(self):
        del self.firing["web-1"]
        self.assertIsNotNone(self.start())

    def test_a_host_that_keeps_failing_goes_to_a_person(self):
        for _ in range(3):
            self.queue.finish(self.start(), "fixed")
        self.assertIsNone(self.start())
        self.assertEqual(self.queue.incidents[-1].state, "escalated")
        self.now += DAY
        self.assertIsNotNone(self.start())

    def test_earlier_incidents_are_found(self):
        for result in ("first", "second"):
            self.queue.finish(self.start(), result)
        current = self.start()
        self.assertEqual([i.result for i in self.queue.earlier(current)], ["second", "first"])

    def test_names_from_outside_are_checked(self):
        for target, alert in (("web 1", "A"), ("../etc", "A"), ("web-1", "A\nB"), ("", "A")):
            with self.assertRaises(ValueError):
                self.queue.receive(target, alert)

    def test_a_restart_half_way_looks_again(self):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "state.json"
            self.queue = self.make(state_file=file)
            incident = self.start()
            self.queue = self.make(state_file=file)
            self.assertEqual(self.queue.next_due().id, incident.id)


if __name__ == "__main__":
    unittest.main()
