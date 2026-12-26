import unittest
from detection_engine import detect


def event(i, source="authentication",
          category="failed_login",
          ip="192.0.2.10",
          asset="lab-server",
          second=None):

    if second is None:
        second = i

    return {
        "id": str(i),
        "timestamp":
            f"2026-12-24T15:00:{second:02d}+00:00",
        "source": source,
        "category": category,
        "severity": "medium",
        "source_ip": ip,
        "asset": asset,
        "message": "Simulated lab event"
    }


class DetectionTests(unittest.TestCase):

    def test_brute_force(self):
        alerts = detect([event(i) for i in range(5)])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "SENT-001")
        self.assertEqual(alerts[0]["mitre_attack"], "T1110")

    def test_normal_activity(self):
        self.assertEqual(
            detect([event(i) for i in range(4)]), []
        )

    def test_separate_ips(self):
        events = [
            event(i, ip=f"192.0.2.{i+1}")
            for i in range(5)
        ]
        self.assertEqual(detect(events), [])

    def test_separate_assets(self):
        events = [
            event(i, asset=f"server-{i}")
            for i in range(5)
        ]
        self.assertEqual(detect(events), [])

    def test_success_after_failures(self):
        events = [event(i) for i in range(5)]
        events.append(
            event(5, category="successful_login")
        )
        rules = {a["rule_id"] for a in detect(events)}
        self.assertIn("SENT-003", rules)

    def test_network_scan(self):
        alerts = detect([
            event(1, "network_ids", "port_scan")
        ])
        self.assertEqual(
            alerts[0]["mitre_attack"], "T1046"
        )

    def test_endpoint(self):
        alerts = detect([
            event(1, "endpoint", "suspicious_script")
        ])
        self.assertEqual(
            alerts[0]["mitre_attack"], "T1059"
        )

    def test_rfid(self):
        alerts = detect([
            event(i, "rfid", "access_denied")
            for i in range(3)
        ])
        self.assertEqual(
            alerts[0]["rule_id"], "SENT-005"
        )

    def test_empty_input(self):
        self.assertEqual(detect([]), [])

    def test_stable_alert_ids(self):
        events = [event(i) for i in range(5)]
        self.assertEqual(
            detect(events), detect(events)
        )

    def test_expired_window(self):
        events = [event(i) for i in range(4)]
        late = event(4)
        late["timestamp"] = "2026-12-24T15:02:00+00:00"
        events.append(late)
        self.assertEqual(detect(events), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
