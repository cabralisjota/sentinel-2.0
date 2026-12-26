import unittest
import tempfile

from pathlib import Path
from threat_hunter import ThreatHunter


class ThreatHunterTests(unittest.TestCase):

    def setUp(self):

        self.temp = tempfile.TemporaryDirectory()

        self.hunter = ThreatHunter(
            Path(self.temp.name) / "test.db"
        )

        for i in range(5):

            self.hunter.siem.ingest({
                "timestamp":
                    f"2026-12-24T15:00:{i:02d}Z",
                "source": "authentication",
                "category": "failed_login",
                "severity": "medium",
                "source_ip": "192.0.2.10",
                "asset": "lab-server",
                "message": "Simulated SSH failure"
            })

    def tearDown(self):
        self.temp.cleanup()

    def test_ip_hunt(self):
        self.assertEqual(len(
            self.hunter.hunt(source_ip="192.0.2.10")
        ), 5)

    def test_unknown_ip(self):
        self.assertEqual(
            self.hunter.hunt(source_ip="192.0.2.99"),
            []
        )

    def test_asset_hunt(self):
        self.assertEqual(len(
            self.hunter.hunt(asset="lab-server")
        ), 5)

    def test_keyword_hunt(self):
        self.assertEqual(len(
            self.hunter.hunt(keyword="SSH")
        ), 5)

    def test_severity_hunt(self):
        self.assertEqual(
            self.hunter.hunt(severity="critical"),
            []
        )

    def test_detection_scan(self):
        result = self.hunter.scan()
        self.assertEqual(result["new_alerts"], 1)

    def test_alert_deduplication(self):
        self.hunter.scan()
        result = self.hunter.scan()
        self.assertEqual(result["new_alerts"], 0)

    def test_mitre_hunt(self):
        self.hunter.scan()
        self.assertEqual(len(
            self.hunter.alerts(mitre="T1110")
        ), 1)

    def test_alert_persistence(self):
        self.hunter.scan()
        reopened = ThreatHunter(self.hunter.database)
        self.assertEqual(len(reopened.alerts()), 1)

    def test_timeline(self):
        events = self.hunter.timeline("lab-server")
        times = [e["timestamp"] for e in events]
        self.assertEqual(times, sorted(times))

    def test_evidence(self):
        self.hunter.scan()
        alert = self.hunter.alerts()[0]
        case = self.hunter.investigate(
            alert["alert_id"]
        )
        self.assertEqual(len(case["evidence"]), 5)
        self.assertEqual(case["missing_evidence"], 0)

    def test_unknown_alert(self):
        self.assertIsNone(
            self.hunter.investigate("unknown")
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
