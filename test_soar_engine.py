import unittest
import tempfile
import json

from pathlib import Path
from soar_engine import SOAR


class SOARTests(unittest.TestCase):

    def setUp(self):

        self.temp = tempfile.TemporaryDirectory()

        self.soar = SOAR(
            Path(self.temp.name) / "test.db"
        )

        for i in range(5):
            self.soar.hunter.siem.ingest({
                "timestamp":
                    f"2026-12-24T15:00:{i:02d}Z",
                "source": "authentication",
                "category": "failed_login",
                "severity": "medium",
                "source_ip": "192.0.2.10",
                "asset": "lab-server",
                "message": "Simulated SSH failure"
            })

        self.soar.hunter.scan()

        self.alert_id = (
            self.soar.hunter.alerts()[0]["alert_id"]
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_enrichment(self):
        result = self.soar.enrich(self.alert_id)
        self.assertEqual(result["evidence_count"], 5)

    def test_priority(self):
        result = self.soar.enrich(self.alert_id)
        self.assertEqual(result["priority"], "P2")

    def test_mitre_preserved(self):
        result = self.soar.enrich(self.alert_id)
        self.assertEqual(result["mitre_attack"], "T1110")

    def test_ip_classification(self):
        result = self.soar.enrich(self.alert_id)
        self.assertEqual(result["ip_scope"], "non-global")

    def test_asset_context(self):
        result = self.soar.enrich(self.alert_id)
        self.assertEqual(result["recent_asset_events"], 5)

    def test_source_context(self):
        result = self.soar.enrich(self.alert_id)
        self.assertEqual(
            result["recent_asset_sources"],
            ["authentication"]
        )

    def test_playbook(self):
        result = self.soar.playbook(self.alert_id)
        self.assertEqual(len(result["steps"]), 5)

    def test_human_approval(self):
        result = self.soar.playbook(self.alert_id)
        self.assertTrue(
            result["human_approval_required"]
        )

    def test_no_auto_containment(self):
        result = self.soar.playbook(self.alert_id)
        self.assertFalse(
            result["automatic_containment"]
        )

    def test_report(self):
        result = self.soar.report(self.alert_id)
        self.assertEqual(len(result["evidence"]), 5)
        self.assertFalse(result["incident_confirmed"])

    def test_export(self):
        path = Path(self.temp.name) / "report.json"
        self.soar.export_report(self.alert_id, path)

        result = json.loads(path.read_text())

        self.assertEqual(
            result["context"]["alert_id"],
            self.alert_id
        )

    def test_triage(self):
        self.assertEqual(len(self.soar.triage()), 1)

    def test_unknown_alert(self):
        with self.assertRaises(ValueError):
            self.soar.enrich("unknown")


if __name__ == "__main__":
    unittest.main(verbosity=2)
