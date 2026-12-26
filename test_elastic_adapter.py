import unittest
import tempfile
import json

from pathlib import Path
from elastic_adapter import to_ecs, export_ndjson


class ElasticTests(unittest.TestCase):

    def setUp(self):
        self.event = {
            "id": "test-001",
            "timestamp": "2026-12-24T15:00:00Z",
            "source": "authentication",
            "category": "failed_login",
            "severity": "high",
            "source_ip": "192.0.2.10",
            "asset": "lab-server",
            "message": "Simulated failed login"
        }

    def test_timestamp(self):
        self.assertEqual(
            to_ecs(self.event)["@timestamp"],
            self.event["timestamp"]
        )

    def test_event_id(self):
        self.assertEqual(
            to_ecs(self.event)["event"]["id"],
            "test-001"
        )

    def test_category(self):
        self.assertEqual(
            to_ecs(self.event)["event"]["category"],
            ["authentication"]
        )

    def test_severity(self):
        self.assertEqual(
            to_ecs(self.event)["event"]["severity"],
            75
        )

    def test_source_ip(self):
        self.assertEqual(
            to_ecs(self.event)["source"]["ip"],
            "192.0.2.10"
        )

    def test_host(self):
        self.assertEqual(
            to_ecs(self.event)["host"]["name"],
            "lab-server"
        )

    def test_failure_outcome(self):
        self.assertEqual(
            to_ecs(self.event)["event"]["outcome"],
            "failure"
        )

    def test_success_outcome(self):
        event = dict(
            self.event,
            category="successful_login"
        )

        self.assertEqual(
            to_ecs(event)["event"]["outcome"],
            "success"
        )

    def test_missing_ip(self):
        event = dict(self.event, source_ip=None)
        self.assertNotIn("source", to_ecs(event))

    def test_export(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "events.ndjson"

            count = export_ndjson(
                [self.event], path
            )

            self.assertEqual(count, 1)

            result = json.loads(path.read_text())

            self.assertEqual(
                result["event"]["id"],
                "test-001"
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
