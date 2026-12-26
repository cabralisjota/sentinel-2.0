import unittest
import tempfile

from pathlib import Path
from siem_engine import SIEM, SOURCES


class SIEMTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.siem = SIEM(
            Path(self.temp.name) / "test.db"
        )

        self.event = {
            "timestamp": "2026-12-24T15:00:00Z",
            "source": "authentication",
            "category": "failed_login",
            "severity": "medium",
            "source_ip": "192.0.2.10",
            "asset": "lab-server",
            "message": "Simulated failed login"
        }

    def tearDown(self):
        self.temp.cleanup()

    def test_ingestion(self):
        result = self.siem.ingest(self.event)
        self.assertTrue(result["inserted"])
        self.assertEqual(len(self.siem.search()), 1)

    def test_deduplication(self):
        self.siem.ingest(self.event)
        result = self.siem.ingest(self.event)
        self.assertFalse(result["inserted"])
        self.assertEqual(len(self.siem.search()), 1)

    def test_all_sources(self):
        for source in SOURCES:
            event = dict(self.event, source=source)
            self.siem.ingest(event)

        self.assertEqual(
            len(self.siem.search()), 5
        )

    def test_severity_filter(self):
        self.siem.ingest(self.event)
        self.assertEqual(
            len(self.siem.search(severity="medium")), 1
        )
        self.assertEqual(
            len(self.siem.search(severity="critical")), 0
        )

    def test_source_filter(self):
        self.siem.ingest(self.event)
        self.assertEqual(
            len(self.siem.search(source="authentication")), 1
        )

    def test_invalid_source(self):
        event = dict(self.event, source="unknown")
        with self.assertRaises(ValueError):
            self.siem.ingest(event)

    def test_invalid_severity(self):
        event = dict(self.event, severity="unknown")
        with self.assertRaises(ValueError):
            self.siem.ingest(event)

    def test_invalid_ip(self):
        event = dict(self.event, source_ip="invalid")
        with self.assertRaises(ValueError):
            self.siem.ingest(event)

    def test_statistics(self):
        self.siem.ingest(self.event)
        self.assertEqual(
            self.siem.statistics(),
            {"authentication": 1}
        )

    def test_persistence(self):
        self.siem.ingest(self.event)
        reopened = SIEM(self.siem.database)
        self.assertEqual(len(reopened.search()), 1)

    def test_timezone_normalization(self):
        self.siem.ingest(self.event)

        event = dict(
            self.event,
            timestamp="2026-12-24T10:00:00-05:00"
        )

        self.assertFalse(
            self.siem.ingest(event)["inserted"]
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
