import sqlite3
import hashlib
import json
import ipaddress

from pathlib import Path
from datetime import datetime, timezone
from contextlib import closing

SOURCES = {
    "authentication",
    "network_ids",
    "http",
    "endpoint",
    "rfid"
}

SEVERITIES = {
    "info", "low", "medium", "high", "critical"
}


class SIEM:

    def __init__(self, database):
        self.database = Path(database)
        self.database.parent.mkdir(
            parents=True, exist_ok=True
        )

        with closing(sqlite3.connect(self.database)) as db:
            with db:
                db.execute("""
                    CREATE TABLE IF NOT EXISTS events (
                        id TEXT PRIMARY KEY,
                        timestamp TEXT NOT NULL,
                        source TEXT NOT NULL,
                        category TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        source_ip TEXT,
                        asset TEXT NOT NULL,
                        message TEXT NOT NULL
                    )
                """)

                db.execute("""
                    CREATE INDEX IF NOT EXISTS idx_events
                    ON events(source, timestamp)
                """)

    def ingest(self, event):

        source = event["source"]
        severity = event.get("severity", "info")

        if source not in SOURCES:
            raise ValueError("Invalid event source")

        if severity not in SEVERITIES:
            raise ValueError("Invalid severity")

        timestamp = datetime.fromisoformat(
            event["timestamp"].replace("Z", "+00:00")
        )

        if timestamp.tzinfo is None:
            raise ValueError("Timezone required")

        source_ip = event.get("source_ip")

        if source_ip:
            source_ip = str(
                ipaddress.ip_address(source_ip)
            )

        normalized = {
            "timestamp": timestamp.astimezone(
                timezone.utc
            ).isoformat(timespec="microseconds"),
            "source": source,
            "category": event["category"],
            "severity": severity,
            "source_ip": source_ip,
            "asset": event["asset"],
            "message": event["message"]
        }

        fingerprint = hashlib.sha256(
            json.dumps(
                normalized, sort_keys=True
            ).encode()
        ).hexdigest()

        with closing(sqlite3.connect(self.database)) as db:
            with db:
                cursor = db.execute("""
                    INSERT OR IGNORE INTO events
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    fingerprint,
                    normalized["timestamp"],
                    normalized["source"],
                    normalized["category"],
                    normalized["severity"],
                    normalized["source_ip"],
                    normalized["asset"],
                    normalized["message"]
                ))

                inserted = cursor.rowcount == 1

        return {
            "id": fingerprint,
            "inserted": inserted
        }

    def search(self, source=None, severity=None):

        query = "SELECT * FROM events WHERE 1=1"
        params = []

        if source:
            query += " AND source = ?"
            params.append(source)

        if severity:
            query += " AND severity = ?"
            params.append(severity)

        query += " ORDER BY timestamp DESC LIMIT 1000"

        with closing(sqlite3.connect(self.database)) as db:
            db.row_factory = sqlite3.Row

            return [
                dict(row)
                for row in db.execute(query, params)
            ]

    def statistics(self):

        with closing(sqlite3.connect(self.database)) as db:
            return dict(db.execute("""
                SELECT source, COUNT(*)
                FROM events
                GROUP BY source
            """))
