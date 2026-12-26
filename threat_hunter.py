import sqlite3
import json

from contextlib import closing
from detection_engine import detect
from siem_engine import SIEM


class ThreatHunter:

    def __init__(self, database):

        self.siem = SIEM(database)
        self.database = self.siem.database

        with closing(sqlite3.connect(self.database)) as db:
            with db:
                db.execute("""
                    CREATE TABLE IF NOT EXISTS alerts (
                        alert_id TEXT PRIMARY KEY,
                        rule_id TEXT NOT NULL,
                        title TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        mitre_attack TEXT,
                        timestamp TEXT NOT NULL,
                        source_ip TEXT,
                        asset TEXT NOT NULL,
                        evidence TEXT NOT NULL,
                        status TEXT NOT NULL
                    )
                """)

    def hunt(self, source_ip=None, asset=None,
             severity=None, source=None,
             category=None, keyword=None,
             limit=1000):

        query = "SELECT * FROM events WHERE 1=1"
        params = []

        filters = {
            "source_ip": source_ip,
            "asset": asset,
            "severity": severity,
            "source": source,
            "category": category
        }

        for column, value in filters.items():
            if value is not None:
                query += f" AND {column} = ?"
                params.append(value)

        if keyword:
            query += " AND instr(lower(message), lower(?)) > 0"
            params.append(keyword)

        query += " ORDER BY timestamp DESC, id"

        if limit is not None:
            query += " LIMIT ?"
            params.append(max(1, min(int(limit), 10000)))

        with closing(sqlite3.connect(self.database)) as db:
            db.row_factory = sqlite3.Row
            return [
                dict(row)
                for row in db.execute(query, params)
            ]

    def scan(self):

        events = self.hunt(limit=None)
        alerts = detect(events)
        inserted = 0

        with closing(sqlite3.connect(self.database)) as db:
            with db:
                for alert in alerts:

                    cursor = db.execute("""
                        INSERT OR IGNORE INTO alerts
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, (
                        alert["alert_id"],
                        alert["rule_id"],
                        alert["title"],
                        alert["severity"],
                        alert["mitre_attack"],
                        alert["timestamp"],
                        alert["source_ip"],
                        alert["asset"],
                        json.dumps(alert["evidence"]),
                        alert["status"]
                    ))

                    inserted += cursor.rowcount

        return {
            "events_scanned": len(events),
            "detections": len(alerts),
            "new_alerts": inserted
        }

    def alerts(self, mitre=None, severity=None):

        query = "SELECT * FROM alerts WHERE 1=1"
        params = []

        if mitre:
            query += " AND mitre_attack = ?"
            params.append(mitre)

        if severity:
            query += " AND severity = ?"
            params.append(severity)

        query += " ORDER BY timestamp DESC"

        with closing(sqlite3.connect(self.database)) as db:
            db.row_factory = sqlite3.Row
            results = []

            for row in db.execute(query, params):
                alert = dict(row)
                alert["evidence"] = json.loads(
                    alert["evidence"]
                )
                results.append(alert)

            return results

    def timeline(self, asset):

        events = self.hunt(
            asset=asset,
            limit=None
        )

        return sorted(
            events,
            key=lambda event: event["timestamp"]
        )

    def investigate(self, alert_id):

        with closing(sqlite3.connect(self.database)) as db:

            db.row_factory = sqlite3.Row

            row = db.execute("""
                SELECT * FROM alerts
                WHERE alert_id = ?
            """, (alert_id,)).fetchone()

            if row is None:
                return None

            alert = dict(row)
            ids = json.loads(alert["evidence"])
            evidence = []

            for event_id in ids:

                event = db.execute("""
                    SELECT * FROM events
                    WHERE id = ?
                """, (event_id,)).fetchone()

                if event is not None:
                    evidence.append(dict(event))

            evidence.sort(
                key=lambda event: event["timestamp"]
            )

            return {
                "alert": alert,
                "evidence": evidence,
                "missing_evidence":
                    len(ids) - len(evidence)
            }
