import json
import ipaddress

from datetime import datetime, timezone
from threat_hunter import ThreatHunter


PRIORITIES = {
    "critical": "P1",
    "high": "P2",
    "medium": "P3",
    "low": "P4",
    "info": "P4"
}


PLAYBOOKS = {
    "SENT-001": [
        "Review authentication failures",
        "Identify targeted accounts",
        "Check related successful logins",
        "Review authorized access activity",
        "Recommend containment if confirmed"
    ],
    "SENT-002": [
        "Review network IDS evidence",
        "Identify affected network assets",
        "Check authorized scanning schedules",
        "Review related firewall events"
    ],
    "SENT-003": [
        "Validate successful authentication",
        "Review account activity",
        "Investigate possible compromise",
        "Recommend session revocation if confirmed"
    ],
    "SENT-004": [
        "Review process execution evidence",
        "Identify script origin",
        "Check file hashes and signatures",
        "Recommend endpoint isolation if confirmed"
    ],
    "SENT-005": [
        "Review physical access records",
        "Verify access permissions",
        "Check access schedules",
        "Refer findings to physical security"
    ]
}


class SOAR:

    def __init__(self, database):
        self.hunter = ThreatHunter(database)

    def enrich(self, alert_id):

        case = self.hunter.investigate(alert_id)

        if case is None:
            raise ValueError("Unknown alert")

        alert = case["alert"]
        evidence = case["evidence"]
        ip = alert.get("source_ip")

        ip_scope = "unknown"

        if ip:
            try:
                address = ipaddress.ip_address(ip)
                ip_scope = (
                    "global" if address.is_global
                    else "non-global"
                )
            except ValueError:
                ip_scope = "invalid"

        related = self.hunter.hunt(
            asset=alert["asset"],
            limit=100
        )

        sources = sorted({
            e["source"] for e in related
        })

        return {
            "alert_id": alert_id,
            "rule_id": alert["rule_id"],
            "title": alert["title"],
            "severity": alert["severity"],
            "priority": PRIORITIES.get(
                alert["severity"], "P4"
            ),
            "mitre_attack": alert["mitre_attack"],
            "asset": alert["asset"],
            "source_ip": ip,
            "ip_scope": ip_scope,
            "evidence_count": len(evidence),
            "missing_evidence":
                case["missing_evidence"],
            "recent_asset_events": len(related),
            "recent_asset_sources": sources,
            "assessment": "requires_review"
        }

    def playbook(self, alert_id):

        context = self.enrich(alert_id)

        steps = PLAYBOOKS.get(
            context["rule_id"],
            ["Perform manual investigation"]
        )

        return {
            "alert_id": alert_id,
            "priority": context["priority"],
            "steps": [
                {
                    "step": i + 1,
                    "action": action,
                    "status": "pending"
                }
                for i, action in enumerate(steps)
            ],
            "human_approval_required": True,
            "automatic_containment": False
        }

    def report(self, alert_id):

        case = self.hunter.investigate(alert_id)

        if case is None:
            raise ValueError("Unknown alert")

        return {
            "report_type":
                "Security Incident Investigation",
            "generated_at": datetime.now(
                timezone.utc
            ).isoformat(),
            "context": self.enrich(alert_id),
            "playbook": self.playbook(alert_id),
            "evidence": case["evidence"],
            "incident_confirmed": False,
            "status": "awaiting_analyst_review"
        }

    def export_report(self, alert_id, destination):

        report = self.report(alert_id)

        with open(destination, "x",
                  encoding="utf-8") as output:
            json.dump(report, output, indent=2)

        return report

    def triage(self):

        alerts = self.hunter.alerts()

        cases = [
            self.enrich(a["alert_id"])
            for a in alerts
            if a["status"] == "open"
        ]

        return sorted(
            cases,
            key=lambda case: case["priority"]
        )
