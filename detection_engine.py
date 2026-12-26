from collections import defaultdict
from datetime import datetime
import hashlib


RULES = {
    "SENT-001": (
        "Repeated authentication failures",
        "high", "T1110"
    ),
    "SENT-002": (
        "Network service scan",
        "medium", "T1046"
    ),
    "SENT-003": (
        "Login after repeated failures",
        "high", "T1110"
    ),
    "SENT-004": (
        "Suspicious script execution",
        "high", "T1059"
    ),
    "SENT-005": (
        "Repeated physical access denials",
        "medium", None
    )
}


def event_time(event):
    return datetime.fromisoformat(
        event["timestamp"].replace("Z", "+00:00")
    )


def make_alert(rule, events):

    name, severity, mitre = RULES[rule]

    evidence = sorted({
        event["id"] for event in events
    })

    fingerprint = hashlib.sha256(
        (rule + "|" + "|".join(evidence)).encode()
    ).hexdigest()

    return {
        "alert_id": fingerprint,
        "rule_id": rule,
        "title": name,
        "severity": severity,
        "mitre_attack": mitre,
        "timestamp": events[-1]["timestamp"],
        "source_ip": events[-1].get("source_ip"),
        "asset": events[-1]["asset"],
        "evidence": evidence,
        "status": "open"
    }


def detect(events):

    alerts = {}
    failures = defaultdict(list)
    denials = defaultdict(list)

    def emit(rule, evidence):
        alert = make_alert(rule, evidence)
        alerts[alert["alert_id"]] = alert

    for event in sorted(events, key=event_time):

        source = event["source"]
        category = event["category"]
        ip = event.get("source_ip")
        asset = event["asset"]
        now = event_time(event)

        key = (ip, asset)

        if source == "authentication" and ip:

            recent = [
                old for old in failures[key]
                if 0 <= (
                    now - event_time(old)
                ).total_seconds() <= 60
            ]

            failures[key] = recent

            if category == "failed_login":

                recent.append(event)

                if len(recent) == 5:
                    emit("SENT-001", recent)

            elif category == "successful_login":

                if len(recent) >= 5:
                    emit(
                        "SENT-003",
                        recent + [event]
                    )

                failures[key] = []

        elif (
            source == "network_ids"
            and category == "port_scan"
        ):
            emit("SENT-002", [event])

        elif (
            source == "endpoint"
            and category == "suspicious_script"
        ):
            emit("SENT-004", [event])

        elif (
            source == "rfid"
            and category == "access_denied"
        ):

            recent = [
                old for old in denials[asset]
                if 0 <= (
                    now - event_time(old)
                ).total_seconds() <= 60
            ]

            recent.append(event)
            denials[asset] = recent

            if len(recent) == 3:
                emit("SENT-005", recent)

    return list(alerts.values())
