import json
import getpass
import urllib.request
import urllib.error
import uuid

from datetime import datetime, timezone
from elastic_adapter import to_ecs


import re

def clean_endpoint(value):
    match = re.match(
        r"^https://[a-zA-Z0-9.-]+\.elastic\.cloud(?::443)?",
        value.strip()
    )
    if not match:
        raise ValueError("Invalid Elastic Cloud endpoint")
    return match.group(0)

es = clean_endpoint(input("Elasticsearch endpoint: "))
kb = clean_endpoint(input("Kibana endpoint: "))

if not all(
    url.startswith("https://")
    for url in (es, kb)
):
    raise SystemExit("HTTPS required")

key = getpass.getpass("API key: ").strip()


def api(url, method, path, data=None):

    request = urllib.request.Request(
        url + path,
        data=(
            json.dumps(data).encode()
            if data is not None else None
        ),
        method=method,
        headers={
            "Authorization": "ApiKey " + key,
            "Content-Type": "application/json",
            "kbn-xsrf": "true"
        }
    )

    with urllib.request.urlopen(
        request, timeout=60
    ) as response:
        return json.load(response)


query = """
FROM sentinel-security-events-lab
| WHERE event.action == "failed_login"
AND host.name == "rule-lab-server"
| STATS failures = COUNT(*) BY source.ip, host.name
| WHERE failures >= 5
"""

rule = {
    "rule_id": "SENT-ELASTIC-001",
    "name": "Sentinel - Repeated Authentication Failures",
    "description": (
        "Detects repeated failed authentication "
        "within the synthetic Sentinel lab."
    ),
    "type": "esql",
    "language": "esql",
    "query": query,
    "severity": "high",
    "risk_score": 75,
    "interval": "5m",
    "from": "now-10m",
    "to": "now",
    "enabled": True,
    "max_signals": 10,
    "tags": ["Sentinel", "Lab", "T1110"],
    "actions": []
}

try:

    result = api(
        kb,
        "POST",
        "/api/detection_engine/rules",
        rule
    )

    print("\nDETECTION RULE CREATED")
    print("Name:", result["name"])
    print("Rule ID:", result["rule_id"])
    print("Enabled:", result["enabled"])

    for i in range(7):

        event = {
            "id": str(uuid.uuid4()),
            "timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "source": "authentication",
            "category": "failed_login",
            "severity": "medium",
            "source_ip": (
                "198.51.100.10" if i < 5
                else "198.51.100.20"
            ),
            "asset": "rule-lab-server",
            "message": "Synthetic detection exercise"
        }

        api(
            es,
            "PUT",
            "/sentinel-security-events-lab/_doc/"
            + event["id"]
            + "?refresh=wait_for",
            to_ecs(event)
        )

    print("7 TEST EVENTS UPLOADED")

    print("\nDETECTION LAB READY")
    print("Check Elastic Security Alerts")
    print("Allow approximately 5-10 minutes")

except urllib.error.HTTPError as error:
    print("HTTP ERROR:", error.code)
    print(error.read().decode())

except urllib.error.URLError as error:
    print("CONNECTION ERROR:", error.reason)
