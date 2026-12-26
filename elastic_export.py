import json
import getpass
import hashlib
import urllib.request
import urllib.error
import os

from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlsplit

url = urlsplit(input("Elasticsearch endpoint: ").strip())

if (
    url.scheme != "https"
    or not url.hostname
    or not url.hostname.endswith(".elastic.cloud")
    or url.username
    or url.password
):
    raise SystemExit("Invalid Elasticsearch endpoint")

base = "https://" + url.netloc
key = getpass.getpass("API key: ").strip()

fields = [
    "@timestamp",
    "kibana.alert.rule.rule_id",
    "kibana.alert.rule.name",
    "kibana.alert.severity",
    "kibana.alert.risk_score",
    "kibana.alert.workflow_status",
    "source.ip",
    "host.name",
    "failures"
]

query = {
    "size": 20,
    "query": {
        "term": {
            "kibana.alert.rule.rule_id":
                "SENT-ELASTIC-001"
        }
    },
    "fields": fields,
    "sort": [{"@timestamp": "desc"}]
}

request = urllib.request.Request(
    base + "/.alerts-security.alerts-default/_search",
    data=json.dumps(query).encode(),
    method="POST",
    headers={
        "Authorization": "ApiKey " + key,
        "Content-Type": "application/json"
    }
)

try:
    with urllib.request.urlopen(
        request, timeout=60
    ) as response:
        raw = response.read()

except urllib.error.HTTPError as error:
    print("HTTP ERROR:", error.code)
    raise SystemExit(1)

data = json.loads(raw)
hits = data["hits"]["hits"]

if not hits:
    raise SystemExit("No matching Sentinel alerts found")

os.umask(0o077)

private = Path.home() / ".sentinel-private"
private.mkdir(mode=0o700, exist_ok=True)
private.chmod(0o700)

stamp = datetime.now(timezone.utc).strftime(
    "%Y%m%d_%H%M%S_%f"
)

rawfile = private / f"elastic_alert_{stamp}.json"

rawfile.write_bytes(raw)

digest = hashlib.sha256(raw).hexdigest()

rawfile.with_suffix(".sha256").write_text(
    digest + "\n"
)

def field(hit, name):

    values = hit.get("fields", {}).get(name)

    if values:
        return values[0]

    source = hit.get("_source", {})

    if name in source:
        return source[name]

    for part in name.split("."):
        if not isinstance(source, dict):
            return None
        source = source.get(part)

    return source


public = []

for hit in hits:

    ip = field(hit, "source.ip")
    host = field(hit, "host.name")

    if (
        ip != "198.51.100.10"
        or host != "rule-lab-server"
    ):
        continue

    public.append({
        "environment": "synthetic cybersecurity lab",
        "timestamp": field(hit, "@timestamp"),
        "rule_id": "SENT-ELASTIC-001",
        "rule_name":
            "Sentinel - Repeated Authentication Failures",
        "severity": field(hit, "kibana.alert.severity"),
        "risk_score": field(hit, "kibana.alert.risk_score"),
        "status": field(
            hit, "kibana.alert.workflow_status"
        ),
        "source_ip": ip,
        "host": host,
        "failures": field(hit, "failures")
    })

print("PRIVATE EVIDENCE:", rawfile)
print("SHA256:", digest)

if not public:
    raise SystemExit(
        "Raw alert saved; no matching lab data to publish"
    )

folder = Path("portfolio/elastic")
folder.mkdir(parents=True, exist_ok=True)

publicfile = folder / "synthetic_detection_alert.json"

publicfile.write_text(
    json.dumps(public, indent=2) + "\n"
)

print("SANITIZED EXPORT:", publicfile)
print("ALERTS EXPORTED:", len(public))
print("EXPORT COMPLETED")

