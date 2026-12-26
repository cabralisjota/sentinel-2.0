import json
import getpass
import urllib.request
import urllib.error
import tempfile

from pathlib import Path
from siem_engine import SIEM
from elastic_adapter import to_ecs

INDEX = "sentinel-security-events-lab"

URL = input("Elasticsearch endpoint: ").strip().rstrip("/")

if not URL.startswith("https://"):
    raise SystemExit("HTTPS required")

KEY = getpass.getpass("API key: ").strip()


def api(method, path, data=None):

    body = None
    content_type = "application/json"

    if isinstance(data, str):
        body = data.encode()
        content_type = "application/x-ndjson"

    elif data is not None:
        body = json.dumps(data).encode()

    request = urllib.request.Request(
        URL + path,
        data=body,
        method=method,
        headers={
            "Authorization": "ApiKey " + KEY,
            "Content-Type": content_type
        }
    )

    with urllib.request.urlopen(
        request, timeout=60
    ) as response:

        raw = response.read()

        return json.loads(raw) if raw else {}


try:
    try:
        api("GET", "/" + INDEX)
        print("Lab index already exists")

    except urllib.error.HTTPError as error:
        if error.code != 404:
            raise

        api("PUT", "/" + INDEX, {
            "mappings": {
                "properties": {
                    "@timestamp": {"type": "date"},
                    "source": {
                        "properties": {
                            "ip": {"type": "ip"}
                        }
                    },
                    "host": {
                        "properties": {
                            "name": {"type": "keyword"}
                        }
                    },
                    "event": {
                        "properties": {
                            "id": {"type": "keyword"},
                            "action": {"type": "keyword"},
                            "category": {"type": "keyword"},
                            "dataset": {"type": "keyword"},
                            "outcome": {"type": "keyword"},
                            "severity": {"type": "integer"}
                        }
                    }
                }
            }
        })

        print("ELASTIC INDEX CREATED")

    with tempfile.TemporaryDirectory() as temp:

        siem = SIEM(Path(temp) / "lab.db")

        for i in range(7):

            event = {
                "timestamp":
                    f"2026-12-26T15:00:{i:02d}Z",
                "source": "authentication",
                "category": (
                    "successful_login"
                    if i == 6 else "failed_login"
                ),
                "severity": (
                    "info" if i == 6 else "medium"
                ),
                "source_ip": (
                    "192.0.2.20" if i == 5
                    else "192.0.2.10"
                ),
                "asset": "lab-server",
                "message": "Simulated SSH activity"
            }

            siem.ingest(event)

        events = siem.search()

        lines = []

        for event in events:

            lines.append(json.dumps({
                "index": {
                    "_index": INDEX,
                    "_id": event["id"]
                }
            }))

            lines.append(json.dumps(to_ecs(event)))

        result = api(
            "POST",
            "/_bulk?refresh=wait_for",
            "\n".join(lines) + "\n"
        )

        if result.get("errors"):
            print(json.dumps(result, indent=2))
            raise SystemExit("INGESTION FAILED")

        print("EVENTS UPLOADED:", len(events))

    query = """
    FROM sentinel-security-events-lab
    | WHERE event.action == "failed_login"
    | STATS failures = COUNT(*) BY source.ip
    | SORT failures DESC
    """

    result = api(
        "POST",
        "/_query",
        {"query": query}
    )

    print("\nES|QL RESULTS:")
    print(json.dumps(result, indent=2))

    print("\nELASTIC LAB COMPLETED")

except urllib.error.HTTPError as error:

    print("HTTP ERROR:", error.code)
    print(error.read().decode())

except urllib.error.URLError as error:

    print("CONNECTION ERROR:", error.reason)

