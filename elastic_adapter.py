import json

CATEGORIES = {
    "authentication": ["authentication"],
    "network_ids": ["network"],
    "http": ["web"],
    "endpoint": ["process"],
    "rfid": []
}

SEVERITY = {
    "info": 0,
    "low": 25,
    "medium": 50,
    "high": 75,
    "critical": 100
}


def to_ecs(event):

    document = {
        "@timestamp": event["timestamp"],
        "event": {
            "id": event["id"],
            "kind": "event",
            "dataset": "sentinel." + event["source"],
            "category": CATEGORIES[event["source"]],
            "action": event["category"],
            "severity": SEVERITY[event["severity"]]
        },
        "host": {
            "name": event["asset"]
        },
        "message": event["message"],
        "observer": {
            "product": "Sentinel",
            "type": "siem"
        }
    }

    if event.get("source_ip"):
        document["source"] = {
            "ip": event["source_ip"]
        }

    outcomes = {
        "failed_login": "failure",
        "successful_login": "success",
        "access_denied": "failure",
        "access_granted": "success"
    }

    document["event"]["outcome"] = outcomes.get(
        event["category"], "unknown"
    )

    return document


def export_ndjson(events, destination):

    count = 0

    with open(destination, "x",
              encoding="utf-8") as output:

        for event in events:
            output.write(
                json.dumps(to_ecs(event)) + "\n"
            )
            count += 1

    return count
