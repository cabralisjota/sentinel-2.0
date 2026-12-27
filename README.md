# Sentinel 3.1

## Security Operations Platform

Python-based cybersecurity portfolio project
demonstrating defensive security operations,
detection engineering and incident investigation.

## Validated evidence

- 73/73 combined regression tests passed
  in the documented local test run.
- Five custom SOC detection rules.
- Four rules mapped to MITRE ATT&CK.
- Three unique ATT&CK techniques.
- Synthetic Elastic Security alert generated
  and investigated in Kibana.
- High severity, risk score 75.
- Sanitized JSON evidence exported.

[View Elastic detection evidence](portfolio/elastic/synthetic_detection_alert.json)

## Interactive demonstration

https://sentinel-2-0.onrender.com/

SOC dashboard:
https://sentinel-2-0.onrender.com/soc-demo

All displayed demonstration events are synthetic.


## Portfolio screenshots

<!-- portfolio-screenshots -->

![01-global-dashboard](portfolio/screenshots/01-global-dashboard.jpg)

![02-soc-metrics](portfolio/screenshots/02-soc-metrics.jpg)

![03-mitre-detection-queue](portfolio/screenshots/03-mitre-detection-queue.jpg)

![04-threat-hunting](portfolio/screenshots/04-threat-hunting.jpg)

![05-incident-soar](portfolio/screenshots/05-incident-soar.jpg)

## Current architecture

| Component | Function |
|---|---|
| Global dashboard | WebGL security visualization |
| SIEM | Event normalization and storage |
| Detection engine | Rule-based security alerts |
| Threat hunter | Event investigation and timelines |
| SOAR | Triage and response recommendations |
| ECS adapter | Elastic event schema conversion |
| Elastic integration | Lab ingestion and ES|QL analysis |

The SOC demonstration connects the SIEM,
detection, threat hunting and SOAR modules
using a temporary database.

The original global dashboard uses a separate
simulated event feed.

The Elastic evidence shown in the SOC dashboard
is a previously exported synthetic lab alert,
not a live Elastic connection.

## Application routes

| Route | Purpose |
|---|---|
| / | Global visualization dashboard |
| /api/events | Simulated security events |
| /soc-demo | Read-only SOC demonstration |
| /api/soc-demo | Synthetic SOC investigation data |

## Technologies

Python, Flask, SQLite, Elasticsearch,
Elastic Security, Kibana, ES|QL, JSON,
REST APIs, MITRE ATT&CK, SHA-256,
Linux, Termux, Git and GitHub.

## Development roadmap

- Incident case management
- Detection rule tuning
- Expanded Elastic investigations
- Endpoint telemetry simulation
- Threat intelligence enrichment
- Incident response reporting

EDR and production endpoint monitoring
are not currently implemented.

## Run locally

    python -m pip install -r requirements.txt
    python app.py

Open http://127.0.0.1:5000/

## Responsible use

Educational cybersecurity laboratory.
Synthetic demonstrations only.
No unauthorized testing.
No automatic containment.
Not a production-certified SIEM or EDR.

## Version history

See [CHANGELOG.md](CHANGELOG.md).

Developer: Jesse Chase / cabralisjota
