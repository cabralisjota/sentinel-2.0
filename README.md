# Sentinel 3.1

## Security Operations Platform

Python-based cybersecurity portfolio project
demonstrating defensive security operations,
detection engineering and incident investigation.

![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-000000?logo=flask&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-003B57?logo=sqlite&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?logo=javascript&logoColor=black)
![WebGL](https://img.shields.io/badge/WebGL-990000?logo=webgl&logoColor=white)

![SOC](https://img.shields.io/badge/Security-SOC-blue)
![SIEM](https://img.shields.io/badge/Security-SIEM-blue)
![IDS](https://img.shields.io/badge/Detection-IDS-red)
![Threat Intelligence](https://img.shields.io/badge/Threat-Intelligence-purple)
![Event Correlation](https://img.shields.io/badge/Event-Correlation-blue)
![Authentication](https://img.shields.io/badge/Analysis-Authentication%20Logs-blue)
![Incident Response](https://img.shields.io/badge/Incident-Response-orange)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-red)

![Elastic](https://img.shields.io/badge/Elastic-005571?logo=elastic&logoColor=white)
![Kibana](https://img.shields.io/badge/Kibana-E8478B?logo=kibana&logoColor=white)
![API](https://img.shields.io/badge/Elastic-API%20Tested-green)
![KQL](https://img.shields.io/badge/Query-KQL-blue)
![ESQL](https://img.shields.io/badge/Query-ES%7CQL-blue)

![Reporting](https://img.shields.io/badge/Reporting-Automated-green)
![Evidence](https://img.shields.io/badge/Evidence-JSON-green)
![Integrity](https://img.shields.io/badge/Integrity-SHA--256-green)
![Linux](https://img.shields.io/badge/Linux-FCC624?logo=linux&logoColor=black)
![Android](https://img.shields.io/badge/Android-3DDC84?logo=android&logoColor=white)
![Termux](https://img.shields.io/badge/Termux-000000)
![Status](https://img.shields.io/badge/Status-Active%20Development-green)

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

## Incident investigation portfolio

[Incident report: login after repeated failures](portfolio/incidents/SENT-003-login-after-failures.md)
