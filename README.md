## Sentinel 3.1 — Integrated SOC Dashboard

- Mobile-friendly SOC analyst workspace.
- SIEM event monitoring and filtering.
- Five custom detection rules.
- Four MITRE ATT&CK-mapped rules.
- Three unique ATT&CK techniques.
- Interactive incident investigations.
- Evidence timelines and SOAR playbooks.
- Elastic Security evidence and ECS inspection.
- Read-only synthetic lab with human approval safeguards.

The SOC dashboard is available at `/soc-demo`.
All demonstration events are synthetic.


<!-- sentinel-v3-preview -->

# Sentinel 3.0

**Integrated Security Operations Platform**
Development Preview | December 2026

Sentinel is an independently developed Python-based
cybersecurity platform exploring the architecture
and workflows of a Security Operations Centre (SOC).

## Core capabilities

- Multi-source SIEM event collection and normalization
- SQLite persistence and SHA-256 deduplication
- MITRE ATT&CK detection engineering
- Persistent alerts and forensic timelines
- Threat hunting and SOAR automation
- Elasticsearch and Elastic Cloud integration
- ECS security event transformation
- ES|QL threat hunting
- Native Elastic Security detection rules
- Kibana alert investigation
- JSON evidence export and integrity verification
- Pre-publication secret scanning

## Architecture

```mermaid
flowchart TD
    A[Security Events] --> B[Sentinel SIEM]
    B --> C[Detection Engine]
    C --> D[Threat Hunting]
    D --> E[SOAR Playbooks]
    B --> F[ECS Adapter]
    F --> G[Elasticsearch]
    G --> H[Elastic Security]
    H --> I[Kibana Alerts]
    I --> J[Evidence Export]
```

## Experimental validation

A synthetic authentication exercise generated
a high-severity Elastic Security alert after
five authentication failures from one source IP.

- Rule: SENT-ELASTIC-001
- Severity: High
- Risk score: 75
- Automated alert generation: Verified
- JSON evidence export: Verified
- Test cases: 73/73 passed in combined regression testing

[View sanitized detection evidence](portfolio/elastic/synthetic_detection_alert.json)

## Technologies

Python, Flask, SQLite, Elasticsearch, Kibana,
Elastic Security, ES|QL, REST APIs,
MITRE ATT&CK, SHA-256, Git and Termux.

## Development roadmap

- Integrated SOC dashboard
- KQL and Kibana visualization
- Endpoint detection and response
- Advanced digital forensics
- NIST cybersecurity framework
- OT and industrial cybersecurity

## Project scope

Sentinel is an experimental cybersecurity platform
for authorized security testing and education.

The new modules are not yet fully integrated
into the original Flask dashboard and are not
intended as a production-certified SIEM.

<!-- end-sentinel-v3-preview -->

---

# Sentinel 2.0

**Security Monitoring & Visualization | Purple Team Engineering | Full-Stack Development**

Sentinel 2.0 is a Python/Flask cybersecurity dashboard exploring how security events can be collected, classified, visualized, and analyzed. It combines a backend JSON API with an interactive browser interface and a WebGL 3D Earth visualization.

> **Project status:** Portfolio / lab prototype. The current event feed is **simulated**, not a live intrusion detection system or evidence of real attacks.

## Features

- Interactive WebGL 3D Earth visualization with geographic event markers and animated activity routes
- Security-event feed with event type, severity, timestamp, IP, and location
- Charts, dashboard navigation, and responsive interface
- Flask backend and JSON endpoint (`/api/events`)
- Simulated events for repeatable UI and analytics demonstrations
- Browser-based visualization with fallback behavior where WebGL is unavailable

## Technology

| Layer | Tools |
| --- | --- |
| Backend | Python, Flask |
| Frontend | HTML, CSS, JavaScript |
| Visualization | WebGL, interactive 3D globe, charts |
| API | JSON over HTTP |
| Development | Termux (Android), Git, GitHub |

## Run locally

```bash
python -m pip install flask
python app.py
```

Open https://sentinel-2-0.onrender.com/ or **http://127.0.0.1:5000/** in a browser on the same device. 

The 3D globe may require a WebGL-capable browser and an internet connection for externally loaded JavaScript or geographic assets. The default Flask server binds to localhost for development.

## API

`GET /api/events` returns recent simulated events as JSON. Events include fields such as `id`, `time`, `type`, `severity`, `country`, `ip`, `lat`, and `lon`.

The example source addresses use reserved documentation IP ranges and do not represent identified real-world attackers.

## Purple team direction

The goal is to connect **authorized offensive-security lab exercises** with defensive monitoring and detection validation. Planned work includes real log ingestion, controlled attack-lab integration, event correlation, and security automation. These are roadmap items, not currently claimed production capabilities.

## Responsible use

Use only on systems you own or are explicitly authorized to test. This project is intended for learning, defensive analysis, and controlled security exercises.

**Developer:** [@cabralisjota](https://github.com/cabralisjota)
