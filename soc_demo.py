from pathlib import Path
from tempfile import TemporaryDirectory
from datetime import datetime, timedelta, timezone
from functools import lru_cache
import json

from siem_engine import SIEM
from threat_hunter import ThreatHunter
from soar_engine import SOAR
from elastic_adapter import to_ecs


@lru_cache(maxsize=1)
def snapshot():
    start = datetime(
        2026, 12, 26, 15, tzinfo=timezone.utc
    )

    rows = []

    def add(source, category, severity,
            asset, ip, message):

        rows.append(dict(
            timestamp=(
                start + timedelta(seconds=len(rows))
            ).isoformat(),
            source=source,
            category=category,
            severity=severity,
            asset=asset,
            source_ip=ip,
            message=message
        ))

    for n in range(5):
        add(
            "authentication", "failed_login",
            "medium", "lab-server",
            "192.0.2.10",
            f"Demo login failure {n+1}"
        )

    add(
        "authentication", "successful_login",
        "info", "lab-server",
        "192.0.2.10", "Demo login success"
    )

    add(
        "network_ids", "port_scan",
        "medium", "lab-server",
        "198.51.100.20", "Demo scan alert"
    )

    add(
        "endpoint", "suspicious_script",
        "high", "lab-workstation",
        "203.0.113.30", "Demo process alert"
    )

    for n in range(3):
        add(
            "rfid", "access_denied",
            "medium", "lab-door", None,
            f"Demo access denial {n+1}"
        )

    add(
        "http", "request", "info",
        "lab-server", "192.0.2.40",
        "Demo HTTP request"
    )

    with TemporaryDirectory() as tmp:

        db = Path(tmp) / "demo.db"
        siem = SIEM(db)

        for event in rows:
            siem.ingest(event)

        hunter = ThreatHunter(db)
        scan = hunter.scan()
        events = hunter.hunt()
        alerts = hunter.alerts()

        soar = SOAR(db)

        reports = {
            a["alert_id"]: soar.report(a["alert_id"])
            for a in alerts
        }

        counts = siem.statistics()

    return dict(
        simulated=True,
        scan=scan,
        events=events,
        alerts=alerts,
        reports=reports,
        counts=counts,
        ecs=[to_ecs(e) for e in events]
    )


def elastic_evidence():

    path = (
        Path(__file__).resolve().parent
        / "portfolio/elastic/synthetic_detection_alert.json"
    )

    fields = (
        "environment", "timestamp", "rule_id",
        "rule_name", "severity", "risk_score",
        "status", "source_ip", "host", "failures"
    )

    return [
        {k: row.get(k) for k in fields}
        for row in json.loads(path.read_text())
        if row.get("environment")
        == "synthetic cybersecurity lab"
    ]


def register_soc_demo(app):

    from flask import (
        render_template_string,
        jsonify,
        request
    )

    @app.get("/soc-demo")
    def soc_demo_page():

        data = snapshot()
        source = request.args.get("source", "")

        if source not in data["counts"]:
            source = ""

        events = [
            e for e in data["events"]
            if not source or e["source"] == source
        ]

        report = data["reports"].get(
            request.args.get("alert", "")
        )

        return render_template_string(
            PAGE,
            data=data,
            selected_source=source,
            events=events,
            report=report,
            evidence=elastic_evidence(),
            high=sum(
                a["severity"] == "high"
                for a in data["alerts"]
            )
        )

    @app.get("/api/soc-demo")
    def soc_demo_api():

        return jsonify(
            **snapshot(),
            elastic_evidence=elastic_evidence()
        )


PAGE = """
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport"
content="width=device-width,initial-scale=1">
<title>Sentinel 3.1 | SOC Lab</title>

<style>
*{box-sizing:border-box}
body{
margin:0;background:#080e19;color:#dce8fa;
font:15px/1.5 system-ui,sans-serif
}
main{max-width:1100px;margin:auto;padding:22px}
a{color:#00e5ff}
h1{font-size:27px}
h2{font-size:17px;margin-top:0}
small,.muted{color:#91a8bf}
.notice{
color:#ffd18b;border:1px solid #614a32;
padding:12px;border-radius:8px
}
.grid{
display:grid;
grid-template-columns:repeat(auto-fit,minmax(140px,1fr));
gap:12px;margin:18px 0
}
.card,section{
background:#101c2c;border:1px solid #253b51;
border-radius:9px;padding:16px;margin-bottom:14px
}
.metric{font-size:28px;font-weight:700;color:#00e5ff}
.high{color:#ffc17b}
.medium{color:#ffdc83}
.scroll{overflow-x:auto}
table{width:100%;border-collapse:collapse;text-align:left}
th,td{
border-bottom:1px solid #253b51;
padding:9px;white-space:nowrap
}
th{font-size:12px;color:#91a8bf}
button,select{
background:#142940;color:#dce8fa;
border:1px solid #35516a;
border-radius:5px;padding:8px;font:inherit
}
pre{
white-space:pre-wrap;overflow-wrap:anywhere;
font-size:12px;background:#080e19;
padding:12px;border-radius:6px
}
li{margin:5px 0}

.detection-card{
padding:14px;
margin:10px 0;
border:1px solid #294256;
border-radius:7px;
background:#0b1523;
}
.detection-meta{
display:flex;
justify-content:space-between;
font-size:12px;
color:#91a8bf;
}
.detection-title{
display:block;
font-size:16px;
font-weight:600;
margin:8px 0;
overflow-wrap:anywhere;
}
.mitre-info{
font-size:13px;
color:#91c7ef;
margin:6px 0;
}
</style>
</head>

<body>
<main>

<a href="/">← Global dashboard</a>
<h1>Sentinel 3.1 · SOC Lab</h1>

<p class="notice">
Synthetic lab only · Read-only ·
No real attacks or automatic containment.
</p>

<div class="grid">

<div class="card">
<small>SIEM events</small>
<div class="metric">{{ data.events|length }}</div>
</div>

<div class="card">
<small>Detection alerts</small>
<div class="metric">{{ data.alerts|length }}</div>
</div>

<div class="card">
<small>High severity</small>
<div class="metric">{{ high }}</div>
</div>

<div class="card">
<small>Event sources</small>
<div class="metric">{{ data.counts|length }}</div>
</div>
<!-- MITRE_COVERAGE_V31 -->

{% set mapped = data.alerts
|selectattr('mitre_attack')|list %}

<div class="card">
<small>MITRE ATT&CK techniques</small>
<div class="metric">
{{ mapped|map(attribute='mitre_attack')|unique|list|length }}
</div>
</div>

<div class="card">
<small>MITRE-mapped rules</small>
<div class="metric">
{{ mapped|length }}/{{ data.alerts|length }}
</div>
</div>


</div>


<section>
<h2>MITRE ATT&amp;CK — Detection Queue</h2>

{% set techniques = {
"T1110": ["Brute Force", "Credential Access"],
"T1046": ["Network Service Discovery", "Discovery"],
"T1059": ["Command and Scripting Interpreter", "Execution"]
} %}

{% for a in data.alerts %}

<div class="detection-card">

<div class="detection-meta">
<span>{{ a.rule_id }}</span>
<strong class="{{ a.severity }}">
{{ a.severity|upper }}
</strong>
</div>

<a class="detection-title"
href="{{ url_for('soc_demo_page',
alert=a.alert_id,
source=selected_source) }}#investigation">
{{ a.title }}
</a>

{% if a.mitre_attack in techniques %}

<div class="mitre-info">
<a href="https://attack.mitre.org/techniques/{{ a.mitre_attack }}/"
target="_blank" rel="noopener noreferrer">
{{ a.mitre_attack }}
</a>

· {{ techniques[a.mitre_attack][0] }}

</div>

<div class="muted">
Tactic: {{ techniques[a.mitre_attack][1] }}
</div>

{% else %}

<div class="muted">
No ATT&amp;CK mapping
</div>

{% endif %}

</div>

{% endfor %}
</section>


{% if report %}
<section id="investigation">

<h2>Investigation · {{ report.context.title }}</h2>

<p>
{{ report.context.asset }} ·
{{ report.context.source_ip or 'No IP' }} ·
{{ report.context.priority }}
</p>

<p>
{{ report.context.evidence_count }} evidence events ·
Analyst review required
</p>

<h3>Evidence timeline</h3>
<ul>
{% for e in report.evidence %}
<li>{{ e.timestamp }} — {{ e.message }}</li>
{% endfor %}
</ul>

<h3>SOAR playbook</h3>
<ol>
{% for step in report.playbook.steps %}
<li>{{ step.action }}</li>
{% endfor %}
</ol>

<p class="notice">
Human approval required.
No containment executed.
</p>

</section>
{% endif %}

<section>
<h2>Threat hunting · Event explorer</h2>

<form method="get">
<label>Source
<select name="source">
<option value="">All sources</option>
{% for s,n in data.counts.items() %}
<option value="{{ s }}"
{% if selected_source == s %}selected{% endif %}>
{{ s }} ({{ n }})
</option>
{% endfor %}
</select>
</label>
<button>Filter</button>
</form>

<div class="scroll">
<table>
<tr>
<th>Timestamp (UTC)</th>
<th>Source</th>
<th>Event</th>
<th>Asset</th>
<th>IP</th>
</tr>

{% for e in events %}
<tr>
<td>{{ e.timestamp }}</td>
<td>{{ e.source }}</td>
<td>{{ e.message }}</td>
<td>{{ e.asset }}</td>
<td>{{ e.source_ip or '—' }}</td>
</tr>
{% endfor %}

</table>
</div>
</section>

<section>
<h2>Elastic Security evidence</h2>
<p class="muted">
Previously exported synthetic lab alert.
Not a live cloud connection.
</p>

<pre>{{ evidence|tojson(indent=2) }}</pre>

<details>
<summary>ECS event example</summary>
<pre>{{ data.ecs[0]|tojson(indent=2) }}</pre>
</details>

</section>

<a href="/api/soc-demo">View read-only SOC JSON</a>

</main>
</body>
</html>
"""
