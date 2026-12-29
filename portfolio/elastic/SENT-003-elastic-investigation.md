# Elastic Security Incident Investigation

**Incident:** SENT-003
**Investigation date:** December 29, 2026
**Environment:** Synthetic SOC laboratory
**Severity:** High
**Case status:** In progress

## Findings

- Source IP: 192.0.2.10
- Target: lab-server
- Failed authentications: 5
- Successful authentications: 1
- MITRE ATT&CK: T1110 - Brute Force
- Verdict: Potential account compromise,
  not confirmed.

## Evidence Timeline

| Timestamp | Action | Outcome |
|---|---|---|
| 2026-12-26T15:00:00.000000+00:00 | failed_login | failure |\n| 2026-12-26T15:00:01.000000+00:00 | failed_login | failure |\n| 2026-12-26T15:00:02.000000+00:00 | failed_login | failure |\n| 2026-12-26T15:00:03.000000+00:00 | failed_login | failure |\n| 2026-12-26T15:00:04.000000+00:00 | failed_login | failure |\n| 2026-12-26T15:00:06.000000+00:00 | successful_login | success |\n
## Investigation Workflow

- Elasticsearch API event retrieval.
- ECS security event normalization.
- ES|QL filtering and aggregation.
- Authentication threshold analysis.
- KQL validation through the API.
- Saved Elastic Security Timeline.
- Case creation and evidence attachment.
- NIST CSF 2.0 assessment.

## NIST CSF 2.0

| Category | Application |
|---|---|
| DE.CM | Authentication monitoring |
| DE.AE | Suspicious event correlation |
| RS.MA | Incident management and triage |
| RS.AN | Incident analysis |
| RS.CO | Documented findings |
| RS.MI | Mitigation recommended |
| RC.RP | Recovery validation recommended |

## Recommended Response

- Verify legitimate user activity.
- Review active sessions and authentication logs.
- Assess the need for credential reset.
- Monitor for further suspicious activity.

## Evidence Integrity

File: [Investigation evidence](SENT-003-investigation-evidence.json)

SHA-256: `55608fece594e5d1fd5b9f1f9321c95514f1bfd7e931bce11d5f0e33a0f023da`

## Limitations

All authentication events are synthetic.
No production infrastructure was attacked.
No actual containment or recovery was performed.
KQL was validated through the API; Classic-mode
data view troubleshooting remains unresolved.
This exercise does not establish NIST compliance.

## References

- https://www.nist.gov/cyberframework
- https://attack.mitre.org/techniques/T1110/
