# Sentinel Incident Report: Login After Repeated Failures

**Prepared by:** cabralisjota  
**Report date:** December 28, 2026  
**Environment:** Synthetic laboratory data

## Executive Summary

Sentinel generated a high-severity alert after five failed
authentication attempts followed by a successful login.

The pattern is suspicious, but unauthorized access or
account compromise has not been confirmed.

## Incident Classification

| Field | Value |
|---|---|
| Rule | SENT-003 |
| Detection | Login after repeated failures |
| Severity | High |
| Priority | P2 |
| Asset | lab-server |
| Source IP | 192.0.2.10 |
| MITRE ATT&CK | T1110 - Brute Force |
| Status | Open, awaiting analyst review |

The source IP is reserved for documentation and is not
a real attacker address.

## Event Timeline

All timestamps are UTC, December 26, 2026.

| Time | Observed event |
|---|---|
| 15:00:00 | Failed authentication |
| 15:00:01 | Failed authentication |
| 15:00:02 | Failed authentication |
| 15:00:03 | Failed authentication |
| 15:00:04 | Failed authentication |
| 15:00:05 | Successful authentication |

## Investigation and Analysis

- The one-second interval is consistent with automated
  password guessing, but does not prove malicious intent.
- SENT-001 detected the same five authentication failures.
  The two alerts should be correlated into one case.
- The events do not identify the username. It is therefore
  unclear whether the successful login involved the same
  account as the failures.
- A separate port scan alert occurred at 15:00:06 from
  198.51.100.20. No evidence establishes a relationship.
- No subsequent activity from 192.0.2.10 appears in the
  synthetic event snapshot.

## Analyst Verdict

Suspicious authentication activity requiring investigation.
Account compromise has not been confirmed.

T1078 - Valid Accounts may become relevant if unauthorized
use of a valid account is established.

## Recommended Response

The following actions are proposed, not executed.

1. Identify the account involved.
2. Confirm whether the login was expected or authorized.
3. Review subsequent activity on lab-server.
4. If unauthorized access is confirmed, revoke the session,
   reset affected credentials and evaluate source blocking.

Human authorization is required before containment actions.

## Detection Improvements

- Include usernames and account identifiers in authentication
  telemetry.
- Correlate SENT-001 and SENT-003 into a single case.
- Evaluate multifactor authentication and rate limiting.

## Supporting Evidence

[Sanitized SENT-003 alert and six authentication events](SENT-003-evidence.json)

The evidence was regenerated from Sentinel's reproducible
synthetic SOC demo snapshot.

## Limitations

This is a simulated incident investigation, not a production
incident response.

No real accounts, organizations or systems were compromised.
No containment measures were executed.

The alert originated from Sentinel's detection engine.
The separate Elastic Security exercise, SENT-ELASTIC-001,
is not part of this investigation.
