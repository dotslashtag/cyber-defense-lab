---
name: hunting-with-kql-only
description: Hunt anomalous logons with KQL. Use when hunting logon anomalies.
subdomain: threat-hunting
tags: [hunt, anomal]
mitre_attack: [T1078]
---
## Prerequisites
- Log analytics workspace
## Workflow
Hunt T1078.
```kql
SigninLogs | where ResultType != 0 | summarize count() by UserPrincipalName
```
