---
name: detecting-pass-the-hash-generic
description: Hunt for pass-the-hash lateral movement with credential and logon analysis.
subdomain: threat-hunting
tags: [lateral movement]
mitre_attack: [T1550.002]
---
## Prerequisites
- EDR platform with process telemetry (CrowdStrike, MDE, SentinelOne)
## Workflow
1. **Formulate Hypothesis**: define it.
2. **Identify Data Sources**: list them.
3. **Execute Queries**: run them.
4. **Analyze Results**: look.
