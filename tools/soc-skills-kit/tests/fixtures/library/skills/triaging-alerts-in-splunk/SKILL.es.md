---
name: triaging-alerts-in-splunk
description: Triage alerts in Splunk with SPL. Use when an alert needs a first disposition.
domain: cybersecurity
subdomain: soc-operations
tags: [triage, alert]
mitre_attack: [T1059.001]
---
## When to Use
- Triage an alert and decide whether to escalate.
## Prerequisites
- Splunk Enterprise with Windows event logs
## Workflow
Check PowerShell activity for T1059.001.
```spl
index=wineventlog EventCode=4104 | stats count by host
```
