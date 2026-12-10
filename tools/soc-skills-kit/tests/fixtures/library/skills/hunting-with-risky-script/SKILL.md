---
name: hunting-with-risky-script
description: Hunt for anomalous persistence with a helper script. Use when hunting persistence.
subdomain: threat-hunting
tags: [hunt, persistence, baseline]
mitre_attack: [T1547]
---
## Prerequisites
- Sysmon event ID 13 collected
## Workflow
Hunt T1547 registry persistence.
```spl
index=sysmon EventCode=13 | stats count by TargetObject
```
