---
name: triaging-alerts-with-splunk-es
description: Triage notable events in Splunk Enterprise Security Incident Review.
subdomain: soc-operations
tags: [triage]
mitre_attack: [T1078]
---
## Prerequisites
- Splunk Enterprise Security 7.x+ with Incident Review
## Workflow
Review T1078 activity.
```spl
| `notable` | search status="new" | table rule_name, src
```
