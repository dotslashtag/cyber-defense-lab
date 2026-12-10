---
name: hunting-for-data-staging
description: Hunt for data staging before exfiltration with archive tools. Use when hunting staging.
subdomain: threat-hunting
tags: [hunt, baseline]
mitre_attack: [T1046, T1057]
---
## Prerequisites
- Sysmon process creation
## Workflow
Staging is T1074.001; archives are T1560.001.
```bash
grep -i 7z.exe process.json
```
