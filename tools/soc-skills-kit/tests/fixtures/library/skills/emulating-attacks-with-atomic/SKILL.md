---
name: emulating-attacks-with-atomic
description: Run Atomic Red Team tests to validate detections in purple team exercises.
subdomain: purple-team
tags: [purple team, atomic]
mitre_attack: [T1059]
---
## Prerequisites
- Windows test host
## Workflow
Validate T1059 coverage.
```powershell
Invoke-AtomicTest T1059.001 -TestNumbers 1
```
