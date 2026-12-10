---
name: detecting-beaconing-with-zeek
description: Detect beaconing to C2 from Zeek conn logs. Use when hunting beacon traffic.
subdomain: network-security
tags: [beacon, network]
mitre_attack: [T1071]
---
## Prerequisites
- Python 3.8+
## Workflow
Look for T1071 beacons.
```bash
zeek-cut ts id.orig_h id.resp_h < conn.log
```
