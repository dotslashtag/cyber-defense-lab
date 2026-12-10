# Audit summary: same library, three SOCs

Library: `mukul975/Anthropic-Cybersecurity-Skills` @ `54a7988` (818 skills). Generated with `sockit audit -f json`.

| Measure | Splunk ES + CrowdStrike | Elastic + Zeek + Suricata | Sentinel + Defender XDR |
|---|---|---|---|
| Tier A | 449 | 349 | 366 |
| Tier B | 173 | 273 | 256 |
| Tier C | 196 | 196 | 196 |
| wrong query language | 18 | 71 | 41 |
| offensive | 119 | 119 | 119 |
| no runnable content | 196 | 196 | 196 |
| generic templates | 17 | 17 | 17 |
| attack mismatch | 47 | 47 | 47 |
| attack templated | 180 | 180 | 180 |
| scripts high risk | 86 | 86 | 86 |
| scripts medium risk | 471 | 471 | 471 |

Tier A and B shift with the environment: a skill written for Splunk ES is A in the first SOC and B elsewhere. The other rows are properties of the library itself.
