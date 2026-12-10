# Role packs for Open-source SOC (Elastic + Zeek + Suricata)

Up to 6 skills per role, minimum tier B, offensive skills excluded. Every role also gets `soc-environment-context`.

## tier1-triage: Tier 1 alert triage

| Skill | Tier | Score | Review before use |
|---|---|---|---|
| `performing-alert-triage-with-elastic-siem` | A | 14 | ATT&CK mismatch: frontmatter ['T1078', 'T1566', 'T1685'] vs body ['T1110']; ATT&CK list shared verbatim with 11 other skills (likely templated) |
| `building-soc-escalation-matrix` | A | 11 | - |
| `analyzing-email-headers-for-phishing-investigation` | A | 8 | scripts: medium risk (scripts/agent.py: \bsubprocess\b) |
| `analyzing-powershell-script-block-logging` | A | 8 | scripts: high risk (scripts/agent.py: Invoke-Expression, scripts/agent.py: b64decode, scripts/agent.py: Invoke-WebRequest, scripts/agent.py: \bcurl\b) |

## tier2-investigator: Tier 2 investigation

| Skill | Tier | Score | Review before use |
|---|---|---|---|
| `detecting-dcsync-attack-in-active-directory` | A | 10 | queries are kql, spl; your SIEM uses esql (Sigma included: convert it) |
| `detecting-living-off-the-land-attacks` | A | 10 | ATT&CK mismatch: frontmatter ['T1059', 'T1078', 'T1190'] vs body ['T1047', 'T1105', 'T1127', 'T1197', 'T1204', 'T1218']; ATT&CK list shared verbatim with 10 other skills (likely templated); scripts: high risk (scripts/agent.py: Invoke-Expression, scripts/agent.py: \bIEX\b) |
| `detecting-ntlm-relay-with-event-correlation` | A | 10 | queries are kql, spl; your SIEM uses esql (Sigma included: convert it); ATT&CK mismatch: frontmatter ['T1046', 'T1057', 'T1069', 'T1082', 'T1083'] vs body ['T1187', 'T1557']; scripts: medium risk (scripts/agent.py: \bsubprocess\b) |
| `detecting-fileless-malware-techniques` | A | 9 | scripts: high risk (scripts/agent.py: Invoke-Expression, scripts/agent.py: \bIEX\b, scripts/agent.py: \bsubprocess\b) |
| `detecting-lateral-movement-with-zeek` | A | 9 | - |
| `detecting-lateral-movement-in-network` | A | 8 | - |

## dfir-analyst: Digital forensics and incident response

| Skill | Tier | Score | Review before use |
|---|---|---|---|
| `generating-forensic-timelines-with-hayabusa` | A | 13 | scripts: medium risk (scripts/agent.py: \bsubprocess\b) |
| `performing-memory-forensics-with-volatility3` | A | 13 | ATT&CK list shared verbatim with 11 other skills (likely templated); scripts: medium risk (scripts/agent.py: \bsubprocess\b) |
| `performing-memory-forensics-with-volatility3-plugins` | A | 13 | scripts: medium risk (scripts/agent.py: \bsubprocess\b, scripts/process.py: \bsubprocess\b) |
| `analyzing-memory-dumps-with-volatility` | A | 12 | scripts: medium risk (scripts/agent.py: \bsubprocess\b) |
| `collecting-volatile-evidence-from-compromised-host` | A | 12 | scripts: medium risk (scripts/agent.py: \bsubprocess\b, scripts/process.py: \bsubprocess\b, scripts/process.py: \bsocket\b) |
| `extracting-browser-history-artifacts` | A | 12 | ATT&CK list shared verbatim with 11 other skills (likely templated) |

## threat-hunter: Threat hunting

| Skill | Tier | Score | Review before use |
|---|---|---|---|
| `hunting-for-lolbins-execution-in-endpoint-logs` | A | 13 | queries are kql, spl; your SIEM uses esql (Sigma included: convert it); ATT&CK mismatch: frontmatter ['T1027', 'T1046', 'T1057', 'T1082', 'T1083'] vs body ['T1059', 'T1127', 'T1140', 'T1197', 'T1218']; scripts: high risk (scripts/agent.py: Invoke-Expression, scripts/agent.py: \bIEX\b) |
| `hunting-for-dcom-lateral-movement` | A | 12 | queries are kql, spl; your SIEM uses esql (Sigma included: convert it); scripts: medium risk (scripts/agent.py: \bsubprocess\b) |
| `hunting-for-persistence-via-wmi-subscriptions` | A | 12 | queries are kql, spl; your SIEM uses esql (Sigma included: convert it); ATT&CK mismatch: frontmatter ['T1046', 'T1057', 'T1082', 'T1083', 'T1547'] vs body ['T1546']; ATT&CK list shared verbatim with 10 other skills (likely templated); scripts: high risk (scripts/agent.py: \bIEX\b, scripts/agent.py: \bsubprocess\b) |
| `hunting-for-beaconing-with-frequency-analysis` | B | 10 | needs telemetry you do not list: firewall; queries are kql, spl; your SIEM uses esql (Sigma included: convert it) |
| `detecting-ntlm-relay-with-event-correlation` | A | 8 | queries are kql, spl; your SIEM uses esql (Sigma included: convert it); ATT&CK mismatch: frontmatter ['T1046', 'T1057', 'T1069', 'T1082', 'T1083'] vs body ['T1187', 'T1557']; scripts: medium risk (scripts/agent.py: \bsubprocess\b) |
| `detecting-t1055-process-injection-with-sysmon` | A | 8 | queries are kql, spl; your SIEM uses esql (Sigma included: convert it); scripts: medium risk (scripts/agent.py: \bsubprocess\b) |

## detection-engineer: Detection engineering

| Skill | Tier | Score | Review before use |
|---|---|---|---|
| `building-detection-rules-with-sigma` | B | 11 | needs splunk-es; queries are spl; your SIEM uses esql (Sigma included: convert it) |
| `performing-false-positive-reduction-in-siem` | B | 10 | queries are spl; your SIEM uses esql; ATT&CK mismatch: frontmatter ['T1078', 'T1566', 'T1685'] vs body ['T1110']; ATT&CK list shared verbatim with 11 other skills (likely templated) |
| `performing-threat-hunting-with-yara-rules` | A | 8 | ATT&CK mismatch: frontmatter ['T1005', 'T1046', 'T1057', 'T1082', 'T1083'] vs body ['T1055', 'T1059']; scripts: high risk (scripts/agent.py: (?<![\w.])eval\(, scripts/agent.py: \bIEX\b) |

## cti-analyst: Cyber threat intelligence

| Skill | Tier | Score | Review before use |
|---|---|---|---|
| `building-ioc-defanging-and-sharing-pipeline` | A | 13 | scripts: medium risk (scripts/agent.py: \brequests\.) |
| `building-threat-feed-aggregation-with-misp` | A | 13 | scripts: high risk (scripts/agent.py: SKIP_TLS_VERIFY, scripts/agent.py: \brequests\.) |
| `collecting-threat-intelligence-with-misp` | A | 13 | - |
| `implementing-stix-taxii-feed-integration` | A | 13 | ATT&CK list shared verbatim with 9 other skills (likely templated) |
| `implementing-security-information-sharing-with-stix2` | A | 12 | ATT&CK mismatch: frontmatter ['T1027', 'T1589', 'T1591', 'T1592', 'T1593'] vs body ['T1566'] |
| `analyzing-threat-landscape-with-misp` | A | 11 | - |

## network-defender: Network defense

| Skill | Tier | Score | Review before use |
|---|---|---|---|
| `configuring-suricata-for-network-monitoring` | A | 13 | scripts: medium risk (scripts/agent.py: \bsubprocess\b) |
| `detecting-network-anomalies-with-zeek` | A | 13 | ATT&CK list shared verbatim with 11 other skills (likely templated); scripts: medium risk (scripts/agent.py: \bsubprocess\b) |
| `implementing-network-traffic-analysis-with-arkime` | A | 12 | scripts: high risk (scripts/agent.py: SKIP_TLS_VERIFY, scripts/agent.py: \brequests\.) |
| `analyzing-network-traffic-of-malware` | A | 11 | scripts: medium risk (scripts/agent.py: \brequests\.) |
| `detecting-beaconing-patterns-with-zeek` | A | 11 | - |
| `detecting-lateral-movement-in-network` | A | 11 | - |

## cloud-defender: Cloud security operations

No skill met the bar for this environment. Write your own for this role.

## soar-engineer: SOAR and response engineering

| Skill | Tier | Score | Review before use |
|---|---|---|---|
| `performing-ioc-enrichment-automation` | B | 8 | needs virustotal; queries are spl; your SIEM uses esql; ATT&CK list shared verbatim with 11 other skills (likely templated); scripts: medium risk (scripts/agent.py: \brequests\.) |

## ai-security: AI and agent security

| Skill | Tier | Score | Review before use |
|---|---|---|---|
| `detecting-ai-model-prompt-injection-attacks` | A | 12 | scripts: medium risk (scripts/agent.py: \bcurl\b, scripts/agent.py: \bwget\b) |
| `securing-agentic-ai-tool-invocation` | A | 11 | no ATT&CK IDs in frontmatter |
| `auditing-mcp-servers-for-tool-poisoning` | B | 9 | needs mcp-scan; no ATT&CK IDs in frontmatter; scripts: medium risk (scripts/agent.py: \bsubprocess\b, scripts/agent.py: \bcurl\b) |
| `defending-llms-with-guardrails` | B | 9 | needs llm-guard; no ATT&CK IDs in frontmatter |
| `implementing-llm-guardrails-for-security` | B | 9 | needs llm-guard |
| `detecting-indirect-prompt-injection` | B | 8 | needs llm-guard; no ATT&CK IDs in frontmatter; scripts: medium risk (scripts/agent.py: b64decode) |

## purple-team: Purple team validation (defensive side)

| Skill | Tier | Score | Review before use |
|---|---|---|---|
| `deploying-decoy-files-for-ransomware-detection` | A | 9 | - |
| `performing-purple-team-atomic-testing` | B | 9 | attack simulation or scanning (purple team only); needs atomic-red-team; queries are kql, spl; your SIEM uses esql; ATT&CK list shared verbatim with 10 other skills (likely templated); scripts: medium risk (scripts/agent.py: \bcurl\b, scripts/agent.py: \bwget\b) |
| `performing-threat-emulation-with-atomic-red-team` | B | 7 | attack simulation or scanning (purple team only); needs atomic-red-team; ATT&CK mismatch: frontmatter ['T1589', 'T1591', 'T1592', 'T1593', 'T1685'] vs body ['T1059']; scripts: high risk (scripts/agent.py: shell\s*=\s*True, scripts/agent.py: \bsubprocess\b) |

## soc-lead: Incident coordination

| Skill | Tier | Score | Review before use |
|---|---|---|---|
| `performing-soc-tabletop-exercise` | B | 8 | needs splunk-es; queries are spl; your SIEM uses esql; ATT&CK list shared verbatim with 11 other skills (likely templated) |
| `implementing-velociraptor-for-ir-collection` | B | 7 | queries are sql; your SIEM uses esql; scripts: medium risk (scripts/agent.py: \brequests\.) |
