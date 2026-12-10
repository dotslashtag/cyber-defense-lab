# Role packs for Enterprise SOC (Splunk ES + CrowdStrike)

Up to 6 skills per role, minimum tier B, offensive skills excluded. Every role also gets `soc-environment-context`.

## tier1-triage: Tier 1 alert triage

| Skill | Tier | Score | Review before use |
|---|---|---|---|
| `triaging-security-alerts-in-splunk` | A | 15 | ATT&CK list shared verbatim with 11 other skills (likely templated) |
| `analyzing-windows-event-logs-in-splunk` | A | 11 | - |
| `building-soc-escalation-matrix` | A | 11 | - |
| `implementing-alert-fatigue-reduction` | A | 9 | scripts: high risk (scripts/agent.py: (?<![\w.])eval\() |
| `performing-false-positive-reduction-in-siem` | A | 9 | ATT&CK mismatch: frontmatter ['T1078', 'T1566', 'T1685'] vs body ['T1110']; ATT&CK list shared verbatim with 11 other skills (likely templated) |
| `analyzing-email-headers-for-phishing-investigation` | A | 8 | scripts: medium risk (scripts/agent.py: \bsubprocess\b) |

## tier2-investigator: Tier 2 investigation

| Skill | Tier | Score | Review before use |
|---|---|---|---|
| `analyzing-windows-event-logs-in-splunk` | A | 12 | - |
| `detecting-fileless-attacks-on-endpoints` | A | 11 | scripts: high risk (scripts/agent.py: Invoke-Expression, scripts/agent.py: \bIEX\b, scripts/process.py: \bcurl\b, scripts/process.py: \bwget\b) |
| `detecting-golden-ticket-attacks-in-kerberos-logs` | A | 11 | - |
| `detecting-azure-service-principal-abuse` | A | 10 | scripts: medium risk (scripts/agent.py: \brequests\., scripts/process.py: \bsubprocess\b) |
| `detecting-dcsync-attack-in-active-directory` | A | 10 | - |
| `detecting-evasion-techniques-in-endpoint-logs` | A | 10 | - |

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
| `hunting-for-lolbins-execution-in-endpoint-logs` | A | 13 | ATT&CK mismatch: frontmatter ['T1027', 'T1046', 'T1057', 'T1082', 'T1083'] vs body ['T1059', 'T1127', 'T1140', 'T1197', 'T1218']; scripts: high risk (scripts/agent.py: Invoke-Expression, scripts/agent.py: \bIEX\b) |
| `hunting-for-dcom-lateral-movement` | A | 12 | scripts: medium risk (scripts/agent.py: \bsubprocess\b) |
| `hunting-for-persistence-via-wmi-subscriptions` | A | 12 | ATT&CK mismatch: frontmatter ['T1046', 'T1057', 'T1082', 'T1083', 'T1547'] vs body ['T1546']; ATT&CK list shared verbatim with 10 other skills (likely templated); scripts: high risk (scripts/agent.py: \bIEX\b, scripts/agent.py: \bsubprocess\b) |
| `hunting-for-suspicious-scheduled-tasks` | A | 12 | ATT&CK list shared verbatim with 10 other skills (likely templated) |
| `hunting-for-beaconing-with-frequency-analysis` | B | 10 | needs rita |
| `detecting-golden-ticket-attacks-in-kerberos-logs` | A | 8 | - |

## detection-engineer: Detection engineering

| Skill | Tier | Score | Review before use |
|---|---|---|---|
| `building-detection-rules-with-sigma` | A | 15 | - |
| `building-detection-rule-with-splunk-spl` | A | 14 | scripts: high risk (scripts/agent.py: SKIP_TLS_VERIFY, scripts/agent.py: \brequests\.) |
| `implementing-siem-use-cases-for-detection` | A | 14 | - |
| `performing-false-positive-reduction-in-siem` | A | 14 | ATT&CK mismatch: frontmatter ['T1078', 'T1566', 'T1685'] vs body ['T1110']; ATT&CK list shared verbatim with 11 other skills (likely templated) |
| `implementing-mitre-attack-coverage-mapping` | A | 12 | ATT&CK list shared verbatim with 11 other skills (likely templated) |
| `implementing-siem-correlation-rules-for-apt` | A | 12 | scripts: high risk (scripts/agent.py: SKIP_TLS_VERIFY, scripts/agent.py: \brequests\.) |

## cti-analyst: Cyber threat intelligence

| Skill | Tier | Score | Review before use |
|---|---|---|---|
| `automating-ioc-enrichment` | A | 13 | scripts: medium risk (scripts/agent.py: \brequests\.) |
| `building-threat-feed-aggregation-with-misp` | A | 13 | scripts: high risk (scripts/agent.py: SKIP_TLS_VERIFY, scripts/agent.py: \brequests\.) |
| `implementing-stix-taxii-feed-integration` | A | 13 | ATT&CK list shared verbatim with 9 other skills (likely templated) |
| `processing-stix-taxii-feeds` | A | 13 | ATT&CK list shared verbatim with 9 other skills (likely templated) |
| `building-threat-intelligence-enrichment-in-splunk` | A | 12 | scripts: medium risk (scripts/agent.py: \brequests\.) |
| `analyzing-threat-landscape-with-misp` | A | 11 | - |

## network-defender: Network defense

| Skill | Tier | Score | Review before use |
|---|---|---|---|
| `implementing-network-traffic-analysis-with-arkime` | A | 12 | scripts: high risk (scripts/agent.py: SKIP_TLS_VERIFY, scripts/agent.py: \brequests\.) |
| `analyzing-network-traffic-with-wireshark` | A | 10 | ATT&CK list shared verbatim with 11 other skills (likely templated); scripts: medium risk (scripts/agent.py: \bsubprocess\b, scripts/agent.py: \brequests\.) |
| `configuring-network-segmentation-with-vlans` | A | 10 | - |
| `detecting-arp-poisoning-in-network-traffic` | A | 10 | scripts: medium risk (scripts/agent.py: \bsubprocess\b) |
| `implementing-network-access-control` | A | 10 | ATT&CK list shared verbatim with 11 other skills (likely templated) |
| `implementing-network-access-control-with-cisco-ise` | A | 10 | scripts: medium risk (scripts/agent.py: \bsubprocess\b, scripts/agent.py: \bcurl\b) |

## cloud-defender: Cloud security operations

| Skill | Tier | Score | Review before use |
|---|---|---|---|
| `detecting-azure-service-principal-abuse` | A | 13 | scripts: medium risk (scripts/agent.py: \brequests\., scripts/process.py: \bsubprocess\b) |
| `detecting-aws-guardduty-findings-automation` | A | 11 | - |
| `detecting-aws-credential-exposure-with-trufflehog` | A | 10 | scripts: medium risk (scripts/agent.py: \bsubprocess\b) |
| `detecting-misconfigured-azure-storage` | A | 10 | scripts: medium risk (scripts/agent.py: \bsubprocess\b) |
| `detecting-cloud-threats-with-guardduty` | A | 9 | scripts: medium risk (scripts/agent.py: \bsubprocess\b) |
| `managing-cloud-identity-with-okta` | A | 9 | - |

## soar-engineer: SOAR and response engineering

| Skill | Tier | Score | Review before use |
|---|---|---|---|
| `implementing-soar-automation-with-phantom` | A | 13 | ATT&CK list shared verbatim with 11 other skills (likely templated); scripts: medium risk (scripts/agent.py: \brequests\., scripts/agent.py: \burllib) |
| `building-soc-playbook-for-ransomware` | A | 12 | scripts: high risk (scripts/agent.py: SKIP_TLS_VERIFY, scripts/agent.py: \brequests\.) |
| `implementing-alert-fatigue-reduction` | A | 10 | scripts: high risk (scripts/agent.py: (?<![\w.])eval\() |
| `triaging-security-incident-with-ir-playbook` | A | 10 | scripts: medium risk (scripts/process.py: \brequests\.) |
| `performing-ioc-enrichment-automation` | B | 10 | needs misp; ATT&CK list shared verbatim with 11 other skills (likely templated); scripts: medium risk (scripts/agent.py: \brequests\.) |
| `detecting-aws-guardduty-findings-automation` | A | 9 | - |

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
| `performing-purple-team-atomic-testing` | A | 15 | attack simulation or scanning (purple team only); ATT&CK list shared verbatim with 10 other skills (likely templated); scripts: medium risk (scripts/agent.py: \bcurl\b, scripts/agent.py: \bwget\b) |
| `performing-threat-emulation-with-atomic-red-team` | A | 11 | attack simulation or scanning (purple team only); ATT&CK mismatch: frontmatter ['T1589', 'T1591', 'T1592', 'T1593', 'T1685'] vs body ['T1059']; scripts: high risk (scripts/agent.py: shell\s*=\s*True, scripts/agent.py: \bsubprocess\b) |
| `deploying-active-directory-honeytokens` | A | 10 | scripts: medium risk (scripts/agent.py: \bsubprocess\b) |
| `deploying-honeytokens-and-canarytokens` | A | 10 | scripts: medium risk (scripts/agent.py: \brequests\., scripts/agent.py: \bcurl\b) |
| `deploying-decoy-files-for-ransomware-detection` | A | 9 | - |
| `implementing-canary-tokens-for-network-intrusion` | A | 8 | scripts: medium risk (scripts/agent.py: \brequests\., scripts/agent.py: \burllib, scripts/agent.py: \bsocket\b) |

## soc-lead: Incident coordination

| Skill | Tier | Score | Review before use |
|---|---|---|---|
| `building-soc-playbook-for-ransomware` | A | 14 | scripts: high risk (scripts/agent.py: SKIP_TLS_VERIFY, scripts/agent.py: \brequests\.) |
| `performing-soc-tabletop-exercise` | A | 14 | ATT&CK list shared verbatim with 11 other skills (likely templated) |
| `building-incident-response-dashboard` | A | 10 | scripts: high risk (scripts/agent.py: (?<![\w.])eval\() |
| `triaging-security-incident-with-ir-playbook` | A | 10 | scripts: medium risk (scripts/process.py: \brequests\.) |
| `implementing-soar-automation-with-phantom` | A | 7 | ATT&CK list shared verbatim with 11 other skills (likely templated); scripts: medium risk (scripts/agent.py: \brequests\., scripts/agent.py: \burllib) |
| `implementing-velociraptor-for-ir-collection` | B | 7 | queries are sql; your SIEM uses spl; scripts: medium risk (scripts/agent.py: \brequests\.) |
