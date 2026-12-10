# Role packs for Microsoft SOC (Sentinel + Defender XDR)

Up to 6 skills per role, minimum tier B, offensive skills excluded. Every role also gets `soc-environment-context`.

## tier1-triage: Tier 1 alert triage

| Skill | Tier | Score | Review before use |
|---|---|---|---|
| `building-soc-escalation-matrix` | A | 11 | - |
| `analyzing-email-headers-for-phishing-investigation` | A | 8 | scripts: medium risk (scripts/agent.py: \bsubprocess\b) |
| `analyzing-powershell-script-block-logging` | A | 8 | scripts: high risk (scripts/agent.py: Invoke-Expression, scripts/agent.py: b64decode, scripts/agent.py: Invoke-WebRequest, scripts/agent.py: \bcurl\b) |

## tier2-investigator: Tier 2 investigation

| Skill | Tier | Score | Review before use |
|---|---|---|---|
| `detecting-dcsync-attack-in-active-directory` | A | 10 | - |
| `detecting-entra-offensive-tools-in-graph-logs` | A | 10 | scripts: medium risk (scripts/agent.py: \burllib) |
| `detecting-ntlm-relay-with-event-correlation` | A | 10 | ATT&CK mismatch: frontmatter ['T1046', 'T1057', 'T1069', 'T1082', 'T1083'] vs body ['T1187', 'T1557']; scripts: medium risk (scripts/agent.py: \bsubprocess\b) |
| `detecting-anomalous-authentication-patterns` | A | 9 | - |
| `detecting-oauth-token-theft` | A | 8 | ATT&CK list shared verbatim with 13 other skills (likely templated); scripts: medium risk (scripts/agent.py: \brequests\.) |
| `analyzing-windows-registry-for-artifacts` | A | 7 | - |

## dfir-analyst: Digital forensics and incident response

| Skill | Tier | Score | Review before use |
|---|---|---|---|
| `collecting-volatile-evidence-from-compromised-host` | A | 12 | scripts: medium risk (scripts/agent.py: \bsubprocess\b, scripts/process.py: \bsubprocess\b, scripts/process.py: \bsocket\b) |
| `extracting-browser-history-artifacts` | A | 12 | ATT&CK list shared verbatim with 11 other skills (likely templated) |
| `performing-disk-forensics-investigation` | A | 11 | - |
| `analyzing-docker-container-forensics` | A | 10 | scripts: medium risk (scripts/agent.py: \bsubprocess\b, scripts/agent.py: \bsocket\b) |
| `extracting-memory-artifacts-with-rekall` | A | 10 | - |
| `performing-cloud-storage-forensic-acquisition` | A | 10 | ATT&CK list shared verbatim with 11 other skills (likely templated) |

## threat-hunter: Threat hunting

| Skill | Tier | Score | Review before use |
|---|---|---|---|
| `hunting-for-defense-evasion-via-timestomping` | A | 11 | ATT&CK mismatch: frontmatter ['T1027', 'T1046', 'T1057', 'T1082', 'T1083'] vs body ['T1070'] |
| `hunting-for-beaconing-with-frequency-analysis` | B | 10 | needs rita |
| `hunting-for-lolbins-execution-in-endpoint-logs` | B | 9 | needs telemetry you do not list: sysmon; ATT&CK mismatch: frontmatter ['T1027', 'T1046', 'T1057', 'T1082', 'T1083'] vs body ['T1059', 'T1127', 'T1140', 'T1197', 'T1218']; scripts: high risk (scripts/agent.py: Invoke-Expression, scripts/agent.py: \bIEX\b) |
| `detecting-ntlm-relay-with-event-correlation` | A | 8 | ATT&CK mismatch: frontmatter ['T1046', 'T1057', 'T1069', 'T1082', 'T1083'] vs body ['T1187', 'T1557']; scripts: medium risk (scripts/agent.py: \bsubprocess\b) |
| `hunting-for-dcom-lateral-movement` | B | 8 | needs telemetry you do not list: sysmon; scripts: medium risk (scripts/agent.py: \bsubprocess\b) |
| `hunting-for-persistence-via-wmi-subscriptions` | B | 8 | needs telemetry you do not list: sysmon; ATT&CK mismatch: frontmatter ['T1046', 'T1057', 'T1082', 'T1083', 'T1547'] vs body ['T1546']; ATT&CK list shared verbatim with 10 other skills (likely templated); scripts: high risk (scripts/agent.py: \bIEX\b, scripts/agent.py: \bsubprocess\b) |

## detection-engineer: Detection engineering

| Skill | Tier | Score | Review before use |
|---|---|---|---|
| `building-detection-rules-with-sigma` | B | 11 | needs splunk-es; queries are spl; your SIEM uses kql (Sigma included: convert it) |
| `performing-false-positive-reduction-in-siem` | B | 10 | queries are spl; your SIEM uses kql; ATT&CK mismatch: frontmatter ['T1078', 'T1566', 'T1685'] vs body ['T1110']; ATT&CK list shared verbatim with 11 other skills (likely templated) |
| `performing-threat-hunting-with-yara-rules` | A | 8 | ATT&CK mismatch: frontmatter ['T1005', 'T1046', 'T1057', 'T1082', 'T1083'] vs body ['T1055', 'T1059']; scripts: high risk (scripts/agent.py: (?<![\w.])eval\(, scripts/agent.py: \bIEX\b) |
| `implementing-mitre-attack-coverage-mapping` | B | 8 | needs splunk-es; ATT&CK list shared verbatim with 11 other skills (likely templated) |
| `performing-yara-rule-development-for-detection` | A | 7 | - |

## cti-analyst: Cyber threat intelligence

| Skill | Tier | Score | Review before use |
|---|---|---|---|
| `implementing-stix-taxii-feed-integration` | A | 13 | ATT&CK list shared verbatim with 9 other skills (likely templated) |
| `analyzing-threat-landscape-with-misp` | A | 11 | - |
| `performing-malware-hash-enrichment-with-virustotal` | A | 11 | scripts: medium risk (scripts/agent.py: \brequests\.) |
| `performing-malware-ioc-extraction` | A | 10 | scripts: medium risk (scripts/agent.py: \bsocket\b, scripts/process.py: \brequests\.) |
| `building-threat-feed-aggregation-with-misp` | A | 9 | written for elastic, splunk, which you do not run; scripts: high risk (scripts/agent.py: SKIP_TLS_VERIFY, scripts/agent.py: \brequests\.) |
| `building-ioc-defanging-and-sharing-pipeline` | B | 9 | needs misp; scripts: medium risk (scripts/agent.py: \brequests\.) |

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
| `detecting-entra-offensive-tools-in-graph-logs` | A | 11 | scripts: medium risk (scripts/agent.py: \burllib) |
| `detecting-misconfigured-azure-storage` | A | 10 | scripts: medium risk (scripts/agent.py: \bsubprocess\b) |
| `detecting-azure-service-principal-abuse` | A | 9 | written for splunk, which you do not run; scripts: medium risk (scripts/agent.py: \brequests\., scripts/process.py: \bsubprocess\b) |
| `managing-cloud-identity-with-okta` | A | 9 | - |
| `detecting-oauth-token-theft` | A | 8 | ATT&CK list shared verbatim with 13 other skills (likely templated); scripts: medium risk (scripts/agent.py: \brequests\.) |
| `performing-cloud-asset-inventory-with-cartography` | A | 8 | ATT&CK list shared verbatim with 13 other skills (likely templated); scripts: medium risk (scripts/agent.py: \bsubprocess\b) |

## soar-engineer: SOAR and response engineering

| Skill | Tier | Score | Review before use |
|---|---|---|---|
| `performing-ioc-enrichment-automation` | B | 8 | needs misp; queries are spl; your SIEM uses kql; ATT&CK list shared verbatim with 11 other skills (likely templated); scripts: medium risk (scripts/agent.py: \brequests\.) |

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
| `performing-purple-team-atomic-testing` | B | 11 | attack simulation or scanning (purple team only); needs atomic-red-team; ATT&CK list shared verbatim with 10 other skills (likely templated); scripts: medium risk (scripts/agent.py: \bcurl\b, scripts/agent.py: \bwget\b) |
| `deploying-decoy-files-for-ransomware-detection` | A | 9 | - |
| `performing-threat-emulation-with-atomic-red-team` | B | 7 | attack simulation or scanning (purple team only); needs atomic-red-team; ATT&CK mismatch: frontmatter ['T1589', 'T1591', 'T1592', 'T1593', 'T1685'] vs body ['T1059']; scripts: high risk (scripts/agent.py: shell\s*=\s*True, scripts/agent.py: \bsubprocess\b) |

## soc-lead: Incident coordination

| Skill | Tier | Score | Review before use |
|---|---|---|---|
| `building-soc-playbook-for-ransomware` | B | 8 | needs one of splunk-es, elastic; queries are eql, spl; your SIEM uses kql; scripts: high risk (scripts/agent.py: SKIP_TLS_VERIFY, scripts/agent.py: \brequests\.) |
| `performing-soc-tabletop-exercise` | B | 8 | needs splunk-es; queries are spl; your SIEM uses kql; ATT&CK list shared verbatim with 11 other skills (likely templated) |
| `implementing-velociraptor-for-ir-collection` | B | 7 | queries are sql; your SIEM uses kql; scripts: medium risk (scripts/agent.py: \brequests\.) |
