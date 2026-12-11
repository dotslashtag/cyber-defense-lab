# The Ultimate Cybersecurity Lab: full design

<!-- PAGE: The Ultimate Cybersecurity Lab (full design)
     On the site: https://dotslashtag.github.io/cyber-defense-lab/lab/ultimate-lab/
     Menu: The Lab > Full design -->

Everything in the lab on one page: every zone and host, how data moves, how
detections are proven, and what is planned next. Hosts and paths marked
**planned** are designed but **not deployed**.

## At a glance

| Layer | As built | Planned |
|---|---|---|
| Network | OPNsense 26.7, three internal zones plus WAN, default-deny, every exception logged and time-limited | Two hosts and their scoped paths (below) |
| Identity | Active Directory `soc.lab` on DC01 (Windows Server 2022) | — |
| Endpoints | Windows 10, Windows 11 (operations foothold and a disposable test endpoint), Ubuntu 24.04, WEB01 web app behind a WAF | — |
| Telemetry | Sysmon (sysmon-modular), PowerShell 4103/4104, Wazuh agents, ModSecurity audit logs, Suricata, OPNsense firewall logs | — |
| Detection | Wazuh 4.14 rules and Splunk 10.4 searches, written as code with must-fire and must-stay-quiet tests in CI | — |
| Response | n8n SOAR, TheHive 5.6 cases, signed Slack approval before any containment | — |
| Threat intelligence | MISP 2.5 with cached OSINT feeds; VirusTotal and AbuseIPDB lookups | **OpenCTI** beside MISP: adversaries, ATT&CK techniques, exploited vulnerabilities |
| Offense | MITRE Caldera 5.3 and Kali, scored purple-team operations OP-001 to OP-005 | **OpenAEV** for repeatable, automatically scored simulations |
| Validation | Blind re-runs, Detection Heartbeat probes, CI tests | Continuous, threat-informed simulation scored in Wazuh |

## Topology

<!-- PICTURE: docs/assets/img/lab/full-topology.svg, generated from network-topology.svg with the
     planned hosts added (dashed, amber). Regenerate both if a host or zone changes. -->

![Full lab topology. OPNsense in front of three zones. MGMT holds Wazuh, Splunk, TheHive with n8n and Redis, MISP, the analyst workstation, and the planned OCTI01 OpenCTI host. TARGET holds DC01, WIN11-OPS01, WIN11-PB026, Windows 10, Ubuntu and WEB01 behind a WAF. ATTACK holds Kali, Caldera and the planned OAEV01 OpenAEV host. The policy panel lists the as-built rules and the planned paths: the collector and analyst to OAEV01, the test endpoint to OAEV01 only during an exercise, OCTI01 to MISP inside MGMT, and an optional OCTI01 to OAEV01 loop only with written approval.](../assets/img/lab/full-topology.svg)

The as-built view, with the history of the 2026-11-09 hardening, is on
[Architecture](architecture.md).

## Hosts

| Zone | Host | IP | Role | Status |
|---|---|---|---|---|
| — | OPNsense | `10.10.1.1` | Firewall, routing, Suricata IDS, DHCP, syslog to Splunk | Built |
| MGMT | Wazuh | `10.10.1.3` | SIEM/XDR: agents, rules, alerts, indexer | Built |
| MGMT | Splunk | `10.10.1.4` | SIEM: hunting, detections D1–D3 | Built |
| MGMT | Analyst workstation | `10.10.1.5` | VMware host (MGMT adapter only), local AI model for triage | Built |
| MGMT | TheHive + n8n + Redis | `10.10.1.6` | Cases, SOAR workflows, duplicate protection | Built |
| MGMT | MISP | `10.10.1.7` | IOC store and cached OSINT feeds | Built |
| MGMT | OCTI01 | `10.10.1.9` | OpenCTI threat-knowledge platform, behind TLS | **Planned** |
| TARGET | DC01 | `10.10.2.3` | Active Directory, DNS, `soc.lab` | Built |
| TARGET | Windows 10 | `10.10.2.4` | Legacy domain endpoint | Built |
| TARGET | Ubuntu 24.04 | `10.10.2.6` | Linux endpoint | Built |
| TARGET | WIN11-PB026 | `10.10.2.8` | Disposable test endpoint, snapshot-reverted; planned OpenAEV target | Built |
| TARGET | WIN11-OPS01 | `10.10.2.9` | Operations foothold, Detection Heartbeat host | Built |
| TARGET | WEB01 | `10.10.2.10` | OWASP Juice Shop behind ModSecurity + OWASP CRS | Built |
| ATTACK | Kali | `10.10.3.3` | Attack tools, test source | Built |
| ATTACK | Caldera | `10.10.3.4` | Adversary emulation | Built |
| ATTACK | OAEV01 | `10.10.3.6` | OpenAEV attack-simulation platform | **Planned** |

## How data moves

![Data flow. Endpoints, AD and Ubuntu, the WEB01 WAF logs, and OPNsense with Suricata all send to Wazuh. OPNsense also sends to Splunk. Wazuh sends alerts and archives to Splunk, and high-severity alerts to the n8n SOAR. n8n enriches with MISP, VirusTotal and AbuseIPDB, opens a TheHive case and asks for a signed human approval in Slack; only an approved request leads to a scoped response.](../assets/img/workflows/data-flow.svg)

The planned platforms add two flows and change none:

- **Scoring:** a read-only collector on the Wazuh host reads alerts from the
  Wazuh indexer and reports, per simulated attack, whether it was prevented,
  detected or missed. It writes only to OpenAEV.
- **Threat context:** OpenCTI imports published MISP events, MITRE ATT&CK
  and the CISA Known Exploited Vulnerabilities list. MISP stays the only
  intelligence source the SOAR pipeline uses to call something a known IOC.

## How detection is proven

The lab treats "we have a rule for that" as a claim that needs evidence.
Each layer below answers a different question.

| Layer | Question it answers | Status |
|---|---|---|
| [Scored operations](../operations/results.md) | What does the SOC catch when a realistic attacker goes through it? | OP-001 to OP-005 done |
| Blind re-run | Do the fixes catch the attack cold, with a decoy in the mix? | OP-004: 4 of 5 techniques found |
| [Detections as code](../detections/index.md) | Does each rule fire on the attack and stay quiet on normal activity? | Runs in CI on every change |
| [Detection Heartbeat](../tools/detection-heartbeat.md) | Do the key detections still fire today? | Four detections, probed every 6 hours |
| Continuous simulation (OpenAEV) | Across the whole technique library, what is prevented, detected, logged or missed this week? | **Planned** |
| Threat-informed selection (OpenCTI) | Are we covered against the adversaries that would target a network like this? | **Planned** |

Why the last two are being added: [Why OpenAEV and OpenCTI](why-openaev-opencti.md).

## Guardrails

- **Default deny.** Every path between zones is explicit, logged, and as
  narrow as one host and one port. Exercise paths are time-limited and
  checked closed afterwards.
- **Humans approve response.** Automation enriches and recommends; a signed
  Slack approval is required before any containment.
- **Non-destructive emulation.** No credential dumping, no ransomware,
  exfiltration only to lab hosts. Attacks run on disposable, snapshotted
  endpoints, never on the domain controller or SOC hosts.
- **Threat intelligence never picks targets.** A scenario generated from
  OpenCTI has no endpoints until a person assigns one and starts it.
- **TLS is verified everywhere,** including where upstream defaults turn it off.
- **No secrets in the repo.** Every push is checked by a secret scan in CI.

## Planned rollout

| Step | Outcome | Proof |
|---|---|---|
| 1 | OAEV01 built; one known technique re-run and scored by hand | Same result as the original operation |
| 2 | The collector scores the same test automatically | Collector result equals the manual result |
| 3 | OCTI01 built; MITRE ATT&CK, CISA KEV and published MISP events loaded | An unpublished internal MISP event is proven **not** imported |
| 4 | First threat-informed test: an adversary chosen in OpenCTI, its safe techniques run in OpenAEV | Per-technique Prevented / Alerted / Logged-only / Missed, recorded against that adversary |
| 5 | Optional automatic loop between OpenCTI and OpenAEV | Only with written approval for a scoped firewall exception, enabled per exercise |
