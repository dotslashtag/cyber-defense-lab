# Cyber Defense Lab: full design

<!-- PAGE: Cyber Defense Lab: full design
     On the site: https://dotslashtag.github.io/cyber-defense-lab/lab/full-design/
     Menu: The Lab > Full design -->

The lab on one page: zones, hosts, data flows, how I prove detections work, and what comes
next. Anything marked Planned is designed but not deployed.

## At a glance

| Layer | As built | Planned |
|---|---|---|
| Network | OPNsense 26.7, three internal zones plus WAN, default deny; exercise exceptions are logged and turned off afterwards | Two hosts and their firewall rules (below) |
| Identity | Active Directory `soc.lab` on DC01 (Windows Server 2022) | |
| Endpoints | Windows 10, Windows 11 (an operations foothold and a disposable test endpoint), Ubuntu 24.04, the WEB01 web app behind a WAF | |
| Telemetry | Sysmon (sysmon-modular), PowerShell 4103/4104, Wazuh agents, ModSecurity audit logs, Suricata, OPNsense firewall logs | |
| Detection | Wazuh 4.14 rules, Sigma rules and Splunk 10.4 searches kept as code; the Wazuh and Sigma rules have must-fire and must-stay-quiet tests in CI | |
| Response | n8n SOAR, TheHive 5.6 cases, a signed Slack approval before any containment | |
| Threat intelligence | MISP 2.5 with cached OSINT feeds; VirusTotal and AbuseIPDB lookups | OpenCTI beside MISP: adversaries, ATT&CK techniques, exploited vulnerabilities |
| Offense | MITRE Caldera 5.3 and Kali; scored operations OP-001 to OP-005 | OpenAEV for repeatable simulations, scored automatically |
| Validation | OP-004's blind re-run, Detection Heartbeat (verified on one host), CI tests | Repeated simulations chosen from threat intelligence and scored in Wazuh |

## Topology

<!-- PICTURE: docs/assets/img/lab/full-topology.svg, generated from network-topology.svg with the
     planned hosts added (dashed, amber). Regenerate both if a host or zone changes. -->

![Full lab topology. OPNsense in front of three zones. MGMT holds Wazuh, Splunk, TheHive with n8n and Redis, MISP, the analyst workstation, and the planned OCTI01 OpenCTI host. TARGET holds DC01, WIN11-OPS01, WIN11-PB026, Windows 10, Ubuntu and WEB01 behind a WAF. ATTACK holds Kali, Caldera and the planned OAEV01 OpenAEV host. The policy panel lists the as-built rules and the planned paths: the collector and analyst to OAEV01, the test endpoint to OAEV01 only during an exercise, OCTI01 to MISP inside MGMT, and an optional OCTI01 to OAEV01 loop only with written approval.](../assets/img/lab/full-topology.svg)

The as-built view, with the story of the 2026-11-09 hardening, is on
[Architecture](architecture.md).

## Hosts

| Zone | Host | IP | Role | Status |
|---|---|---|---|---|
| Edge | OPNsense | `10.10.1.1` | Firewall, routing, Suricata IDS, DHCP, syslog to Splunk | Built |
| MGMT | Wazuh | `10.10.1.3` | SIEM/XDR: agents, rules, alerts, indexer | Built |
| MGMT | Splunk | `10.10.1.4` | SIEM: hunting, detections D1–D3 | Built |
| MGMT | Analyst workstation | `10.10.1.5` | VMware host (MGMT adapter only), local AI model for triage | Built |
| MGMT | TheHive + n8n + Redis | `10.10.1.6` | Cases, SOAR workflows, duplicate protection | Built |
| MGMT | MISP | `10.10.1.7` | IOC store and cached OSINT feeds | Built |
| MGMT | OCTI01 | `10.10.1.9` | OpenCTI threat-intelligence platform, behind TLS | Planned |
| TARGET | DC01 | `10.10.2.3` | Active Directory, DNS, `soc.lab` | Built |
| TARGET | Windows 10 | `10.10.2.4` | Legacy domain endpoint | Built |
| TARGET | Ubuntu 24.04 | `10.10.2.6` | Linux endpoint | Built |
| TARGET | WIN11-PB026 | `10.10.2.8` | Disposable test endpoint; planned OpenAEV target | Built |
| TARGET | WIN11-OPS01 | `10.10.2.9` | Operations foothold; Detection Heartbeat test host | Built |
| TARGET | WEB01 | `10.10.2.10` | OWASP Juice Shop behind ModSecurity + OWASP CRS | Built |
| ATTACK | Kali | `10.10.3.3` | Attack tools, test source | Built |
| ATTACK | Caldera | `10.10.3.4` | Adversary emulation | Built |
| ATTACK | OAEV01 | `10.10.3.6` | OpenAEV attack-simulation platform | Planned |

## How data moves

![Data flow. Endpoints, AD and Ubuntu, the WEB01 WAF logs, and OPNsense with Suricata all send to Wazuh. OPNsense also sends to Splunk. Wazuh sends alerts and archives to Splunk, and high-severity alerts to the n8n SOAR. n8n enriches with MISP, VirusTotal and AbuseIPDB, opens a TheHive case and asks for a signed human approval in Slack; only an approved request leads to a scoped response.](../assets/img/workflows/data-flow.svg)

The planned platforms add two flows and leave the existing ones as they are. A read-only
collector on the Wazuh host will read alerts from the Wazuh indexer and tell OpenAEV, for
each simulated attack, whether it was prevented, detected or missed. It writes only to
OpenAEV. OpenCTI will import published MISP events, MITRE ATT&CK and CISA's Known Exploited
Vulnerabilities list. It adds context only: MISP stays the only source the SOAR uses to
decide that an IP is a known threat.

## How detection is proven

I treat "we have a rule for that" as a claim that needs evidence.

| Layer | Question it answers | Status |
|---|---|---|
| [Scored operations](../operations/results.md) | What does the SOC catch when someone attacks it the way a real intruder would? | OP-001 to OP-005 done |
| Blind re-run | Do the fixes catch the attack cold, with a decoy in the mix? | OP-004: 4 of 5 techniques found |
| [Detections as code](../detections/index.md) | Does each rule fire on the attack and stay quiet on normal activity? | Wazuh and Sigma tests run in CI on every push |
| [Detection Heartbeat](../tools/detection-heartbeat.md) | Do the key detections still fire today? | Four detections verified end to end on one host; a 6-hour schedule is next |
| Continuous simulation (OpenAEV) | Across the technique library, what is prevented, detected, logged or missed this week? | Planned |
| Threat-informed selection (OpenCTI) | Would the lab catch the adversaries that target networks like this one? | Planned |

Why I'm adding the last two: [Why OpenAEV and OpenCTI](why-openaev-opencti.md).

## Guardrails

- Traffic between zones is denied unless a rule allows it. Exercise exceptions are logged
  and turned off afterwards.
- Automation enriches and recommends. Containment needs a signed approval in Slack.
- Operations are non-destructive: no credential dumping, no real data, no ransomware.
- The OpenAEV agent will go only on the disposable WIN11-PB026, never on the domain
  controller or the SOC hosts.
- Threat intelligence won't pick targets. A scenario built from OpenCTI has no endpoints
  until a person assigns one and starts it.
- OpenCTI and its MISP connector will verify TLS, although both default to not verifying.
- Every push and pull request runs a secret scan (gitleaks) in CI.

## Planned rollout

| Step | Outcome | Proof |
|---|---|---|
| 1 | OAEV01 built; one known technique re-run and scored by hand | Same result as the original operation |
| 2 | The collector scores the same test automatically | Collector result equals the manual result |
| 3 | OCTI01 built; MITRE ATT&CK, CISA KEV and published MISP events loaded | An unpublished internal MISP event is shown not to be imported |
| 4 | First threat-informed test: an adversary chosen in OpenCTI, its safe techniques run in OpenAEV | Per-technique Prevented / Alerted / Logged-only / Missed, recorded against that adversary |
| 5 | Optional automatic loop between OpenCTI and OpenAEV | Only with written approval for a scoped firewall exception, turned on per exercise |
