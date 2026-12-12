# Why OpenAEV and OpenCTI

<!-- PAGE: Why OpenAEV and OpenCTI
     On the site: https://dotslashtag.github.io/cyber-defense-lab/lab/why-openaev-opencti/
     Menu: The Lab > Why OpenAEV and OpenCTI -->

Both are planned. The designs are written, and the Wazuh collector is built and tested
against simulated servers. Nothing is deployed yet. Where they fit in the lab:
[Full design](full-design.md).

## Where I started

The lab began with one question: *if something bad happens on this network, will I see it?*

So I built the parts a SOC needs. OPNsense splits the network into management, target and
attacker zones. Wazuh and Splunk watch the endpoints, the web app and the firewall. n8n turns
alerts into enriched TheHive cases and asks a human in Slack before any containment. MISP
says whether an IP, domain or hash is already known to be bad.

Then I attacked it in five operations: a loud commodity intrusion, a quiet variant of it,
lateral movement, a detection-engineering loop, and a web attack on WEB01. I graded each step
Prevented, Alerted, Logged-only or Missed. Several misses became new detections (D1–D3, W1,
W5), and OP-004's blind re-run caught four of the five techniques cold.

## Where it gets stuck

- An operation shows how the lab did on one day. Since the first ones, Wazuh and OPNsense
  have been upgraded and the firewall rules have changed. Detection Heartbeat re-tests four
  key detections. I built it after the lab found six Wazuh rules that could never fire and
  two agents that had been silent for weeks. It works, but four probes don't cover the rest
  of the coverage map.
- I score by hand: I read the alerts, decide "detected" and write it up. That works for one
  operation at a time. It won't work for hundreds of techniques, or for re-checking the same
  ones every month.
- I picked the operations' techniques myself. None came from the profile of a real
  adversary, so I can't yet say whether the lab would catch a particular group.
- MISP knows whether an indicator is bad. It can't say which groups target networks like
  this one, which techniques they use, or whether I've tested against those techniques.

## What OpenAEV adds: repeatable tests, scored automatically

OpenAEV is Filigran's open-source breach-and-attack simulation platform. It runs a technique
on an endpoint, states what should happen (the attack should be prevented or detected), and
records what actually happened. A scenario can run again after every change.

Scoring was the gap. OpenAEV ships collectors for other SIEMs. The closest one, for Elastic,
reads Elastic field names that Wazuh alerts don't have, so it would grade every test "Not
Detected". I wrote a small read-only Wazuh collector instead. It links each simulated attack
to the Wazuh alerts it caused, using the implant's unique process name and its process tree.
It falls back to timing only for tests that leave no such marker, or if I switch that on. It
waits out a retry window before it marks a test missed, so a slow Wazuh doesn't produce a
false miss.

Once it runs, I can re-check "did we detect T1059.001?" after every upgrade, rule change or
rebuild, and drift would show up the week it happens.

## What OpenCTI adds: tests chosen by threat

OpenCTI is Filigran's open-source threat-intelligence platform. It holds adversaries,
campaigns, the ATT&CK techniques they use, the vulnerabilities they exploit, and how these
connect.

MISP stays. It remains the source of truth for indicators and the only source the SOAR uses
to decide that an IP is a known threat. OpenCTI will read the published MISP events, add
ATT&CK and CISA's list of exploited vulnerabilities, and supply the context MISP doesn't have.

That changes how I'll choose tests. Instead of "let's try encoded PowerShell", I'll start
from an adversary that goes after Windows and Active Directory, take its techniques, keep the
safe ones that are in scope, run them in OpenAEV and let Wazuh score them. The results go
back into OpenCTI against that adversary. Over time that builds a coverage map tied to real
threats: what is prevented, detected, only logged, or missed.

## The loop

**Threat (OpenCTI) → Test (OpenAEV) → Detect (Wazuh) → Measure (collector) →
Improve (rules, telemetry) → Test again**

It's the loop I already run by hand (build, attack, score, detect, re-run), made repeatable
and aimed at real adversaries.

## What doesn't change

- The zones stay separate. OpenAEV goes in the attacker zone because it orchestrates
  attacks. OpenCTI goes in management, next to MISP. An automatic link between them would
  need the lab's first attacker-to-management firewall rule, so it stays optional, needs
  written approval, and is on only during an exercise.
- Threat intelligence won't choose targets. A scenario built from OpenCTI has no endpoints
  until a person assigns one and starts it.
- Simulations will run only on the disposable WIN11-PB026, never on the domain controller or
  the SOC hosts. The techniques are non-destructive, and there are no Defender exclusions.
- Humans still approve response. Simulated attacks will go through the same SOAR pipeline as
  real alerts, and containment still waits for a signed approval.
- OpenCTI and its MISP connector will verify TLS, although both default to not verifying.

## Where it stands

Done: the designs, the deployment runbooks, and the Wazuh collector, built and tested against
simulated OpenAEV and Wazuh servers. Nothing is deployed.

Next: build the OpenAEV host, re-run one technique from an earlier operation and score it by
hand, then let the collector score the same test. If the two agree, I can trust the
collector, and the rollout on the [full design](full-design.md#planned-rollout) page
continues. What comes after that is on the [Roadmap](../roadmap.md).
