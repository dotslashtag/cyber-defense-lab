# Why OpenAEV and OpenCTI

<!-- PAGE: Why OpenAEV and OpenCTI
     On the site: https://dotslashtag.github.io/cyber-defense-lab/lab/why-openaev-opencti/
     Menu: The Lab > Why OpenAEV and OpenCTI -->

**Status: planned.** The designs are written and the Wazuh collector is built
and tested in isolation. Nothing is deployed yet. Where they fit:
[Full design](ultimate-lab.md).

## Where we started

The lab began with one question: *if something bad happens on this network,
will I see it?*

So I built the parts a SOC needs. OPNsense splits the network into
management, target and attacker zones. Wazuh and Splunk watch the endpoints,
the web app and the firewall. n8n turns alerts into enriched TheHive cases and
asks a human in Slack before any containment. MISP says whether an IP, domain
or hash is already known to be bad.

Then I attacked it. Five scored operations, from a loud commodity intrusion to
a quiet variant, lateral movement and a web attack from outside, each step
graded Prevented, Alerted, Logged-only or Missed. The misses became new
detections, and a blind re-run caught four of the five techniques cold.

## Where it gets stuck

That work holds up, but it doesn't scale.

- **Each operation runs once.** Since the first operations the lab has had
  software upgrades, firewall changes and rebuilt endpoints. Detection
  Heartbeat already re-tests four key detections every six hours; it exists
  because the lab once found six Wazuh rules that could never fire and two
  agents that had been silent for weeks. That proved the idea, but four
  probes don't cover the rest of the coverage map.
- **A person does the scoring.** I read the alerts, decide "detected", and
  write it up. That works for twenty techniques. It won't work for two
  hundred, or for the same twenty every month.
- **The tests are chosen for convenience, not because of a threat.** The
  operations used techniques that were easy to stage. I can't yet say whether
  the lab would catch a particular adversary.
- **MISP answers one kind of question.** It knows whether an indicator is bad.
  It can't say which groups target networks like this one, which techniques
  they use, or whether I've ever tested against those techniques.

## What OpenAEV adds: tests I can repeat, scored automatically

OpenAEV is Filigran's open-source breach-and-attack simulation platform. It
runs a technique on an endpoint, states what should happen (the attack should
be **prevented** or **detected**), and records what actually happened. A
scenario can run again after every change.

The scoring needed work. OpenAEV ships collectors for other SIEMs, and the
closest one, for Elastic, reads Elastic field names that Wazuh alerts don't
have, so it would grade everything "Not Detected". I wrote a small read-only
Wazuh collector instead. It matches each simulated attack to the Wazuh alerts
it caused, using the implant's unique process name and its process tree. It
doesn't guess from timing alone unless that is switched on, and it doesn't
mark a test failed before Wazuh has had time to catch up.

With it, "did we detect T1059.001?" stops being a write-up and becomes a check
that runs after every upgrade, rule change or rebuild. Drift shows up the week
it happens.

## What OpenCTI adds: tests chosen by threat

OpenCTI is Filigran's open-source threat-intelligence platform. It holds
adversaries, campaigns, the ATT&CK techniques they use, the vulnerabilities
they exploit, and how these connect.

It doesn't replace MISP. MISP stays the source of truth for indicators and the
only intelligence the SOAR pipeline trusts. OpenCTI reads the published MISP
events, adds ATT&CK and CISA's list of exploited vulnerabilities, and supplies
the context MISP doesn't have.

That changes how tests are chosen. Instead of "let's try encoded PowerShell",
I start from an adversary that goes after Windows and Active Directory, take
its techniques, keep the safe ones that are in scope, run them in OpenAEV, and
let Wazuh score them. The results are recorded in OpenCTI against that
adversary. Over time this builds a coverage map tied to real threats: what is
prevented, detected, only logged, or missed.

## The loop

**Threat (OpenCTI) → Test (OpenAEV) → Detect (Wazuh) → Measure (collector) →
Improve (rules, telemetry) → Test again**

It is the same loop the lab already runs by hand, from build, attack and score
to detect and re-run, made repeatable and pointed at real adversaries.

## What doesn't change

- **Zones stay separate.** OpenAEV goes in the attacker zone, because it is an
  attack orchestrator. OpenCTI goes in management, next to MISP. An automatic
  link between them would need the lab's first attacker-to-management firewall
  rule, so it stays optional, needs written approval, and is enabled only
  during an exercise.
- **Threat intelligence never chooses targets.** A scenario generated from
  OpenCTI has no endpoints until a person assigns one and starts it.
- **Tests stay safe.** Simulations run only on a disposable, snapshot-reverted
  endpoint, never on the domain controller or the SOC hosts. Only
  non-destructive techniques, and no Defender exclusions.
- **Humans approve response.** Simulated attacks will go through the same SOAR
  pipeline as real alerts, and containment still waits for a signed approval.
- **TLS is verified everywhere,** including the places where the upstream
  defaults turn verification off.

## Where it stands

- **Done:** designs, deployment runbooks, and the Wazuh collector, built and
  tested against simulated OpenAEV and Wazuh servers.
- **Not done:** nothing is deployed.
- **Next:** build the OpenAEV host, re-run one technique from an earlier
  operation and score it by hand, then let the collector score the same test.
  If the two agree, the collector can be trusted, and the rollout on the
  [full design](ultimate-lab.md#planned-rollout) page continues.
