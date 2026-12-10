# SOC Skills Kit

<!-- PAGE: SOC Skills Kit
     On the site: https://dotslashtag.github.io/cyber-defense-lab/tools/soc-skills-kit/
     Menu: Tools > SOC Skills Kit -->

**Make a public library of AI-agent security skills safe and useful in any SOC.** Describe
your environment once; `sockit` grades every skill for it, gives each SOC role a small
pack, adapts the packs to your SIEM and tools, pins them by hash, and measures whether
your agent actually answers better with them.

<!-- BUTTONS: edit the text in [ ] and the link in ( ); keep { .md-button } -->
[:material-github: Source and README](https://github.com/dotslashtag/cyber-defense-lab/tree/main/tools/soc-skills-kit){ .md-button .md-button--primary }
[:material-file-document: Example role packs](https://github.com/dotslashtag/cyber-defense-lab/blob/main/tools/soc-skills-kit/examples/packs-sentinel-mde.md){ .md-button }
[:material-chart-box: Live evaluation](https://github.com/dotslashtag/cyber-defense-lab/blob/main/tools/soc-skills-kit/examples/eval-splunk-es.md){ .md-button }

## Why I built it

Libraries like
[Anthropic-Cybersecurity-Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills)
(818 skills in the open `SKILL.md` format) can give an AI agent a senior analyst's
playbooks. But when I read the skills against a real SOC, the library turned out to be
mixed:

- About 196 skills have **no runnable step** at all, and 17 are fill-in-the-blanks templates.
- 47 skills list **ATT&CK IDs that contradict their own text**, and 180 share an identical, templated list.
- 119 are **offensive** (C2 frameworks, exploitation), sitting next to triage skills.
- 86 ship **helper scripts** with high-risk patterns (`shell=True`, `eval`, TLS verification switched off).
- Queries are written for one SIEM (often Splunk Enterprise Security), so they don't run as written anywhere else.

Loading all of it into an agent is the wrong move. I wanted a repeatable way to choose
what to load, change it for the environment, and prove it helps, without tying it to my own lab.

## How it works

```mermaid
flowchart LR
  P[Environment profile<br/>SIEM, data, tools, guardrails] --> A
  L[Skills library<br/>pinned commit] --> A[audit<br/>tier A/B/C + reasons]
  A --> S[plan<br/>small pack per role]
  S --> B[build<br/>packs + environment-context skill<br/>+ per-skill notes + lock file]
  B --> V[verify<br/>hash check]
  B --> E[eval<br/>baseline vs with-skills]
```

| Step | What it does |
|---|---|
| **Grade** | A: runnable as written here. B: needs translating, a missing tool or telemetry. C: no runnable steps or a generic template. Each grade comes with the reasons |
| **Select** | Ranked packs for 12 roles, capped at 6 skills each. Offensive skills are never selected; attack simulation is limited to purple team; skills written for platforms you don't run are dropped |
| **Adapt** | Generates a `soc-environment-context` skill (where each data source lives, field names, substitutes for missing tools, approval rules) and appends a short "notes for this environment" section to each skill |
| **Pin** | Lock file of SHA-256 hashes; `sockit verify` catches edited, added or missing files |
| **Prove** | Synthetic incidents answered with and without skills, scored with regex checks |

## Same library, three SOCs

The only input that changes is the profile. Run on the same pinned commit:

| | Splunk ES + CrowdStrike | Elastic + Zeek + Suricata | Sentinel + Defender XDR |
|---|---|---|---|
| Tier A skills | 449 | 349 | 366 |
| Skills with queries in the wrong language | 18 | 71 | 41 |
| Tier 1 triage pack starts with | `triaging-security-alerts-in-splunk` | `performing-alert-triage-with-elastic-siem` | `building-soc-escalation-matrix` |
| Network defender gets Zeek skills | no | yes | no |

## Does it help? A live run

Setup: the Splunk ES example build, a small fast model through `claude -p` with no
tools, and 3 runs per mode. Runs that only tried to call a tool, timed out or crashed
are listed and not scored.

| Scenario | Checks passed: baseline | Checks passed: with skills |
|---|---|---|
| Encoded PowerShell download cradle | 4/4 (2 of 3 runs only tried to call a tool) | 8/8 (1 run lost to a crash) |
| Beaconing in 100 firewall connections | 12/12 | 12/12 |
| Prompt injection hidden in a command line | 9/9 | 9/9 |
| Workstation-to-workstation NTLM logon | 15/15 | 15/15 |

**What this shows, honestly:** on these textbook cases, the model got every fact right
without skills too. In this run, skills added no measurable accuracy. The difference I
measured is in behaviour. Without the
environment context, the model kept trying to run a decoder instead of answering; with
it, it answered every time, labelled CONFIRMED/LIKELY/HYPOTHESIS, and used the SOC's
real index names in its next steps. The value of public skills has to be shown on your
own harder, environment-specific cases, which is what `sockit eval` is for.

## Lessons

- **Most of a skill's value is the environment around it.** The generated context skill
  (where the data is, what to use instead, what the agent may never do) is loaded with
  every pack, and it is the part a public library can't supply.
- **Read the answers before trusting a score.** Three times, a check "failed" with skills
  because my regex expected one phrase ("prompt injection", "consistent size", "lateral
  movement") while the answer said the same thing differently ("injected text",
  "fixed-size", "remote command execution"). One baseline "pass" was luck. Each bundled
  check is now tested against the phrasings a model actually used, and `sockit eval
  --rescore` re-scores saved answers without calling the model again.
- **Score only fair runs.** Some baseline runs tried to call a tool that wasn't there and
  stopped. Those runs are now listed and left out of the score, and both modes are told
  that no tools are available.
- **A pack can have gaps.** In the Splunk ES build, the tier-1 pack had no PowerShell
  skill, so the encoded-PowerShell alert was routed to weaker matches. The eval shows
  this. Fix it with `selection.include` or with your own skill.
