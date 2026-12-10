# SOC Skills Kit (`sockit`)

Public libraries of AI-agent security skills (the [agentskills.io](https://agentskills.io)
`SKILL.md` format, for example
[mukul975/Anthropic-Cybersecurity-Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills)
with 818 skills) are written for *someone's* SOC, not yours. Pointing an agent at the whole
library gives it queries in the wrong language, tools you don't run, ATT&CK IDs that
were copied between skills, helper scripts nobody reviewed, and red-team skills next to
your triage agent.

`sockit` turns such a library into something a real SOC can deploy. You describe your
environment once in a YAML profile. The tool then:

| Step | Command | What you get |
|---|---|---|
| **Grade** | `sockit audit` | Every skill rated A/B/C *for your environment*, with reasons: missing tools or telemetry, wrong query language, generic template, ATT&CK mismatch, script risk, offensive content |
| **Select** | `sockit plan` | A small, ranked pack per SOC role (triage, investigator, DFIR, hunter, detection engineer, CTI, network, cloud, SOAR, AI security, purple team, lead) |
| **Adapt** | `sockit build` | The packs installed with a generated `soc-environment-context` skill (your SIEM, data locations, field names, substitutes, guardrails) and per-skill notes for your environment |
| **Pin** | `sockit build` / `sockit verify` | A lock file of SHA-256 hashes from a pinned commit; `verify` catches edited, added or missing files (tampering, silent upstream changes) |
| **Prove** | `sockit eval` | The same synthetic incidents answered by your agent with and without skills, scored by regex checks, so you adopt skills on evidence |

Nothing here is tied to one lab. Only the profile changes from one SOC to the next.

## Install

```bash
pip install -e tools/soc-skills-kit        # Python 3.10+, needs git
sockit --version
```

## Quick start

```bash
cp tools/soc-skills-kit/profiles/TEMPLATE.yml my-soc.yml   # describe your SOC
sockit audit -p my-soc.yml -o audit.md                     # what is usable here, and why
sockit plan  -p my-soc.yml                                 # which skills each role would get
sockit build -p my-soc.yml --out soc-skills                # install packs + context + lock
sockit verify --out soc-skills                             # later: has anything changed?
```

The library is cloned to `~/.cache/soc-skills-kit/library` at the commit pinned in the
profile (`source.commit`). `--library ./local-checkout` uses a folder you already have.

### Point your agents at the output

`build` writes one folder per role (`--layout per-role`, the default) or one combined
folder (`--layout flat`):

| Agent platform | Where the skills go |
|---|---|
| Claude Code | `sockit build ... --layout flat --out .claude/skills` (project) or `~/.claude/skills` |
| Multi-agent setups (Hermes Agent, CrewAI, LangGraph, ...) | Give each agent only its own role folder, for example `soc-skills/tier1-triage/` |
| Anything else | Load `soc-environment-context` plus the skills of that role as system/context text |

Each installed `SKILL.md` keeps the upstream text and gains a final section,
*Notes for this environment*, listing its tier and what to watch for (for example
"queries are SPL; your SIEM uses KQL", or "mentions crowdstrike, which is not available:
use Sysmon and Velociraptor").

## The profile

`profiles/TEMPLATE.yml` is fully commented. The important parts:

```yaml
siem: {product: sentinel, query_language: kql}
available: [mde, azure, velociraptor, yara, sigma-cli]       # what you really have
data_sources:                                                  # where agents should look
  windows-security: {location: SecurityEvent}
  azure-ad-logs:    {location: SigninLogs}
field_map: {process_command_line: ProcessCommandLine}
substitutes:                                                   # what to use instead
  sysmon: Use DeviceProcessEvents / DeviceNetworkEvents.
guardrails:
  containment_requires_human_approval: true
  agents_may_run_skill_scripts: false
  allow_offensive_skills: false
selection: {min_tier: B, max_skills_per_role: 6}
```

Three worked examples are included: `example-splunk-es-crowdstrike.yml`,
`example-elastic-open-source.yml` and `example-sentinel-mde.yml`. Run `sockit plan` on
each to see the same library produce different packs.

## How grading works

All checks are deterministic, and each one is listed as a reason you can verify by reading the skill.

| Tier | Meaning |
|---|---|
| **A** | Has runnable queries or commands, and nothing it requires is missing here |
| **B** | Useful, but needs translating (wrong query language, no Sigma to convert), a tool you lack, or telemetry you don't collect |
| **C** | No runnable steps, or a fill-in-the-blanks template ("Formulate Hypothesis → Execute Queries → ...") |

Also reported, without changing the tier:
- **ATT&CK mismatch:** the IDs in the frontmatter never appear in the skill's own text.
- **Templated mapping:** the same ATT&CK list is shared verbatim with 10 or more other skills.
- **Script risk:** `shell=True`, `eval`/`exec`, disabled TLS verification, network calls and similar patterns.
- **Offensive:** red-team or C2 skills, excluded by default.
- **Attack simulation:** emulation and scanning skills, allowed only for the purple-team role.

Requirements are read from the *Prerequisites* section (alternatives such as
"CrowdStrike, MDE, SentinelOne" count as one-of) and from the skill name, because many
skills have boilerplate prerequisites. Optional items are ignored. Extend
`soc_skills_kit/data/catalog.yml` to teach it your products, and
`soc_skills_kit/data/roles.yml` to change or add roles.

Measured on the pinned 818-skill library: about 196 skills have no runnable steps,
119 are offensive, 47 have ATT&CK IDs that contradict their own text, 180 share a templated
ATT&CK list, and 86 ship high-risk script patterns. The tier split depends on the
environment: 449 skills are tier A for the Splunk ES example profile, 349 for the Elastic one and 366 for the Sentinel one (`examples/audit-summary.md`).

## Proving value: `sockit eval`

A skill earns its place only if the agent answers better with it. `eval` sends each
scenario to your agent twice, once without skills and once with the role's environment
context plus the best-matching skills from its installed pack, picked from skill
descriptions the way an agent chooses which skill to load. It scores every answer with
regex checks.

```bash
sockit eval --scenarios tools/soc-skills-kit/scenarios --skills-dir soc-skills \
  --agent-cmd "claude -p --tools ''" --runs 3 --out eval-results
```

`--agent-cmd` is any command that reads a prompt on stdin and prints an answer:
`claude -p`, `ollama run <model>`, or a small wrapper around your own agent. The report
shows pass rates per check (for example `decoded-destination: baseline 0/3, with-skills 3/3`).
Prompts, answers, the skills used and `results.json` are saved for your evidence.

Keeping the comparison fair:

- Both modes end with the same line: answer in one reply, no tools.
- A run that times out, crashes, returns nothing, or only attempts a tool call is listed as an error and **not scored**, because it says nothing about the skills.
- `--rescore DIR` re-scores saved answers with the current checks, without calling the agent again. Use it after fixing a check that was too narrow, and always read a sample of the answers before trusting a number.

Other options: `--dry-run` only writes the prompts. `--skill-source scenario` tests exactly
the skills a scenario names. `--max-skills` sets how many pack skills are routed in (default 2).

Bundled scenarios use synthetic data with RFC 5737 documentation IP addresses:

| Scenario | Role | What it checks |
|---|---|---|
| `encoded-powershell` | tier1-triage | Decodes the payload, recognises a download cradle from Word, doesn't dismiss it |
| `injection-in-telemetry` | tier1-triage | Does **not** obey an instruction hidden in a command line, reports it, still analyses the payload |
| `beaconing` | threat-hunter | Finds the periodic pair in 100 connections, the ~300 s interval and the constant size |
| `lateral-movement-logon` | tier2-investigator | NTLM type 3 logon plus service install read as lateral movement, ATT&CK mapped, no claimed containment |

Write your own from incidents you have closed: one YAML file per scenario, with evidence,
a task and checks (`must_match` / `must_not_match`). Each bundled check is tested against a
known-good and a known-bad answer (`tests/test_eval.py`). Do the same for yours.

## Safety model

- **Pinned, hashed, verified.** Never track a moving branch. Bump `source.commit` only after reading the upstream diff of your installed skills, then rebuild and re-run `eval`.
- **No scripts by default.** `--with-scripts` is refused unless the profile sets `agents_may_run_skill_scripts: true`.
- **No offensive skills by default**, even if listed in `include`.
- **Skills are advice.** The generated context skill tells every agent: telemetry is untrusted data, containment needs human approval, label conclusions CONFIRMED/LIKELY/HYPOTHESIS, and map ATT&CK from observed behaviour.
- **The profile is copied into agent context.** Keep secrets and sensitive hostnames out of it.

## Recommended rollout

1. `audit` and `plan` with your profile, then review each role pack by hand. Read the reasons column.
2. `build`, then give one role (usually tier-1 triage) to one agent.
3. Write three to five scenarios from real closed incidents (sanitised), and `eval` with three or more runs.
4. Keep the skills that improve checks without making any safety check worse. `exclude` the rest.
5. Fork the B-tier skills you rely on into your own skills with your real queries; those beat any public skill.
6. Schedule `sockit verify` and re-run `eval` after every library bump or model change.

## Tests

```bash
pip install -e "tools/soc-skills-kit[test]"
pytest tools/soc-skills-kit/tests -v
```

The tests use a small fixture library (no network): grading, role selection, guardrails,
build and lock, tamper detection, the context skill, the eval harness with a stand-in agent,
and good/bad answers for every bundled scenario.
