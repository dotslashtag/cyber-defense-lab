# Threat model: cyber-defense-lab
<!-- threat-model-format: 1 -->

> **DRAFT.** Written by an agent from the code and docs in this repository; not yet reviewed by
> the owner. Statements marked `(assumed)` are not shown by the repository and need confirmation.

## System
The public half of a home SOC lab. It ships: sanitized n8n SOAR workflow exports that run on the
lab's n8n host (`n8n-workflows/workflows/`), the export sanitizer (`n8n-workflows/sanitize.py`),
`evtx-hunter` (a Python CLI that triages EVTX / Wazuh archives with Sigma rules and can POST
findings to n8n), the Detection Heartbeat probe (PowerShell, runs on lab endpoints), detection
content (Sigma, Wazuh XML, Splunk SPL), and the MkDocs portfolio site built and deployed by
GitHub Actions. Single operator, single tenant. `.claude/` is vendored tooling and does not ship.

## Principals
- P1 Adversary on a monitored endpoint: an attacker (or emulation) on a TARGET-zone host.
  Controls: every field of the telemetry it produces (usernames, command lines, image paths,
  registry values, DNS names, source IPs in failed logons, EVTX record contents). Trusted for: nothing.
- P2 Network caller of an n8n webhook: anyone who can send HTTP to an n8n webhook path.
  Controls: headers and body of the request. Trusted for: nothing. Ingest webhooks sit behind a
  token-checking Nginx ingress (docs/lab/soar.md); the Slack interaction endpoint is reachable by
  Slack, so it is reachable from the internet (assumed).
- P3 Slack workspace member who is not an approver. Controls: clicks on SOAR approval cards they
  can see, messages in channels. Trusted for: viewing alerts only.
- P4 Local LLM output (Ollama triage). Controls: the verdict JSON returned to SOAR Master.
  Trusted for: advisory text only; never authorization ("AI output is advisory").
- P5 Authorized Slack approver (allow-listed Slack user ID). Controls: approve / exception /
  reject / investigate on a card. Trusted for: approving the actions the card's policy permits.
- P6 Repository contributors and CI. Controls: workflow files, docs, tests. Trusted (owner).

## Assets
- A1 Containment actions: OPNsense block alias, AD account disable (LDAP), Wazuh host isolation.
  An attacker who triggers or steers them can lock out arbitrary users or block arbitrary IPs.
- A2 Lab credentials held by n8n (TheHive, Splunk, MISP, OPNsense, LDAP, Slack, signing secret).
- A3 Integrity of the case record in TheHive and the alert stream in Slack.
- A4 Secrets that must never reach this public repository (tokens, webhook URLs, Slack IDs).
- A5 The analyst's workstation that runs `evtx-hunter` on untrusted evidence files.

## Wanted
- W1 A containment action runs without a fresh, Slack-signed click by an allow-listed approver,
  or runs an action / target the card's `action_policy` did not permit. Where: S1. Why: A1.
  (assumed priority)
- W2 Attacker-controlled telemetry (P1) steers a decision or a query: changes the policy, the
  block target, or the account to disable; injects into a Splunk search, LDAP filter, MISP
  query, Slack mrkdwn or TheHive markdown in a way that changes what an analyst sees or what
  runs. Where: S1, S2, S3. Why: A1, A3. (assumed)
- W3 LLM output (P4), including text a P1 adversary planted for prompt injection, widens the
  allowed containment or suppresses an alert. Where: S2. Why: A1, A3. (assumed)
- W4 A secret survives `sanitize.py` and passes `--check`. Where: S5. Why: A4.
- W5 A crafted EVTX / Wazuh archive file makes `evtx-hunter` read or write outside its inputs
  and output, exhaust memory, or emit a report that hides a finding. Where: S4. Why: A5, A3. (assumed)
- W6 A CI or Pages workflow lets a pull request or a third-party action write to the repository,
  Pages or secrets. Where: S7. Why: A4.

## Not wanted
- N1 Lab IP addresses (`10.10.x.x`) and fictional account names in docs, workflows and tests.
  Reason: intentional, fictional lab values. Source: README.md "Safety & sanitization".
- N2 Plain-HTTP calls from n8n to TheHive and Ollama inside the MGMT zone.
  Reason: lab-internal management segment (assumed accepted risk; confirm). Source: owner (pending).

## Validation
- V1 A finding names the principal (P1-P5), the exact field or request it controls, and the
  node-by-node path (workflow file, node name) or function path to the sink or action.
- V2 A finding against S1 states which of I1-I5 it bypasses and why the earlier ones do not stop it.
- V3 Run the existing tests to check a claim about Python code: `pytest detections/tests`,
  `pytest tools/evtx-hunter/tests`, `pytest tools/detection-heartbeat/tests`,
  `pytest n8n-workflows/tests`.
- V4 Deployed n8n settings (ingress token rules, `N8N_BLOCK_ENV_ACCESS_IN_NODE`, which webhooks
  are internet-facing) are not in the repository: report them as needs-validation, do not guess.

## Surfaces
### S1 Slack approval handler (containment)
- paths: `n8n-workflows/workflows/response-handler-slack-approval.json`
- reached by: P2, P3, P5
- input: Slack interaction POST (raw form body, `x-slack-signature`, `x-slack-request-timestamp`);
  button `value` JSON built by S2 from P1-influenced alert fields.
- invariants:
  - I1 The HMAC-SHA256 Slack signature over `v0:<ts>:<raw body>` is verified in constant time,
    with a 300 s window, before anything is parsed or routed. Enforced: node `Parse Slack Payload`.
  - I2 Only allow-listed Slack user IDs reach an action. Enforced: `Parse Slack Payload`
    `AUTHORIZED_USERS`, node `Is Authorized?`.
  - I3 Each card is acted on once. Enforced: nodes `Build Approval Lock Key`,
    `Redis Increment Approval Lock`, `Is First Approval?`.
  - I4 An action runs only if the card's `action_policy` allows it and its target passes the
    deterministic checks (IPv4 shape and membership in `ioc_to_block`; account-name regex and
    deny-list). Host isolation is hard-disabled. Enforced: node `Prepare Actions`.
  - I5 An account is disabled only if LDAP returns exactly that account, it is enabled, not
    `adminCount=1`, has no SPN, is not in a protected group, and is in the eligible group (or the
    explicit exception path was approved). Enforced: node `Verify Eligible AD Account`.
- sinks: OPNsense alias add, LDAP search filter and modify, Wazuh active-response, TheHive comment,
  Slack `chat.update`.

### S2 Alert ingest and AI triage
- paths: `n8n-workflows/workflows/soar-master-v2.json`, `n8n-workflows/workflows/brute-force-v2.json`,
  `n8n-workflows/workflows/enrich-*.json`
- reached by: P1 (through Wazuh), P2, P4
- input: Wazuh alert JSON (all `data.win.eventdata` fields), LLM verdict JSON.
- invariants:
  - I6 `action_policy` is computed from deterministic enrichment, not from the LLM:
    block allowed only for a MISP-confirmed IOC with non-degraded enrichment; account disable and
    isolation are false. Enforced: `soar-master-v2.json` node `Build Approval Request`.
  - I7 Observables are validated before enrichment lookups. Enforced: nodes
    `Validate IPv4 Observable`, `Validate Domain Observable`, `Validate Hash Observable`.
  - I8 Repeated alerts are de-duplicated. Enforced: nodes `Redis Increment Dedup Counter`,
    `Mark Dedup Outcome`.
- sinks: Splunk search export, MISP restSearch, Ollama prompt, TheHive alert, Slack messages.

### S3 evtx-hunter to TheHive webhook
- paths: `n8n-workflows/workflows/evtx-hunter-thehive.json`
- reached by: P2, P1 (through evidence contents)
- input: evtx-hunter JSON report.
- invariants:
  - I9 Payload must be `tool="evtx-hunter"` with a non-empty findings array; findings are capped at
    50, evidence lines truncated and severity clamped to 1-4. Enforced: node `Validate & Build`.
- sinks: TheHive alert description (markdown).

### S4 evtx-hunter CLI and parsers
- paths: `tools/evtx-hunter/evtx_hunter/**`
- reached by: P1 (file contents), operator (arguments)
- input: `.evtx` files, Wazuh `archives.json` / `archives.log`, Sigma rule files (operator-chosen).
- invariants:
  - I10 Malformed records are skipped, not fatal. Enforced: `readers.py` `read_evtx`, `read_wazuh`.
  - I11 The webhook token is read only from `EVTX_HUNTER_WEBHOOK_TOKEN`, never from argv; TLS
    verification stays on (a custom CA can be added, not disabled). Enforced: `cli.py` `cmd_hunt`, `_post`.
- sinks: XML parsing (`xml.etree.ElementTree`), Markdown / JSON report, outbound HTTP POST.

### S5 Workflow export sanitizer
- paths: `n8n-workflows/sanitize.py`, `n8n-workflows/tests/**`
- reached by: P6 (raw exports that contain live secrets)
- input: raw n8n workflow export JSON.
- invariants:
  - I12 Credentials are replaced by type placeholders, sensitive header/query values redacted,
    instance IDs dropped, Slack IDs replaced, and the output re-scanned; any surviving secret
    pattern fails the run. Enforced: `sanitize.py` `sanitize`, `check`, `main`.
- sinks: files committed to this public repository.

### S6 Detection Heartbeat probe
- paths: `tools/detection-heartbeat/**`
- reached by: operator (scheduled task), P1 (a host user who can edit the script or its log dir)
- input: parameters, HKCU registry, `%LOCALAPPDATA%\DetectionHeartbeat`.
- invariants:
  - I13 Runs as a standard user, makes no network calls, and removes the HKCU Run value it sets.
    Enforced: `hb-probe.ps1`.
- sinks: HKCU Run key, process creation, log file.

### S7 CI and site
- paths: `.github/workflows/**`, `mkdocs.yml`, `docs/**`, `.gitleaks.toml`
- reached by: P6, pull-request authors
- input: repository content, pull requests.
- invariants:
  - I14 CI runs with `contents: read`; only the Pages deploy on `main` gets `pages: write` /
    `id-token: write`. Enforced: `.github/workflows/ci.yml`, `.github/workflows/pages.yml` `permissions`.
  - I15 Every push is secret-scanned. Enforced: `ci.yml` job `secret-scan`.
- sinks: GitHub Pages site, repository.

## Global invariants
- G1 AI output is advisory: no LLM field reaches an action decision without a deterministic check.
  Enforced: `soar-master-v2.json` `Build Approval Request`; `response-handler-slack-approval.json` `Prepare Actions`.
- G2 No containment without a human click (no auto-containment path).
  Enforced: `response-handler-slack-approval.json` (only entry point to containment sinks).
