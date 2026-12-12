# Vendored Claude Code skills

Third-party skills copied unmodified from upstream, pinned to a reviewed commit.
Claude Code loads them automatically from `.claude/skills/` when this repo is open.

| Skill | Upstream | Commit | License | Use |
|---|---|---|---|---|
| `security-audit` | [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) (`skills/security-audit`) | `b76cf16b6b6b9d386f37ca15dbc8b4d292c9a7f6` | MIT | Full-codebase security audit. Ask: "run a security audit of this repo". |
| `grill-me` / `grilling` | [mattpocock/skills](https://github.com/mattpocock/skills) (`skills/productivity/`) | `8497ce434abe59d36dc159ef47d46b4f84912c4f` | MIT | Stress-test a plan or design before building. Invoke with `/grill-me`. |

## Review notes

- **security-audit**: network use is limited to the dependency scanner (`deps/scan-deps.cjs`), which queries
  OSV (`api.osv.dev`) and public package registries. `delegate/run-agents.cjs` can spawn other agent CLIs
  only when delegation is explicitly requested. Audit output is written outside the repo by default
  (`~/security-audit-skill/<repo>/run-<N>`); do not commit raw reports without sanitizing them.
- **grill-me / grilling**: instruction-only, no code.
- **Threat-model fallback:** when a repo has no `THREAT-MODEL.md` at a standard path, the audit tools
  fall back to any tracked file named like a threat model, which picks up the skill's own
  `.claude/skills/security-audit/THREAT-MODEL.md` (format docs, not a threat model). Keep a real
  `THREAT-MODEL.md` at the repo root, and run the planner with `--exclude .claude` so the vendored
  skill itself is not audited.
- **archify** was evaluated and not vendored: ~25 MB of mostly minified vendored code, and an update
  notice that directs the agent to fetch remote instructions.

## Updating

Re-copy from upstream at a new commit, review the diff, and update the commit column above.
