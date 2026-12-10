"""Markdown and JSON reports."""

from __future__ import annotations

from collections import Counter

from .audit import Audit
from .catalog import roles as role_defs
from .packs import Pick
from .profile import Profile


def audit_summary(audits: dict[str, Audit], profile: Profile) -> dict:
    tiers = Counter(a.tier for a in audits.values())
    return {
        "skills": len(audits),
        "tiers": {t: tiers.get(t, 0) for t in "ABC"},
        "offensive": sum(a.offensive for a in audits.values()),
        "generic_templates": sum(a.generic for a in audits.values()),
        "no_runnable_content": sum(a.runnable_blocks == 0 for a in audits.values()),
        "wrong_query_language": sum(a.wrong_language for a in audits.values()),
        "attack_mismatch": sum(any("mismatch" in f for f in a.mapping_flags) for a in audits.values()),
        "attack_templated": sum(any("templated" in f for f in a.mapping_flags) for a in audits.values()),
        "scripts_high_risk": sum(a.script_risk == "high" for a in audits.values()),
        "scripts_medium_risk": sum(a.script_risk == "medium" for a in audits.values()),
    }


def audit_markdown(audits: dict[str, Audit], profile: Profile, names: list[str] | None = None) -> str:
    s = audit_summary(audits, profile)
    out = [f"# Skill audit for {profile.name}", "",
           f"SIEM `{profile.siem_product}` ({profile.query_language}); available: "
           + ", ".join(sorted(profile.available)), "",
           "| Measure | Skills |", "|---|---|"]
    out += [f"| {k.replace('_', ' ')} | {v} |" for k, v in s.items() if k != "tiers"]
    out += [f"| tier {t} | {n} |" for t, n in s["tiers"].items()]
    out += ["", "Tier A: runnable here as written. Tier B: useful, but needs translation, a missing tool "
            "or missing telemetry. Tier C: no runnable steps or a generic template.", "",
            "| Skill | Tier | Scripts | Reasons |", "|---|---|---|---|"]
    for name in names or sorted(audits):
        a = audits[name]
        reasons = "; ".join(a.reasons(profile)) or "-"
        out.append(f"| `{name}` | {a.tier} | {a.script_risk} | {reasons.replace('|', '/')} |")
    return "\n".join(out) + "\n"


def packs_markdown(packs: dict[str, list[Pick]], audits: dict[str, Audit], profile: Profile,
                   warnings: list[str]) -> str:
    defs = role_defs()
    out = [f"# Role packs for {profile.name}", "",
           f"Up to {profile.max_skills_per_role} skills per role, minimum tier {profile.min_tier}, "
           f"offensive skills {'allowed' if profile.allow_offensive else 'excluded'}. Every role also gets "
           "`soc-environment-context`.", ""]
    for role, picks in packs.items():
        out += [f"## {role}: {defs[role]['title']}", ""]
        if not picks:
            out += ["No skill met the bar for this environment. Write your own for this role.", ""]
            continue
        out += ["| Skill | Tier | Score | Review before use |", "|---|---|---|---|"]
        for p in picks:
            r = "; ".join(audits[p.skill].reasons(profile)) or "-"
            out.append(f"| `{p.skill}`{' (included)' if p.forced else ''} | {p.tier} | {p.score} | {r.replace('|', '/')} |")
        out.append("")
    if warnings:
        out += ["## Warnings", ""] + [f"- {w}" for w in warnings] + [""]
    return "\n".join(out)
