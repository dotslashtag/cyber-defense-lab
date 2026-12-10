"""Rank skills into small, role-specific packs for an environment."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .audit import Audit
from .catalog import roles as role_defs
from .library import Skill
from .profile import TIERS, Profile

MIN_SCORE = 7


@dataclass
class Pick:
    skill: str
    score: int
    tier: str
    forced: bool = False


def eligible(skill: Skill, role: dict) -> bool:
    if any(re.search(p, skill.name) for p in role.get("name_patterns", [])):
        return True
    text = f"{skill.name.replace('-', ' ')} {skill.description}".lower()
    hits = sum(1 for k in role.get("keywords", []) if k in text)
    return skill.subdomain in role.get("subdomains", []) and hits >= 2


def score(skill: Skill, audit: Audit, role: dict, profile: Profile) -> int:
    s = 0
    if any(re.search(p, skill.name) for p in role.get("name_patterns", [])):
        s += 4
    if skill.subdomain in role.get("subdomains", []):
        s += 2
    name, desc = skill.name.replace("-", " "), skill.description.lower()
    kw = sum(2 if k in name else 1 if k in desc else 0 for k in role.get("keywords", []))
    s += min(5, kw)
    s += {"A": 2, "B": 0, "C": -3}[audit.tier]
    if profile.query_language in audit.query_languages or audit.has_sigma:
        s += 2
    s -= 2 * (len(audit.unmet) + len(audit.missing_telemetry))
    s -= 4 * bool(audit.foreign_platforms)
    return s


def excluded_reason(name: str, audit: Audit, profile: Profile, role: dict) -> str | None:
    if name in profile.exclude:
        return "excluded by profile"
    if audit.offensive and not profile.allow_offensive:
        return "offensive (guardrails.allow_offensive_skills is false)"
    if audit.emulation and not role.get("allow_emulation"):
        return "attack simulation is limited to roles with allow_emulation"
    if TIERS.index(audit.tier) > TIERS.index(profile.min_tier):
        return f"tier {audit.tier} below min_tier {profile.min_tier}"
    return None


def select(skills: dict[str, Skill], audits: dict[str, Audit], profile: Profile,
           min_score: int = MIN_SCORE) -> tuple[dict[str, list[Pick]], list[str]]:
    defs = role_defs()
    packs, warnings = {}, []
    for role in profile.roles:
        rdef = defs[role]
        picks: list[Pick] = []
        for name in profile.include.get(role, []):
            if name not in skills:
                warnings.append(f"{role}: included skill {name!r} not in library")
                continue
            a = audits[name]
            if a.offensive and not profile.allow_offensive:
                warnings.append(f"{role}: included skill {name!r} is offensive and was refused")
                continue
            picks.append(Pick(name, score(skills[name], a, rdef, profile), a.tier, forced=True))
        ranked = []
        for name, sk in skills.items():
            if any(p.skill == name for p in picks) or not eligible(sk, rdef):
                continue
            if excluded_reason(name, audits[name], profile, rdef):
                continue
            sc = score(sk, audits[name], rdef, profile)
            if sc >= min_score:
                ranked.append(Pick(name, sc, audits[name].tier))
        ranked.sort(key=lambda p: (-p.score, p.tier, p.skill))
        room = max(0, profile.max_skills_per_role - len(picks))
        packs[role] = picks + ranked[:room]
    return packs, warnings
