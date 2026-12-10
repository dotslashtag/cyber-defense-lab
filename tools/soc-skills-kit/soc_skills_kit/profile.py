"""Environment profile: the only file that changes from one SOC to the next."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import re

import yaml

TIERS = ("A", "B", "C")


@dataclass
class Profile:
    name: str
    siem_product: str
    query_language: str
    available: set[str]
    data_sources: dict[str, dict]
    field_map: dict[str, str]
    substitutes: dict[str, str]
    guardrails: dict
    roles: list[str]
    min_tier: str
    max_skills_per_role: int
    include: dict[str, list[str]]
    exclude: set[str]
    source_repo: str | None
    source_commit: str | None
    raw: dict = field(repr=False, default_factory=dict)

    @property
    def allow_offensive(self) -> bool:
        return bool(self.guardrails.get("allow_offensive_skills", False))

    @property
    def scripts_allowed(self) -> bool:
        return bool(self.guardrails.get("agents_may_run_skill_scripts", False))


class ProfileError(ValueError):
    pass


def load_profile(path: Path, all_roles: list[str]) -> Profile:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ProfileError("profile must be a YAML mapping")
    siem = raw.get("siem") or {}
    if not siem.get("product") or not siem.get("query_language"):
        raise ProfileError("siem.product and siem.query_language are required")
    sel = raw.get("selection") or {}
    roles = sel.get("roles") or list(all_roles)
    unknown = [r for r in roles if r not in all_roles]
    if unknown:
        raise ProfileError(f"unknown roles {unknown}; known: {', '.join(all_roles)}")
    min_tier = str(sel.get("min_tier", "B")).upper()
    if min_tier not in TIERS:
        raise ProfileError("selection.min_tier must be A, B or C")
    data_sources = {str(k).lower(): (v or {}) for k, v in (raw.get("data_sources") or {}).items()}
    available = {str(x).lower() for x in (raw.get("available") or [])}
    available |= {str(siem["product"]).lower()} | set(data_sources)
    guard = {
        "containment_requires_human_approval": True,
        "agents_may_run_skill_scripts": False,
        "allow_offensive_skills": False,
        "telemetry_is_untrusted": True,
        "extra": [],
    }
    guard.update(raw.get("guardrails") or {})
    src = raw.get("source") or {}
    commit = src.get("commit")
    if commit is not None and not (isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{7,40}", commit)):
        # YAML turns unquoted all-digit SHAs (1234567, 0000123) into integers, which would silently unpin.
        raise ProfileError(f"source.commit must be a quoted hex commit id, got {commit!r}")
    return Profile(
        name=str(raw.get("name", Path(path).stem)),
        siem_product=str(siem["product"]).lower(),
        query_language=str(siem["query_language"]).lower(),
        available=available,
        data_sources=data_sources,
        field_map={str(k): str(v) for k, v in (raw.get("field_map") or {}).items()},
        substitutes={str(k).lower(): str(v) for k, v in (raw.get("substitutes") or {}).items()},
        guardrails=guard,
        roles=roles,
        min_tier=min_tier,
        max_skills_per_role=int(sel.get("max_skills_per_role", 6)),
        include={k: list(v or []) for k, v in (sel.get("include") or {}).items()},
        exclude=set(sel.get("exclude") or []),
        source_repo=src.get("repo"),
        source_commit=src.get("commit"),
        raw=raw,
    )
