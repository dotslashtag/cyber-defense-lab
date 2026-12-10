"""Grade each skill for a given environment, with reasons a reviewer can check."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field

from .catalog import catalog
from .library import Skill
from .profile import Profile

RUNNABLE = {"bash", "sh", "shell", "zsh", "console", "powershell", "ps1", "pwsh", "cmd", "bat",
            "python", "py", "yaml", "yml", "xml", "sql", "spl", "splunk", "kql", "kusto", "eql",
            "esql", "aql", "zeek", "yara", "yara-l", "yaral", "rego", "java", "javascript", "js",
            "typescript", "go", "rust", "c", "cpp", "ruby", "solidity", "hcl", "dockerfile"}
COMMANDISH = re.compile(r"^\s*(\$ |PS[^>]*> |sudo |python3? |pip3? |docker |kubectl |git |curl |aws |az |gcloud |"
                        r"(Get|Set|New|Invoke|Import|Start)-\w+)", re.M)
TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
PREREQ_HEADINGS = ("prerequisite", "requirement")
TEMPLATED_THRESHOLD = 10


@dataclass
class Audit:
    name: str
    tier: str = "C"
    offensive: bool = False
    emulation: bool = False
    foreign_platforms: list[str] = field(default_factory=list)
    runnable_blocks: int = 0
    query_languages: list[str] = field(default_factory=list)
    has_sigma: bool = False
    unmet: list[str] = field(default_factory=list)
    missing_telemetry: list[str] = field(default_factory=list)
    wrong_language: bool = False
    generic: bool = False
    mapping_flags: list[str] = field(default_factory=list)
    script_risk: str = "none"
    script_findings: list[str] = field(default_factory=list)
    mentions: list[str] = field(default_factory=list)

    def reasons(self, profile: Profile) -> list[str]:
        out = []
        if self.offensive:
            out.append("offensive technique skill")
        elif self.emulation:
            out.append("attack simulation or scanning (purple team only)")
        if self.foreign_platforms:
            out.append(f"written for {', '.join(self.foreign_platforms)}, which you do not run")
        if self.generic:
            out.append("generic template: workflow has no environment-specific steps")
        if self.runnable_blocks == 0:
            out.append("no runnable queries or commands")
        for u in self.unmet:
            out.append(f"needs {u}")
        for t in self.missing_telemetry:
            out.append(f"needs telemetry you do not list: {t}")
        if self.wrong_language:
            langs = ", ".join(self.query_languages)
            out.append(f"queries are {langs}; your SIEM uses {profile.query_language}"
                       + (" (Sigma included: convert it)" if self.has_sigma else ""))
        out.extend(self.mapping_flags)
        if self.script_risk in ("medium", "high"):
            out.append(f"scripts: {self.script_risk} risk ({', '.join(self.script_findings[:4])})")
        return out


def _alternatives(text: str, group: str) -> list[str]:
    hits = [pid for pid, e in catalog()[group].items() if any(r.search(text) for r in e["re"])]
    if group == "products":
        features = [h for h in hits if catalog()["products"][h]["category"] == "siem-feature"]
        if features:  # "Splunk Enterprise Security" means ES, not just any Splunk
            hits = [h for h in hits if h not in {f.split("-")[0] for f in features}]
    return hits


def is_offensive(skill: Skill) -> bool:
    off = catalog()["offensive"]
    if skill.subdomain in off["subdomains"]:
        return True
    if any(re.search(p, skill.name) for p in off["name_patterns"]):
        return True
    return bool(set(skill.tags) & set(off["tags"]))


def is_emulation(skill: Skill) -> bool:
    return any(re.search(p, skill.name) for p in catalog()["emulation"]["name_patterns"])


def foreign_platforms(skill: Skill, available: set[str]) -> list[str]:
    """Platforms named in the skill's name (or dominating its description) that the SOC does not run."""
    prods = catalog()["products"]
    name_text = skill.name.replace("-", " ")
    out = []
    for pid, e in prods.items():
        if e["category"] not in ("siem", "siem-feature", "edr", "cloud", "soar", "case", "ot") or pid in available:
            continue
        if any(r.search(name_text) for r in e["re"]):
            out.append(pid)
    if not out:  # description names only platforms of one category, none of which you run
        for cat in ("cloud", "edr", "siem"):
            hits = [pid for pid, e in prods.items() if e["category"] == cat and any(r.search(skill.description) for r in e["re"])]
            if hits and not set(hits) & available:
                out += hits
    return sorted(set(out))


def _query_languages(blocks: list[tuple[str, str]]) -> set[str]:
    found = set()
    for lang, code in blocks:
        for qid, q in catalog()["query_languages"].items():
            if lang in q["fences"] or (lang in ("", "text") and any(r.search(code) for r in q["re"])):
                found.add(qid)
    return found


def audit_skill(skill: Skill, profile: Profile, templated: Counter | None = None) -> Audit:
    cat = catalog()
    a = Audit(name=skill.name, offensive=is_offensive(skill), emulation=is_emulation(skill),
              foreign_platforms=foreign_platforms(skill, profile.available))
    blocks = skill.code_blocks()
    a.runnable_blocks = sum(
        1 for lang, code in blocks
        if code.strip() and (lang in RUNNABLE or (lang in ("", "text", "console")
                                                  and (_query_languages([(lang, code)]) or COMMANDISH.search(code))))
    )
    qlangs = _query_languages(blocks)
    a.query_languages = sorted(qlangs)
    a.has_sigma = any(lang in ("yaml", "yml") and "logsource:" in code and "detection:" in code for lang, code in blocks)
    a.wrong_language = bool(qlangs) and profile.query_language not in qlangs

    sections = skill.sections()
    prereq = "\n".join(t for h, t in sections.items() if h.lower().startswith(PREREQ_HEADINGS))
    for line in prereq.splitlines():
        if re.search(r"\boptional\b|\bnice to have\b|\bif available\b", line, re.I):
            continue
        prods = _alternatives(line, "products")
        if prods and not set(prods) & profile.available:
            need = "one of " + ", ".join(prods) if len(prods) > 1 else prods[0]
            if need not in a.unmet:
                a.unmet.append(need)
        tele = _alternatives(line, "telemetry")
        if tele and not set(tele) & profile.available:
            need = " or ".join(tele)
            if need not in a.missing_telemetry:
                a.missing_telemetry.append(need)
    # Many skills have boilerplate prerequisites, so the skill name is the honest signal:
    # "detecting-beaconing-patterns-with-zeek" needs Zeek whatever its Prerequisites say.
    name_text = skill.name.replace("-", " ")
    for tid, e in cat["telemetry"].items():
        if tid not in profile.available and any(r.search(name_text) for r in e["re"]) and tid not in a.missing_telemetry:
            a.missing_telemetry.append(tid)
    for pid, e in cat["products"].items():
        if e["category"] == "tool" and pid not in profile.available and any(r.search(name_text) for r in e["re"]):
            if not any(pid in u for u in a.unmet):
                a.unmet.append(pid)
    for pid, e in cat["products"].items():  # hard SIEM features anywhere in the body
        if e["category"] == "siem-feature" and pid not in profile.available and any(r.search(skill.body) for r in e["re"]):
            if pid not in a.unmet and not any(pid in u for u in a.unmet):
                a.unmet.append(pid)
    a.mentions = sorted(set(_alternatives(skill.body, "products")) | set(_alternatives(skill.body, "telemetry")))

    markers = sum(m in skill.body for m in cat["generic_markers"])
    a.generic = markers >= 3 and a.runnable_blocks == 0

    fm_ids = {t.split(".")[0] for t in skill.attack_ids}
    body_ids = {t.split(".")[0] for t in TECHNIQUE.findall(skill.body)}
    if not fm_ids:
        a.mapping_flags.append("no ATT&CK IDs in frontmatter")
    elif body_ids and not fm_ids & body_ids:
        a.mapping_flags.append(
            f"ATT&CK mismatch: frontmatter {sorted(fm_ids)} vs body {sorted(body_ids)[:6]}")
    if templated and fm_ids and templated[frozenset(skill.attack_ids)] >= TEMPLATED_THRESHOLD:
        a.mapping_flags.append(
            f"ATT&CK list shared verbatim with {templated[frozenset(skill.attack_ids)] - 1} other skills (likely templated)")

    level = 0
    for rel in skill.files:
        if not rel.startswith("scripts/"):
            continue
        try:
            text = (skill.root / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for sev, pats in (("high", cat["script_risk"]["high"]), ("medium", cat["script_risk"]["medium"])):
            for p in pats:
                if re.search(p, text):
                    tag = f"{rel}: {p}"
                    if tag not in a.script_findings:
                        a.script_findings.append(tag)
                    level = max(level, 2 if sev == "high" else 1)
        level = max(level, 0)
    has_scripts = any(f.startswith("scripts/") for f in skill.files)
    a.script_risk = ["low", "medium", "high"][level] if has_scripts else "none"

    if a.runnable_blocks == 0 or a.generic:
        a.tier = "C"
    elif a.unmet or a.missing_telemetry or (a.wrong_language and not a.has_sigma):
        a.tier = "B"
    else:
        a.tier = "A"
    return a


def audit_library(skills: dict[str, Skill], profile: Profile) -> dict[str, Audit]:
    templated = Counter(frozenset(s.attack_ids) for s in skills.values() if s.attack_ids)
    return {name: audit_skill(s, profile, templated) for name, s in skills.items()}
