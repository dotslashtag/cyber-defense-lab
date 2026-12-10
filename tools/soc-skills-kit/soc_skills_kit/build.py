"""Install role packs, annotate each skill for the environment, write a lock file, verify it later."""

from __future__ import annotations

import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

from .audit import Audit
from .context import CONTEXT_NAME, render_context
from .library import Skill
from .packs import Pick
from .profile import Profile

LOCK = "skills.lock.json"
NOTE_HEADING = "## Notes for this environment (added by soc-skills-kit)"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def env_notes(audit: Audit, profile: Profile) -> str:
    notes = [f"- Quality tier here: **{audit.tier}**."]
    notes += [f"- {r}" for r in audit.reasons(profile)]
    for prod, sub in profile.substitutes.items():
        if prod in audit.mentions:
            notes.append(f"- This skill mentions `{prod}`, which is not available: {sub}")
    notes.append(f"- Load `{CONTEXT_NAME}` with this skill and translate every query and tool through it.")
    if not profile.scripts_allowed:
        notes.append("- Scripts were not installed. Do not try to run them.")
    return f"\n\n{NOTE_HEADING}\n\n" + "\n".join(notes) + "\n"


def install_skill(skill: Skill, audit: Audit, profile: Profile, dest: Path, with_scripts: bool) -> dict:
    target = dest / skill.name
    if target.exists():
        shutil.rmtree(target)
    upstream = {}
    for rel in skill.files:
        if rel.startswith("scripts/") and not with_scripts:
            continue
        if rel != "SKILL.md" and rel.startswith("SKILL.") and rel.endswith(".md"):
            continue  # translations
        src = skill.root / rel
        upstream[rel] = sha256(src)
        out = target / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, out)
    md = target / "SKILL.md"
    md.write_text(md.read_text(encoding="utf-8").rstrip() + env_notes(audit, profile), encoding="utf-8")
    installed = {str(p.relative_to(target)): sha256(p) for p in sorted(target.rglob("*")) if p.is_file()}
    return {"upstream": upstream, "installed": installed, "tier": audit.tier}


def build(skills: dict[str, Skill], audits: dict[str, Audit], packs: dict[str, list[Pick]],
          profile: Profile, out: Path, source: str, commit: str, layout: str = "per-role",
          with_scripts: bool = False) -> dict:
    """layout per-role: out/<role>/<skill>/...  flat: out/<skill>/... (union of all roles)."""
    if with_scripts and not profile.scripts_allowed:
        raise ValueError("--with-scripts needs guardrails.agents_may_run_skill_scripts: true in the profile")
    out.mkdir(parents=True, exist_ok=True)
    lock = {"tool": "soc-skills-kit", "built_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "profile": profile.name, "source": source, "commit": commit, "layout": layout,
            "with_scripts": with_scripts, "roles": {}}
    dirs = {role: (out / role if layout == "per-role" else out) for role in packs}
    done: dict[str, dict] = {}
    for role, picks in packs.items():
        d = dirs[role]
        ctx = d / CONTEXT_NAME / "SKILL.md"
        ctx.parent.mkdir(parents=True, exist_ok=True)
        ctx.write_text(render_context(profile), encoding="utf-8")
        entries = {CONTEXT_NAME: {"generated": True, "installed": {"SKILL.md": sha256(ctx)}}}
        for p in picks:
            key = f"{d}/{p.skill}"
            if key not in done:
                done[key] = install_skill(skills[p.skill], audits[p.skill], profile, d, with_scripts)
            entries[p.skill] = {**done[key], "score": p.score, "forced": p.forced}
        lock["roles"][role] = entries
    (out / LOCK).write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return lock


def verify(out: Path) -> list[str]:
    """Differences between what is on disk and what the lock file recorded."""
    lock = json.loads((out / LOCK).read_text(encoding="utf-8"))
    problems = []
    for role, entries in lock["roles"].items():
        base = out / role if lock["layout"] == "per-role" else out
        for skill, info in entries.items():
            sdir = base / skill
            recorded = info["installed"]
            present = {str(p.relative_to(sdir)) for p in sdir.rglob("*") if p.is_file()} if sdir.exists() else set()
            for rel, digest in recorded.items():
                if rel not in present:
                    problems.append(f"{role}/{skill}/{rel}: missing")
                elif sha256(sdir / rel) != digest:
                    problems.append(f"{role}/{skill}/{rel}: modified")
            for rel in sorted(present - set(recorded)):
                problems.append(f"{role}/{skill}/{rel}: not in lock (added)")
    return sorted(set(problems))
