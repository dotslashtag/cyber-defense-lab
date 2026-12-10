"""Load an agentskills.io library (any folder tree of SKILL.md files), optionally from a pinned git commit."""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

import yaml

FENCE = re.compile(r"^(`{3,}|~{3,})\s*([\w+-]*)\s*$")


@dataclass
class Skill:
    name: str
    root: Path
    frontmatter: dict
    body: str
    files: list[str] = field(default_factory=list)

    @property
    def description(self) -> str:
        return " ".join(str(self.frontmatter.get("description", "")).split())

    @property
    def subdomain(self) -> str:
        return str(self.frontmatter.get("subdomain", "") or "")

    @property
    def tags(self) -> list[str]:
        return [str(t).lower() for t in (self.frontmatter.get("tags") or [])]

    @property
    def attack_ids(self) -> list[str]:
        return [str(t).upper() for t in (self.frontmatter.get("mitre_attack") or [])]

    def code_blocks(self) -> list[tuple[str, str]]:
        """(language, content) for every fenced block in the body."""
        blocks, lang, buf, fence = [], None, [], None
        for line in self.body.splitlines():
            m = FENCE.match(line.strip())
            if fence is None and m:
                fence, lang, buf = m.group(1)[0], m.group(2).lower(), []
            elif fence is not None and line.strip().startswith(fence * 3) and not line.strip().strip(fence):
                blocks.append((lang, "\n".join(buf)))
                fence = None
            elif fence is not None:
                buf.append(line)
        return blocks

    def sections(self) -> dict[str, str]:
        """Level-2 heading -> text, outside code blocks."""
        out, current, buf, in_code = {}, "_preamble", [], False
        for line in self.body.splitlines():
            if FENCE.match(line.strip()):
                in_code = not in_code
            if not in_code and line.startswith("## "):
                out[current] = "\n".join(buf)
                current, buf = line[3:].strip(), []
            else:
                buf.append(line)
        out[current] = "\n".join(buf)
        return out


def split_frontmatter(text: str) -> tuple[dict, str]:
    if not text.startswith("---"):
        raise ValueError("no YAML frontmatter")
    end = re.search(r"^---\s*$", text[3:], re.M)
    if not end:
        raise ValueError("unterminated frontmatter")
    fm = yaml.safe_load(text[3 : 3 + end.start()]) or {}
    if not isinstance(fm, dict):
        raise ValueError("frontmatter is not a mapping")
    return fm, text[3 + end.end() :]


def parse_skill(skill_md: Path) -> Skill:
    fm, body = split_frontmatter(skill_md.read_text(encoding="utf-8"))
    root = skill_md.parent
    name = str(fm.get("name") or root.name)
    files = sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file())
    return Skill(name=name, root=root, frontmatter=fm, body=body, files=files)


def load_library(path: Path) -> tuple[dict[str, Skill], list[str]]:
    """Every SKILL.md under path (translations such as SKILL.es.md are ignored)."""
    skills, errors = {}, []
    for md in sorted(Path(path).rglob("SKILL.md")):
        if ".git" in md.parts:
            continue
        try:
            s = parse_skill(md)
        except (ValueError, yaml.YAMLError) as exc:
            errors.append(f"{md}: {exc}")
            continue
        skills[s.name] = s
    return skills, errors


def fetch(source: str, ref: str, cache: Path) -> tuple[Path, str]:
    """Return (checkout path, resolved commit). A local folder is used as is."""
    local = Path(source).expanduser()
    if local.is_dir():
        try:
            sha = subprocess.run(["git", "-C", str(local), "rev-parse", "HEAD"],
                                 capture_output=True, text=True, check=True).stdout.strip()
        except (subprocess.CalledProcessError, FileNotFoundError):
            sha = "local"
        return local, sha
    if not (cache / ".git").exists():
        cache.parent.mkdir(parents=True, exist_ok=True)
        # A full clone, not --filter=blob:none: partial clones from servers without filter
        # support fall back to fetching blobs one by one, which is slow and memory-hungry.
        subprocess.run(["git", "clone", "--quiet", "--no-checkout", source, str(cache)], check=True)
    subprocess.run(["git", "-C", str(cache), "fetch", "--quiet", "origin", ref], check=False)
    subprocess.run(["git", "-C", str(cache), "checkout", "--quiet", "--detach", ref], check=True)
    sha = subprocess.run(["git", "-C", str(cache), "rev-parse", "HEAD"],
                         capture_output=True, text=True, check=True).stdout.strip()
    return cache, sha
