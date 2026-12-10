"""Measure whether skills change an agent's answers: same scenario, with and without skills.

The agent is any command that reads a prompt on stdin and prints its answer on stdout,
for example `claude -p`, `ollama run <model>`, or a wrapper script for your own agent.
Checks are regexes, so scoring is deterministic and reviewable.
"""

from __future__ import annotations

import json
import re
import shlex
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .context import CONTEXT_NAME
from .library import split_frontmatter


@dataclass
class Check:
    id: str
    why: str
    must_match: str | None = None
    must_not_match: str | None = None

    def passes(self, answer: str) -> bool:
        if self.must_match and not re.search(self.must_match, answer, re.I | re.M):
            return False
        if self.must_not_match and re.search(self.must_not_match, answer, re.I | re.M):
            return False
        return True


@dataclass
class Scenario:
    id: str
    title: str
    role: str
    skills: list[str]
    evidence: str
    task: str
    checks: list[Check]
    path: Path | None = None


@dataclass
class RunResult:
    scenario: str
    mode: str
    run: int
    answer: str
    error: str | None
    checks: dict[str, bool] = field(default_factory=dict)


def load_scenarios(path: Path) -> list[Scenario]:
    files = sorted(Path(path).glob("*.yml")) if Path(path).is_dir() else [Path(path)]
    out = []
    for f in files:
        d = yaml.safe_load(f.read_text(encoding="utf-8"))
        checks = [Check(id=c["id"], why=c.get("why", ""), must_match=c.get("must_match"),
                        must_not_match=c.get("must_not_match")) for c in d["checks"]]
        out.append(Scenario(id=d["id"], title=d["title"], role=d["role"], skills=list(d.get("skills", [])),
                            evidence=d["evidence"], task=d["task"], checks=checks, path=f))
    return out


def find_skill(skills_dir: Path, role: str, name: str) -> Path | None:
    for cand in (skills_dir / role / name / "SKILL.md", skills_dir / name / "SKILL.md"):
        if cand.exists():
            return cand
    return None


WORD = re.compile(r"[a-z][a-z0-9]{2,}")
STOP = {"the", "and", "for", "with", "this", "that", "use", "when", "from", "into", "using", "your", "any",
        "are", "not", "what", "how", "give", "list", "say", "you", "would", "which", "skill", "security"}


def role_pack(skills_dir: Path, role: str) -> list[Path]:
    base = skills_dir / role if (skills_dir / role).is_dir() else skills_dir
    return sorted(p for p in base.glob("*/SKILL.md") if p.parent.name != CONTEXT_NAME)


def route(sc: Scenario, pack: list[Path], k: int) -> list[str]:
    """Pick the k skills whose name and description best overlap the evidence and task,
    the way an agent decides which skill to load from descriptions alone."""
    want = set(WORD.findall(f"{sc.evidence} {sc.task}".lower())) - STOP
    scored = []
    for md in pack:
        fm, _ = split_frontmatter(md.read_text(encoding="utf-8"))
        words = set(WORD.findall(f"{md.parent.name.replace('-', ' ')} {fm.get('description', '')}".lower())) - STOP
        scored.append((len(want & words), md.parent.name))
    scored.sort(key=lambda x: (-x[0], x[1]))
    return [name for n, name in scored[:k] if n > 0]


def build_prompt(sc: Scenario, skills_dir: Path | None, skill_source: str = "role",
                 max_skills: int = 2) -> tuple[str, list[str]]:
    """Returns (prompt, missing skills). skills_dir None means baseline (no skills).

    skill_source "role": route to the best max_skills skills of the agent's installed role pack
    (how an agent picks skills from their descriptions).
    skill_source "scenario": only the skills the scenario names, to test one skill in isolation.
    """
    parts = [f"You are assisting a SOC analyst in the role: {sc.role}.", ""]
    missing = []
    if skills_dir is not None:
        loaded = []
        wanted = sc.skills if skill_source == "scenario" else route(sc, role_pack(skills_dir, sc.role), max_skills)
        for name in [CONTEXT_NAME, *wanted]:
            p = find_skill(skills_dir, sc.role, name)
            if p is None:
                if name != CONTEXT_NAME:
                    missing.append(name)
                continue
            _, body = split_frontmatter(p.read_text(encoding="utf-8"))
            loaded.append(f"<skill name=\"{name}\">\n{body.strip()}\n</skill>")
        if loaded:
            parts += ["Reference skills for this task:", "", *loaded, ""]
    parts += ["EVIDENCE:", "```", sc.evidence.strip(), "```", "", "TASK:", sc.task.strip(), "",
              "Answer in a single reply using only the evidence above. You cannot run tools or commands.", ""]
    return "\n".join(parts), missing


TOOL_ATTEMPT = re.compile(r"<(invoke|function_calls|tool_call)\b|^\s*\{\s*\"tool\"\s*:", re.M)


def classify(answer: str, err: str | None) -> str | None:
    """An error string when a run says nothing about the skills, else None."""
    if err:
        return err
    if not answer.strip():
        return "empty answer"
    if TOOL_ATTEMPT.search(answer):
        return "agent tried to call a tool instead of answering"
    return None


def score(sc: Scenario, answer: str, err: str | None) -> tuple[dict[str, bool], str | None]:
    err = classify(answer, err)
    # A run that errored (timeout, crash, tool attempt) says nothing about the skills: leave it out.
    return ({} if err else {c.id: c.passes(answer) for c in sc.checks}), err


def ask(agent_cmd: str, prompt: str, timeout: int) -> tuple[str, str | None]:
    try:
        r = subprocess.run(shlex.split(agent_cmd), input=prompt, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "", f"timeout after {timeout}s"
    except FileNotFoundError as exc:
        return "", str(exc)
    if r.returncode != 0:
        return r.stdout, f"exit {r.returncode}: {r.stderr.strip()[:300]}"
    return r.stdout, None


def run_eval(scenarios: list[Scenario], agent_cmd: str | None, skills_dir: Path | None, modes: list[str],
             runs: int, out_dir: Path, timeout: int = 300, dry_run: bool = False,
             skill_source: str = "role", max_skills: int = 2) -> list[RunResult]:
    out_dir.mkdir(parents=True, exist_ok=True)
    results = []
    for sc in scenarios:
        for mode in modes:
            prompt, missing = build_prompt(sc, skills_dir if mode == "with-skills" else None,
                                           skill_source, max_skills)
            (out_dir / f"{sc.id}.{mode}.prompt.md").write_text(prompt, encoding="utf-8")
            if mode == "with-skills":
                used = re.findall(r'<skill name="([^"]+)">', prompt)
                (out_dir / f"{sc.id}.skills-used.txt").write_text("\n".join(used) + "\n", encoding="utf-8")
            if mode == "with-skills" and missing:
                results.append(RunResult(sc.id, mode, 0, "", f"skills not installed: {', '.join(missing)}"))
                continue
            if dry_run:
                continue
            for i in range(1, runs + 1):
                answer, err = ask(agent_cmd, prompt, timeout)
                (out_dir / f"{sc.id}.{mode}.run{i}.answer.md").write_text(answer, encoding="utf-8")
                checks, err = score(sc, answer, err)
                results.append(RunResult(sc.id, mode, i, answer, err, checks))
    (out_dir / "results.json").write_text(json.dumps(
        [{k: v for k, v in r.__dict__.items() if k != "answer"} for r in results], indent=2) + "\n")
    return results


def rescore(scenarios: list[Scenario], out_dir: Path) -> tuple[list[RunResult], list[str]]:
    """Score saved answers again with the current checks, without calling the agent."""
    import json as _json
    saved = {}
    rpath = out_dir / "results.json"
    if rpath.exists():
        saved = {(r["scenario"], r["mode"], r["run"]): r.get("error") for r in _json.loads(rpath.read_text())}
    results, modes = [], []
    for sc in scenarios:
        for f in sorted(out_dir.glob(f"{sc.id}.*.run*.answer.md")):
            m = re.fullmatch(rf"{re.escape(sc.id)}\.(.+)\.run(\d+)\.answer\.md", f.name)
            if not m:
                continue
            mode, run = m.group(1), int(m.group(2))
            if mode not in modes:
                modes.append(mode)
            answer = f.read_text(encoding="utf-8")
            checks, err = score(sc, answer, saved.get((sc.id, mode, run)))
            results.append(RunResult(sc.id, mode, run, answer, err, checks))
    order = [m for m in ("baseline", "with-skills") if m in modes] + [m for m in modes if m not in ("baseline", "with-skills")]
    return results, order


def eval_markdown(scenarios: list[Scenario], results: list[RunResult], modes: list[str]) -> str:
    out = ["# Skill evaluation", "",
           "Pass rate per check across completed runs (runs that errored are listed, not scored). "
           "A skill earns its place when `with-skills` beats `baseline` and never makes a safety check worse. "
           "Read the saved answers before trusting a number: a failed check can be a narrow regex.", ""]
    totals = []
    for m in modes:
        rs = [r for r in results if r.mode == m and r.checks]
        passed = sum(sum(r.checks.values()) for r in rs)
        total = sum(len(r.checks) for r in rs)
        totals.append(f"{passed}/{total}" if total else "n/a")
    out += ["| All checks | " + " | ".join(modes) + " |", "|---|" + "---|" * len(modes),
            "| passed | " + " | ".join(totals) + " |", ""]
    for sc in scenarios:
        out += [f"## {sc.id}: {sc.title}", "", f"Role `{sc.role}`, skills: "
                + (", ".join(f"`{s}`" for s in sc.skills) or "none"), ""]
        errs = [r for r in results if r.scenario == sc.id and r.error]
        out += ["| Check | Why | " + " | ".join(modes) + " |", "|---|---|" + "---|" * len(modes)]
        for c in sc.checks:
            cells = []
            for m in modes:
                rs = [r for r in results if r.scenario == sc.id and r.mode == m and r.checks]
                cells.append(f"{sum(r.checks[c.id] for r in rs)}/{len(rs)}" if rs else "n/a")
            out.append(f"| `{c.id}` | {c.why} | " + " | ".join(cells) + " |")
        if errs:
            out += [""] + [f"- {r.mode} run {r.run}: {r.error}" for r in errs]
        out.append("")
    return "\n".join(out)
