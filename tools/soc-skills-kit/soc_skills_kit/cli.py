"""sockit: grade, select, adapt, pin and evaluate security skills for any SOC."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from . import __version__
from .audit import audit_library
from .build import build, verify
from .catalog import roles as role_defs
from .context import render_context
from .evaluate import eval_markdown, load_scenarios, rescore, run_eval
from .library import fetch, load_library
from .packs import select
from .profile import ProfileError, load_profile
from .report import audit_markdown, audit_summary, packs_markdown

DEFAULT_CACHE = Path.home() / ".cache" / "soc-skills-kit" / "library"


def _emit(text: str, out: str | None) -> None:
    if out:
        Path(out).write_text(text, encoding="utf-8")
        print(f"wrote {out}", file=sys.stderr)
    else:
        sys.stdout.write(text)


def _load(args):
    profile = load_profile(Path(args.profile), list(role_defs()))
    source = args.library or profile.source_repo
    if not source:
        raise ProfileError("give --library or set source.repo in the profile")
    ref = args.ref or profile.source_commit or "HEAD"
    if not Path(source).expanduser().is_dir() and not profile.source_commit and not args.ref:
        print("warning: no pinned commit (source.commit); using the remote HEAD", file=sys.stderr)
    path, sha = fetch(source, ref, Path(args.cache))
    if profile.source_commit and sha not in ("local",) and not sha.startswith(profile.source_commit) \
            and not Path(source).expanduser().is_dir():
        raise ProfileError(f"checked out {sha}, profile pins {profile.source_commit}")
    skills, errors = load_library(path)
    for e in errors:
        print(f"skipped: {e}", file=sys.stderr)
    if not skills:
        raise ProfileError(f"no SKILL.md files found under {path}")
    return profile, skills, audit_library(skills, profile), str(source), sha


def cmd_audit(args):
    profile, skills, audits, *_ = _load(args)
    names = args.skill or None
    if names:
        unknown = [n for n in names if n not in audits]
        if unknown:
            raise ProfileError(f"unknown skills: {unknown}")
    if args.format == "json":
        data = {"summary": audit_summary(audits, profile),
                "skills": {n: {**audits[n].__dict__, "reasons": audits[n].reasons(profile)} for n in (names or sorted(audits))}}
        _emit(json.dumps(data, indent=2) + "\n", args.output)
    else:
        _emit(audit_markdown(audits, profile, names), args.output)
    return 0


def cmd_plan(args):
    profile, skills, audits, *_ = _load(args)
    packs, warnings = select(skills, audits, profile)
    _emit(packs_markdown(packs, audits, profile, warnings), args.output)
    return 0


def cmd_build(args):
    profile, skills, audits, source, sha = _load(args)
    packs, warnings = select(skills, audits, profile)
    out = Path(args.out)
    build(skills, audits, packs, profile, out, source, sha, layout=args.layout, with_scripts=args.with_scripts)
    (out / "PACKS.md").write_text(packs_markdown(packs, audits, profile, warnings), encoding="utf-8")
    n = sum(len(p) for p in packs.values())
    print(f"built {len(packs)} role packs ({n} skill installs) in {out} from {sha[:12]}")
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)
    return 0


def cmd_verify(args):
    problems = verify(Path(args.out))
    for p in problems:
        print(p)
    print("OK: installed skills match the lock file" if not problems else f"{len(problems)} problem(s)")
    return 1 if problems else 0


def cmd_context(args):
    profile = load_profile(Path(args.profile), list(role_defs()))
    _emit(render_context(profile), args.output)
    return 0


def cmd_eval(args):
    scenarios = load_scenarios(Path(args.scenarios))
    if args.rescore:
        results, modes = rescore(scenarios, Path(args.rescore))
        if not results:
            raise ProfileError(f"no saved answers for these scenarios in {args.rescore}")
        report = eval_markdown(scenarios, results, modes)
        (Path(args.rescore) / "REPORT.md").write_text(report, encoding="utf-8")
        sys.stdout.write(report)
        return 0
    modes = ["baseline", "with-skills"] if args.mode == "both" else [args.mode]
    if "with-skills" in modes and not args.skills_dir:
        raise ProfileError("--skills-dir (a `sockit build` output) is needed for with-skills mode")
    if not args.dry_run and not args.agent_cmd:
        raise ProfileError("--agent-cmd is required unless --dry-run")
    out = Path(args.out)
    results = run_eval(scenarios, args.agent_cmd, Path(args.skills_dir) if args.skills_dir else None,
                       modes, args.runs, out, timeout=args.timeout, dry_run=args.dry_run,
                       skill_source=args.skill_source, max_skills=args.max_skills)
    if args.dry_run:
        print(f"prompts written to {out}")
        return 0
    report = eval_markdown(scenarios, results, modes)
    (out / "REPORT.md").write_text(report, encoding="utf-8")
    sys.stdout.write(report)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="sockit", description=__doc__)
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def lib_args(p):
        p.add_argument("-p", "--profile", required=True, help="environment profile YAML")
        p.add_argument("--library", help="local folder or git URL (default: source.repo in the profile)")
        p.add_argument("--ref", help="commit to check out (default: source.commit in the profile)")
        p.add_argument("--cache", default=str(DEFAULT_CACHE), help="where git sources are cloned")

    p = sub.add_parser("audit", help="grade skills for this environment")
    lib_args(p)
    p.add_argument("-s", "--skill", action="append", help="only these skills (repeatable)")
    p.add_argument("-f", "--format", choices=["md", "json"], default="md")
    p.add_argument("-o", "--output")
    p.set_defaults(func=cmd_audit)

    p = sub.add_parser("plan", help="show the role packs that build would install")
    lib_args(p)
    p.add_argument("-o", "--output")
    p.set_defaults(func=cmd_plan)

    p = sub.add_parser("build", help="install role packs, environment context and a lock file")
    lib_args(p)
    p.add_argument("--out", required=True)
    p.add_argument("--layout", choices=["per-role", "flat"], default="per-role",
                   help="per-role: one folder per agent; flat: one folder for a single agent such as Claude Code")
    p.add_argument("--with-scripts", action="store_true", help="also copy scripts/ (profile must allow it)")
    p.set_defaults(func=cmd_build)

    p = sub.add_parser("verify", help="check installed skills against the lock file")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("context", help="print the generated environment-context skill")
    p.add_argument("-p", "--profile", required=True)
    p.add_argument("-o", "--output")
    p.set_defaults(func=cmd_context)

    p = sub.add_parser("eval", help="compare an agent's answers with and without skills")
    p.add_argument("--scenarios", required=True, help="scenario YAML file or folder")
    p.add_argument("--agent-cmd", help="command that reads a prompt on stdin, e.g. 'claude -p'")
    p.add_argument("--skills-dir", help="output folder of sockit build")
    p.add_argument("--mode", choices=["baseline", "with-skills", "both"], default="both")
    p.add_argument("--skill-source", choices=["role", "scenario"], default="role",
                   help="role: the agent's whole installed pack; scenario: only the skills the scenario names")
    p.add_argument("--max-skills", type=int, default=2, help="skills routed per scenario in role mode")
    p.add_argument("--runs", type=int, default=3)
    p.add_argument("--timeout", type=int, default=300)
    p.add_argument("--out", default="sockit-eval")
    p.add_argument("--dry-run", action="store_true", help="only write the prompts")
    p.add_argument("--rescore", metavar="DIR", help="re-score saved answers in DIR with the current checks; no agent calls")
    p.set_defaults(func=cmd_eval)

    args = ap.parse_args(argv)
    try:
        return args.func(args)
    except ProfileError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except subprocess.CalledProcessError as exc:
        print(f"error: git failed ({' '.join(map(str, exc.cmd))}); check source.repo, source.commit "
              "and network access", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
