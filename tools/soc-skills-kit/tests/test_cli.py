import json

from soc_skills_kit.cli import main

from conftest import FIX, KIT


def test_audit_plan_build_verify(tmp_path, capsys):
    lib, prof = str(FIX / "library"), str(FIX / "profile.yml")
    assert main(["audit", "-p", prof, "--library", lib, "-f", "json", "-o", str(tmp_path / "a.json")]) == 0
    data = json.loads((tmp_path / "a.json").read_text())
    assert data["summary"]["skills"] == 9 and data["summary"]["offensive"] >= 1
    assert main(["plan", "-p", prof, "--library", lib]) == 0
    assert "# Role packs for Test SOC" in capsys.readouterr().out
    out = tmp_path / "build"
    assert main(["build", "-p", prof, "--library", lib, "--out", str(out)]) == 0
    assert (out / "PACKS.md").exists()
    assert main(["verify", "--out", str(out)]) == 0


def test_bad_input_returns_2(tmp_path):
    bad = tmp_path / "p.yml"
    bad.write_text("name: x\n")
    assert main(["audit", "-p", str(bad), "--library", str(FIX / "library")]) == 2
    assert main(["eval", "--scenarios", str(KIT / "scenarios")]) == 2


def test_example_profiles_are_valid():
    from soc_skills_kit.catalog import roles
    from soc_skills_kit.profile import load_profile
    for p in (KIT / "profiles").glob("*.yml"):
        prof = load_profile(p, list(roles()))
        assert prof.source_commit and len(prof.source_commit) == 40, p


def test_unquoted_or_bad_commit_is_rejected(tmp_path):
    for value in ("0000000000000000000000000000000000000000", "1234567", "main"):
        prof = tmp_path / "p.yml"
        prof.write_text(f"name: x\nsiem: {{product: splunk, query_language: spl}}\nsource: {{repo: r, commit: {value}}}\n")
        assert main(["plan", "-p", str(prof), "--library", str(FIX / "library")]) == 2
