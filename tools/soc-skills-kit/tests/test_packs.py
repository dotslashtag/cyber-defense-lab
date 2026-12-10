from soc_skills_kit.packs import select


def picked(packs):
    return {role: [p.skill for p in picks] for role, picks in packs.items()}


def test_offensive_never_selected(loaded, profile):
    skills, _, audits = loaded
    packs, _ = select(skills, audits, profile, min_score=0)
    assert all("operating-sliver-c2" not in names for names in picked(packs).values())


def test_emulation_only_for_purple_team(loaded, profile):
    skills, _, audits = loaded
    names = picked(select(skills, audits, profile, min_score=0)[0])
    assert "emulating-attacks-with-atomic" in names["purple-team"]
    assert all("emulating-attacks-with-atomic" not in v for k, v in names.items() if k != "purple-team")


def test_pack_size_and_min_tier(loaded, profile):
    skills, _, audits = loaded
    packs, _ = select(skills, audits, profile, min_score=0)
    assert all(len(p) <= 3 for p in packs.values())
    assert all(p.skill != "detecting-pass-the-hash-generic" for ps in packs.values() for p in ps)  # tier C


def test_include_and_refusal(loaded, profile):
    skills, _, audits = loaded
    profile.include = {"tier1-triage": ["hunting-with-kql-only", "operating-sliver-c2", "nope"]}
    packs, warnings = select(skills, audits, profile)
    first = packs["tier1-triage"][0]
    assert first.skill == "hunting-with-kql-only" and first.forced
    assert any("offensive and was refused" in w for w in warnings)
    assert any("'nope' not in library" in w for w in warnings)


def test_exclude(loaded, profile):
    skills, _, audits = loaded
    profile.exclude = {"triaging-alerts-in-splunk"}
    names = picked(select(skills, audits, profile, min_score=0)[0])
    assert all("triaging-alerts-in-splunk" not in v for v in names.values())
