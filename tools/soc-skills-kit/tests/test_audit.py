from soc_skills_kit.audit import audit_skill


def test_library_loads_and_skips_translations_and_broken(loaded):
    skills, errors, _ = loaded
    assert len(skills) == 9
    assert any("broken" in e for e in errors)
    assert "SKILL.es.md" in skills["triaging-alerts-in-splunk"].files  # present on disk, not loaded as a skill


def test_runnable_skill_matching_environment_is_tier_a(loaded):
    a = loaded[2]["triaging-alerts-in-splunk"]
    assert a.tier == "A" and a.query_languages == ["spl"] and not a.unmet


def test_missing_siem_feature_drops_to_b(loaded):
    a = loaded[2]["triaging-alerts-with-splunk-es"]
    assert a.tier == "B" and "splunk-es" in a.unmet


def test_generic_template_is_c_and_names_missing_edr(loaded):
    a = loaded[2]["detecting-pass-the-hash-generic"]
    assert a.tier == "C" and a.generic
    assert a.unmet == ["one of crowdstrike, mde, sentinelone"]


def test_telemetry_named_in_skill_name_is_required(loaded):
    a = loaded[2]["detecting-beaconing-with-zeek"]
    assert "zeek" in a.missing_telemetry and a.tier == "B"


def test_query_language_mismatch(loaded, profile):
    a = loaded[2]["hunting-with-kql-only"]
    assert a.wrong_language and a.tier == "B"
    assert any("your SIEM uses spl" in r for r in a.reasons(profile))


def test_attack_mapping_mismatch_is_flagged(loaded):
    a = loaded[2]["hunting-for-data-staging"]
    assert any("mismatch" in f and "T1074" in f for f in a.mapping_flags)


def test_script_risk_and_offensive_and_emulation(loaded):
    audits = loaded[2]
    assert audits["hunting-with-risky-script"].script_risk == "high"
    assert audits["operating-sliver-c2"].offensive
    assert audits["emulating-attacks-with-atomic"].emulation
    assert not audits["triaging-alerts-in-splunk"].offensive


def test_grade_changes_with_environment(loaded, profile):
    skills = loaded[0]
    profile.available |= {"splunk-es"}
    assert audit_skill(skills["triaging-alerts-with-splunk-es"], profile).tier == "A"
    profile.query_language = "kql"
    assert audit_skill(skills["hunting-with-kql-only"], profile).tier == "A"
    assert audit_skill(skills["triaging-alerts-in-splunk"], profile).tier == "B"
