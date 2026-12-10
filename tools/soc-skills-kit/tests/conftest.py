from pathlib import Path

import pytest

from soc_skills_kit.audit import audit_library
from soc_skills_kit.catalog import roles
from soc_skills_kit.library import load_library
from soc_skills_kit.profile import load_profile

FIX = Path(__file__).parent / "fixtures"
KIT = Path(__file__).parent.parent


@pytest.fixture
def library_path():
    return FIX / "library"


@pytest.fixture
def profile():
    return load_profile(FIX / "profile.yml", list(roles()))


@pytest.fixture
def loaded(library_path, profile):
    skills, errors = load_library(library_path)
    return skills, errors, audit_library(skills, profile)
