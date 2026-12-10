"""Packaged data files: product/telemetry catalog and role definitions."""

from __future__ import annotations

import re
from functools import lru_cache
from importlib import resources

import yaml


@lru_cache
def catalog() -> dict:
    data = yaml.safe_load(resources.files("soc_skills_kit").joinpath("data/catalog.yml").read_text())
    for group in ("products", "telemetry"):
        for entry in data[group].values():
            entry["re"] = [re.compile(p, re.I) for p in entry["patterns"]]
    for entry in data["query_languages"].values():
        entry["re"] = [re.compile(p, re.I | re.M) for p in entry["hints"]]
    return data


@lru_cache
def roles() -> dict:
    return yaml.safe_load(resources.files("soc_skills_kit").joinpath("data/roles.yml").read_text())
