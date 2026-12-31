"""Checks for the SOC Sigma rule equivalents under docs/detections/sigma/."""

import re
import uuid

import pytest

from lab.stack import ROOT
from tests.rules.test_rules import GIVEAWAYS

SIGMA_DIR = ROOT / "docs" / "detections" / "sigma"
REQUIRED_KEYS = ("title:", "id:", "status:", "logsource:", "detection:", "level:", "tags:")
ATTACK_TAG = re.compile(r"^\s*-\s+attack\.t\d{4}(\.\d{3})?\s*$", re.MULTILINE)


def sigma_files():
    return sorted(SIGMA_DIR.glob("*.yml"))


def test_all_six_sigma_rules_exist():
    assert len(sigma_files()) == 6


@pytest.mark.parametrize("path", sigma_files(), ids=lambda p: p.name)
def test_sigma_rule_structure_and_hygiene(path):
    text = path.read_text()
    for key in REQUIRED_KEYS:
        assert key in text, f"{path.name} missing {key}"
    match = re.search(r"^id:\s*(\S+)\s*$", text, re.MULTILINE)
    assert match is not None
    uuid.UUID(match.group(1))
    assert ATTACK_TAG.search(text), f"{path.name} missing MITRE ATT&CK technique tag"
    assert not GIVEAWAYS.search(text), f"{path.name} mentions a lab giveaway"
    assert "\u2014" not in text
