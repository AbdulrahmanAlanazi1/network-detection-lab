"""Tests for experimental v2 Zeek scripts in rules_v2/."""

import json
import subprocess
from pathlib import Path

import pytest

from detect.sensors import image
from lab.stack import ROOT
from tests.rules.test_rules import GIVEAWAYS, SAMPLES

RULES_V2 = ROOT / "rules_v2"
SSH_AUTH = "LabSSHAuth::Repeated_Failures"


def zeek_v2_notices(sample):
    pcap = (SAMPLES / f"{sample}.pcap").resolve()
    script = (
        "mkdir /tmp/out && cd /tmp/out && "
        "zeek -C -r /capture.pcap /rules_v2/zeek LogAscii::use_json=T >&2 && "
        "(cat notice.log 2>/dev/null || true)"
    )
    command = [
        "docker", "run", "--rm", "--network", "none",
        "--volume", f"{pcap}:/capture.pcap:ro",
        "--volume", f"{RULES_V2}:/rules_v2:ro",
        "--entrypoint", "sh", image("zeek"), "-c", script,
    ]  # fmt: skip
    result = subprocess.run(command, capture_output=True, text=True, timeout=120, check=False)
    assert result.returncode == 0 and "error in /rules_v2" not in result.stderr, result.stderr
    return {json.loads(line)["note"] for line in result.stdout.splitlines()}


@pytest.mark.docker
def test_v2_ssh_auth_alerts_on_guessing():
    assert SSH_AUTH in zeek_v2_notices("ssh-guess-loud")


@pytest.mark.docker
@pytest.mark.parametrize("sample", ["ssh-job", "ssh-login"])
def test_v2_ssh_auth_ignores_normal_ssh(sample):
    assert SSH_AUTH not in zeek_v2_notices(sample)


@pytest.mark.parametrize("path", sorted(RULES_V2.glob("*/*")), ids=lambda p: Path(p).name)
def test_v2_rule_does_not_mention_the_lab(path):
    assert not GIVEAWAYS.search(path.read_text())
