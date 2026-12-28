"""Packets captured between containers have unfinished checksums.

The sending computer leaves the checksum for the network card to fill in, but
packets between containers never reach a card. When reading such a capture,
Suricata and Zeek silently ignore the packets unless told not to. That looks
exactly like a detection rule that does not work.
"""

import json
import subprocess
from pathlib import Path

import pytest

from lab.stack import sensor_image

pytestmark = pytest.mark.docker
DATA = Path(__file__).parents[1] / "data"
PCAP = "/data/unfinished_checksums.pcap"


def run(image, script):
    """Run a shell script in a sensor image and return what it printed."""
    command = [
        "docker", "run", "--rm", "--network", "none", "--volume", f"{DATA}:/data:ro",
        "--entrypoint", "sh", image, "-c", script,
    ]  # fmt: skip
    return subprocess.run(command, capture_output=True, text=True, timeout=100, check=True).stdout


def suricata_web_requests(*options):
    script = f"mkdir /o && suricata -r {PCAP} {' '.join(options)} -l /o >&2 && cat /o/eve.json"
    events = [json.loads(line) for line in run(sensor_image("suricata"), script).splitlines()]
    return sum(event["event_type"] == "http" for event in events)


def zeek_web_requests(*options):
    script = f"mkdir /o && cd /o && zeek {' '.join(options)} -r {PCAP} >&2; cat http.log || true"
    lines = run(sensor_image("zeek"), script).splitlines()
    return sum(not line.startswith("#") for line in lines)


def test_suricata_needs_checksums_turned_off():
    assert suricata_web_requests() == 0
    assert suricata_web_requests("-k", "none") == 7


def test_zeek_needs_checksums_turned_off():
    assert zeek_web_requests() == 0
    assert zeek_web_requests("-C") == 7
