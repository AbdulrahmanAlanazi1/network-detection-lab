"""Runs the detection rules over a saved capture and returns the alerts.

Suricata and Zeek write alerts in different shapes. Both are turned into the
same small record here, so later steps can treat every detector alike:

    {"time": ..., "detector": ..., "rule": ..., "source": ..., "destination": ...}

The sensors run in containers with no network. They are given the capture file
and the rules, and nothing else, so they cannot read the answer key.
"""

import json
import subprocess
from datetime import datetime
from functools import cache
from pathlib import Path

from lab.stack import ROOT, sensor_image

RULES = ROOT / "rules"
image = cache(sensor_image)

# -k none and -C: packets between containers have unfinished checksums.
SURICATA = """
cat /rules/suricata/*.rules > /tmp/all.rules
mkdir /tmp/out
suricata -k none -r /capture.pcap -S /tmp/all.rules -l /tmp/out >/tmp/log 2>&1 \
    || { cat /tmp/log >&2; exit 1; }
if grep -E "^(Error|E:)" /tmp/log >&2; then exit 1; fi
cat /tmp/out/eve.json
"""
ZEEK = """
mkdir /tmp/out && cd /tmp/out
zeek -C -r /capture.pcap /rules/zeek LogAscii::use_json=T >&2
cat notice.log 2>/dev/null || true
"""

# Joins every log into one stream and marks each record with its log's name.
ZEEK_LOGS = r"""
mkdir /tmp/out && cd /tmp/out
zeek -C -r /capture.pcap LogAscii::use_json=T >&2
for log in *.log; do sed "s/^{/{\"log\":\"${log%.log}\",/" "$log"; done
"""


def _run(name, script, pcap):
    """Run a script in a sensor image and return the JSON lines it prints."""
    command = [
        "docker", "run", "--rm", "--network", "none",
        "--volume", f"{Path(pcap).resolve()}:/capture.pcap:ro",
        "--volume", f"{RULES}:/rules:ro",
        "--entrypoint", "sh", image(name), "-c", script,
    ]  # fmt: skip
    result = subprocess.run(command, capture_output=True, text=True, timeout=300, check=False)
    # Zeek reports a broken script on stderr but can still exit with 0.
    if result.returncode or "error in /rules" in result.stderr:
        raise RuntimeError(f"{name} failed:\n{result.stderr}")
    return [json.loads(line) for line in result.stdout.splitlines()]


def suricata_alerts(pcap):
    return [
        {
            "time": datetime.fromisoformat(event["timestamp"]).timestamp(),
            "detector": "suricata",
            "rule": str(event["alert"]["signature_id"]),
            "source": event["src_ip"],
            "destination": event["dest_ip"],
        }
        for event in _run("suricata", SURICATA, pcap)
        if event["event_type"] == "alert"
    ]


def zeek_alerts(pcap):
    """Return the notices raised by our own scripts, which all start with Lab."""
    return [
        {
            "time": notice["ts"],
            "detector": "zeek",
            "rule": notice["note"],
            "source": notice["src"],
            "destination": notice["dst"],
        }
        for notice in _run("zeek", ZEEK, pcap)
        if notice["note"].startswith("Lab")
    ]


def zeek_records(pcap):
    """Return every record from Zeek's ordinary logs, without our scripts."""
    return _run("zeek", ZEEK_LOGS, pcap)


def all_alerts(pcap):
    return sorted(suricata_alerts(pcap) + zeek_alerts(pcap), key=lambda alert: alert["time"])
