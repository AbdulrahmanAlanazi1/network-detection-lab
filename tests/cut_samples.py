"""Cuts the tiny captures used by the rule tests out of the development sessions.

    python3 -m tests.cut_samples

Each sample is everything one computer sent and received during one episode.
Attack samples come from the first session that has such an episode. Lookalikes
come from the busiest episode of their kind, because that is the hardest one to
tell apart from an attack.
"""

import json
import subprocess
import sys

from lab.stack import ROOT

SESSIONS = ROOT / "data" / "dev"
SAMPLES = ROOT / "tests" / "rules" / "samples"
ATTACKS = [
    ("port-scan", "loud"), ("port-scan", "quiet"), ("ssh-guess", "loud"),
    ("sql-injection", "loud"), ("page-discovery", "loud"),
    ("web-beacon", "loud"), ("dns-exfil", "loud"),
]  # fmt: skip
LOOKALIKES = [
    "admin-sweep", "ssh-login", "odd-search", "polite-crawler", "app-telemetry", "cdn-names",
    "database-retry", "ssh-job", "feed-reader",
]  # fmt: skip


def tcpdump(folder, *args):
    command = [
        "docker", "run", "--rm", "--network", "none", "--volume", f"{folder}:/d:ro",
        "--entrypoint", "tcpdump", "detection-lab/base", "-n", "-r", "/d/session.pcap", *args,
    ]  # fmt: skip
    return subprocess.run(command, capture_output=True, check=True).stdout


def episodes():
    for labels in sorted(SESSIONS.glob("*/labels.jsonl")):
        for line in labels.read_text().splitlines():
            yield labels.parent, json.loads(line)


def main():
    found = list(episodes())
    chosen = {}
    for name, version in ATTACKS:
        matches = [e for e in found if (e[1]["attack_type"], e[1]["version"]) == (name, version)]
        if matches:
            chosen[f"{name}-{version}"] = matches[0]
    for name in LOOKALIKES:
        matches = [e for e in found if e[1]["attack_type"] == name]
        if matches:
            chosen[name] = max(
                matches, key=lambda e: tcpdump(e[0], f"host {e[1]['source']}").count(b"\n")
            )

    SAMPLES.mkdir(parents=True, exist_ok=True)
    for name, (folder, label) in sorted(chosen.items()):
        capture = tcpdump(folder, "-w", "-", f"host {label['source']}")
        (SAMPLES / f"{name}.pcap").write_bytes(capture)
        print(f"{name:<22}{folder.name} {label['episode_id']}  {len(capture) / 1024:.0f} KiB")
    missing = len(ATTACKS) + len(LOOKALIKES) - len(chosen)
    if missing:
        print(f"{missing} kind(s) of episode are not in the development sessions")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
