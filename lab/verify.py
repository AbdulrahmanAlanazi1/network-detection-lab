"""Checks that every labelled episode really appears in its session pcap.

For each episode in labels.jsonl, it looks in the pcap for packets from the
episode's address to its target on the right ports, during the time the episode
ran. It also re-checks the pcap's hash against the manifest. It prints counts
per attack type and exits non-zero if any attack episode is missing, was cut
short before it finished, or a hash does not match.

tcpdump reads the pcap inside the lab's base image, so nothing extra is needed
on the host.
"""

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

from lab.stack import ROOT

BASE_IMAGE = "detection-lab/base"
WINDOW = 3  # seconds of slack around an episode's start and end


def packet_times(pcap, source, destination, ports):
    """Return the epoch time of every packet from source to destination on ports."""
    clause = " or ".join(f"port {port}" for port in ports)
    bpf = f"src host {source} and dst host {destination}" + (f" and ({clause})" if clause else "")
    folder = pcap.parent.resolve()
    result = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "-v", f"{folder}:/d:ro",
         "--entrypoint", "tcpdump", BASE_IMAGE, "-tt", "-n", "-r", f"/d/{pcap.name}", bpf],
        capture_output=True, text=True, check=True,
    )  # fmt: skip
    times = []
    for line in result.stdout.splitlines():
        try:
            times.append(float(line.split()[0]))
        except (ValueError, IndexError):
            continue
    return times


def check_episode(pcap, label):
    """Count the episode's packets that fall inside its time window."""
    times = packet_times(pcap, label["source"], label["destination"], label["dest_ports"])
    low, high = label["start_epoch"] - WINDOW, label["end_epoch"] + WINDOW
    return sum(low <= t <= high for t in times)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 16), b""):
            digest.update(block)
    return digest.hexdigest()


def verify_session(session_dir):
    """Check one session. Return (ok, list of problem strings, per-type counts)."""
    session_dir = Path(session_dir)
    pcap = session_dir / "session.pcap"
    manifest = json.loads((session_dir / "manifest.json").read_text())
    problems, counts = [], {}
    if manifest.get("pcap_sha256") and sha256(pcap) != manifest["pcap_sha256"]:
        problems.append(f"{session_dir.name}: pcap hash does not match the manifest")
    for line in (session_dir / "labels.jsonl").read_text().splitlines():
        label = json.loads(line)
        found = check_episode(pcap, label)
        key = (label["attack_type"], label["version"])
        tally = counts.setdefault(key, {"episodes": 0, "present": 0, "packets": 0})
        tally["episodes"] += 1
        tally["present"] += found > 0
        tally["packets"] += found
        where = f"{session_dir.name}/{label['episode_id']}"
        if label["kind"] == "attack" and found == 0:
            problems.append(f"{where}: {label['attack_type']} not in pcap")
        # A non-zero exit means the client was stopped before it finished, usually
        # because the episode started too late and the session ended under it. Its
        # packets may be present but the attack is incomplete, so the answer key
        # cannot be trusted for it.
        if label["kind"] == "attack" and label.get("exit_code") not in (0, None):
            problems.append(
                f"{where}: {label['attack_type']} cut short (exit {label['exit_code']})"
            )
    return not problems, problems, counts


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="?", default=str(ROOT / "data" / "dev"))
    args = parser.parse_args(argv)
    sessions = sorted(p.parent for p in Path(args.root).glob("*/manifest.json"))
    if not sessions:
        print(f"No sessions found under {args.root}")
        return 1

    totals, all_problems = {}, []
    for session_dir in sessions:
        ok, problems, counts = verify_session(session_dir)
        all_problems += problems
        for key, tally in counts.items():
            running = totals.setdefault(key, {"episodes": 0, "present": 0, "packets": 0})
            for field_ in running:
                running[field_] += tally[field_]
        print(f"{'ok  ' if ok else 'FAIL'} {session_dir.name}")

    print(f"\n{'episode type':<24}{'version':<8}{'present / run':<14}packets")
    for name, version in sorted(totals):
        tally = totals[(name, version)]
        print(
            f"{name:<24}{version or '-':<8}{tally['present']:>6} / {tally['episodes']:<5}{tally['packets']:>10}"
        )
    if all_problems:
        print("\nProblems:")
        for problem in all_problems:
            print(f"  {problem}")
    return 1 if all_problems else 0


if __name__ == "__main__":
    sys.exit(main())
