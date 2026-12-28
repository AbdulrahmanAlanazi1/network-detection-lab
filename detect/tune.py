"""Shows how the rules behave on the development sessions.

    python3 -m detect.tune            print the tables
    python3 -m detect.tune --write    also save them in docs/detections/

The first table shows the highest value each kind of episode reached for every
quantity that a rule counts, next to the rule's threshold. It shows how much
room there is between normal use and the threshold. The second table shows
which episodes made each rule alert.

This is for choosing thresholds. The real test uses new sessions, later.
"""

import argparse
import json
import sys
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from detect.sensors import RULES, all_alerts, zeek_records
from lab.stack import ROOT

REPORT = ROOT / "docs" / "detections" / "development-results.md"
AFTER = 60  # seconds after an episode in which an alert still belongs to it

RULE_NAMES = {
    "1000001": "Fast port scan",
    "LabScan::Slow_Scan": "Slow port scan",
    "1000002": "SSH guessing",
    "1000003": "SQL injection",
    "1000004": "Page discovery",
    "LabBeacon::Regular_Requests": "Beacon",
    "LabDNS::High_Volume": "DNS volume",
}
TODO_FILES = {
    "1000003": RULES / "suricata" / "web-sqli.rules",
    "LabBeacon::Regular_Requests": RULES / "zeek" / "beacon.zeek",
}
FAILED = {"REJ", "S0"}  # Zeek's names for a refused and an unanswered connection


def peak(events, window, measure):
    """Return the highest value of measure() over any stretch of this many seconds.

    events is a list of (time, value). measure() gets the values in the stretch.
    """
    events = sorted(events)
    highest = start = 0
    for end in range(len(events)):
        while events[end][0] - events[start][0] >= window:
            start += 1
        highest = max(highest, measure([value for _, value in events[start : end + 1]]))
    return highest


def distinct(values):
    return len(set(values))


def characters(values):
    """The length of the different names, for the domain that has the most."""
    totals = defaultdict(set)
    for domain, rest in values:
        totals[domain].add(rest)
    return max((sum(map(len, names)) for names in totals.values()), default=0)


def quantities(records):
    """Work out what each rule counts, from one computer's Zeek records."""
    tcp = [r for r in records if r["log"] == "conn" and r["proto"] == "tcp"]
    failed = [(r["ts"], r["id.resp_p"]) for r in tcp if r["conn_state"] in FAILED]
    ssh = [(r["ts"], 1) for r in records if r["log"] == "ssh" and r.get("client")]
    missing = [(r["ts"], 1) for r in records if r["log"] == "http" and r.get("status_code") == 404]
    names = []
    for r in records:
        parts = r.get("query", "").split(".") if r["log"] == "dns" else []
        if len(parts) >= 3:
            names.append((r["ts"], (".".join(parts[-2:]), ".".join(parts[:-2]))))
    return {
        "connections in 10 s": peak([(r["ts"], 1) for r in tcp], 10, len),
        "failed ports in 10 min": peak(failed, 600, distinct),
        "SSH sessions in 60 s": peak(ssh, 60, len),
        "404 answers in 60 s": peak(missing, 60, len),
        "DNS characters in 5 min": peak(names, 300, characters),
    }


THRESHOLDS = {
    "connections in 10 s": 50,
    "failed ports in 10 min": 10,
    "SSH sessions in 60 s": 10,
    "404 answers in 60 s": 15,
    "DNS characters in 5 min": 500,
}


def owner(alert, labels):
    """Return the episode an alert belongs to, or None.

    The two addresses may be either way round, because one rule reads the
    server's answers.
    """
    pair = {alert["source"], alert["destination"]}
    for label in labels:
        same_pair = pair == {label["source"], label["destination"]}
        in_time = label["start_epoch"] <= alert["time"] <= label["end_epoch"] + AFTER
        if same_pair and in_time:
            return label
    return None


def kind(label):
    return (
        f"{label['attack_type']} ({label['version']})" if label["version"] else label["attack_type"]
    )


def examine(folder):
    """Return this session's episodes, with their quantities and the rules that fired."""
    labels = [json.loads(line) for line in (folder / "labels.jsonl").read_text().splitlines()]
    capture = folder / "session.pcap"
    by_source = defaultdict(list)
    for record in zeek_records(capture):
        by_source[record.get("id.orig_h")].append(record)
    fired = defaultdict(set)
    unowned = 0
    for alert in all_alerts(capture):
        label = owner(alert, labels)
        if label:
            fired[label["episode_id"]].add(alert["rule"])
        else:
            unowned += 1
    episodes = [
        (
            label["kind"],
            kind(label),
            quantities(by_source[label["source"]]),
            fired[label["episode_id"]],
        )
        for label in labels
    ]
    return episodes, unowned


def table(header, rows):
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    return "\n".join(lines + ["| " + " | ".join(map(str, row)) + " |" for row in rows])


def report(folders):
    with ThreadPoolExecutor(3) as pool:
        results = list(pool.map(examine, folders))
    episodes = [episode for found, _ in results for episode in found]
    kinds = sorted({(k != "attack", name) for k, name, _, _ in episodes})
    run = Counter(name for _, name, _, _ in episodes)

    values = [["**Threshold**", "", *(f"**{THRESHOLDS[q]}**" for q in THRESHOLDS)]]
    fired = []
    for is_normal, name in kinds:
        mine = [e for e in episodes if e[1] == name]
        side = "normal" if is_normal else "attack"
        values.append([name, side, *(max(e[2][q] for e in mine) for q in THRESHOLDS)])
        counts = [sum(rule in e[3] for e in mine) for rule in RULE_NAMES]
        fired.append([name, side, run[name], *(count or "" for count in counts)])

    unwritten = [
        RULE_NAMES[rule] for rule, path in TODO_FILES.items() if "TODO(me)" in path.read_text()
    ]
    note = f"\nNot written yet, so always empty: {', '.join(unwritten)}.\n" if unwritten else ""
    return f"""# Results on the development sessions

Written by `python3 -m detect.tune --write` from {len(folders)} development sessions. These
sessions were used to choose the thresholds, so the numbers here are not a fair
test. The fair test uses new sessions.

## The highest value each kind of episode reached

{table(["Episode", "Kind", *THRESHOLDS], values)}

## How many episodes made each rule alert

{table(["Episode", "Kind", "Run", *RULE_NAMES.values()], fired)}
{note}
Alerts that belong to no episode: {sum(unowned for _, unowned in results)}.
"""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sessions", type=Path, default=ROOT / "data" / "dev")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args(argv)
    folders = sorted(path.parent for path in args.sessions.glob("*/manifest.json"))
    if not folders:
        print("There are no development sessions. Create them with: make sessions")
        return 1
    text = report(folders)
    print(text)
    if args.write:
        REPORT.parent.mkdir(parents=True, exist_ok=True)
        REPORT.write_text(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
