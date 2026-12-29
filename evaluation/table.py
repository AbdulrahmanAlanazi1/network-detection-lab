"""Saves everything the scoring needs from a set of sessions in one small table.

    python3 -m evaluation.table --stage dev

Each row is one unit: a pair of computers in one 60-second window. It holds
what the unit really was, which rules raised an alert in it, and its features.
The table is small enough for git, so every result can be rebuilt without the
packet captures. It holds no addresses: pairs are only numbered.
"""

import argparse
import csv
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from detect.sensors import all_alerts, zeek_records
from evaluation.windows import WINDOW, active_windows, session_start, truth, unit_of_alert
from lab.stack import ROOT
from ml.features import FEATURES, feature_rows

TABLES = ROOT / "data" / "tables"
ABOUT = [
    "session",
    "session_kind",  # normal or attack
    "session_seconds",
    "pair",
    "window",
    "side",  # attack, normal, after or lookup, see evaluation/windows.py
    "activity",  # what the client was doing
    "version",  # loud or quiet, for attacks
    "episode",
    "rules",  # the rules that raised an alert, separated by spaces
    "first_alert",  # seconds from the start of the episode to the first of them
    "window_end",  # seconds from the start of the episode to the end of the window
]


def unit_rows(session, manifest, labels, records, alerts):
    """Return the table rows of one session."""
    start = session_start(records)
    units = active_windows(records)
    sides = truth(units, labels, start)
    features = feature_rows(records)
    raised = {unit: [] for unit in units}
    for alert in alerts:
        unit = unit_of_alert(alert, units, start)
        if unit is None:
            raise ValueError(f"{session}: an alert belongs to no traffic: {alert}")
        raised[unit].append(alert)
    numbers = {pair: i for i, pair in enumerate(sorted({pair for pair, _ in units}))}

    rows = []
    for unit in units:
        pair, window = unit
        side, label = sides[unit]
        row = {
            "session": session,
            "session_kind": manifest["kind"],
            "session_seconds": manifest["duration"],
            "pair": numbers[pair],
            "window": window,
            "side": side,
            "activity": label["attack_type"] if label else "name lookup",
            "version": (label or {}).get("version") or "",
            "episode": label["episode_id"] if label else "",
            "rules": " ".join(sorted({alert["rule"] for alert in raised[unit]})),
            "first_alert": "",
            "window_end": "",
        }
        if side == "attack":
            began = label["start_epoch"]
            row["window_end"] = round(start + (window + 1) * WINDOW - began, 1)
            if raised[unit]:
                row["first_alert"] = round(min(a["time"] for a in raised[unit]) - began, 1)
        rows.append(row | {name: round(features[unit][name], 6) for name in FEATURES})
    return rows


def examine(folder):
    labels = [json.loads(line) for line in (folder / "labels.jsonl").read_text().splitlines()]
    manifest = json.loads((folder / "manifest.json").read_text())
    capture = folder / "session.pcap"
    return unit_rows(folder.name, manifest, labels, zeek_records(capture), all_alerts(capture))


def save(rows, path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, ABOUT + FEATURES, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def load(path):
    """Read a table back, with the features as numbers."""
    with Path(path).open(newline="") as handle:
        rows = list(csv.DictReader(handle))
    for row in rows:
        row.update({name: float(row[name]) for name in FEATURES})
        row["session_seconds"] = float(row["session_seconds"])
        for name in ("first_alert", "window_end"):
            row[name] = float(row[name]) if row[name] else None
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", choices=["dev", "test"], default="dev")
    args = parser.parse_args(argv)
    folders = sorted(p.parent for p in (ROOT / "data" / args.stage).glob("*/manifest.json"))
    if not folders:
        print(f"There are no {args.stage} sessions in data/{args.stage}.")
        return 1
    with ThreadPoolExecutor(3) as pool:
        rows = [row for found in pool.map(examine, folders) for row in found]
    path = TABLES / f"{args.stage}.csv"
    save(rows, path)
    count = {
        side: sum(r["side"] == side for r in rows)
        for side in ("attack", "normal", "after", "lookup")
    }
    print(f"{path.relative_to(ROOT)}: {len(rows)} units from {len(folders)} sessions, {count}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
