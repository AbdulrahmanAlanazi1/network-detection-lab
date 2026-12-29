"""Lists what each detector got wrong in the test, to help explain why.

    python3 -m evaluation.explain                              every miss and false alarm
    python3 -m evaluation.explain --logs test-03 --pair 4      the Zeek log lines of one pair

The second form reads the capture, so it needs Docker and the test sessions.
"""

import argparse
import json
import sys

from detect.sensors import all_alerts, zeek_records
from evaluation.evaluate import all_detectors
from evaluation.scoring import episodes
from evaluation.table import TABLES, load
from evaluation.windows import SCORED, active_windows, record_pair
from lab.stack import ROOT
from ml.features import FEATURES
from ml.train import load_frozen, matrix


def mistakes(rows, detectors, scores):
    """Return {detector: (missed attacks, false alarms)} as readable lines."""
    found = {}
    for name, detector in detectors.items():
        missed = [
            f"{session} {episode}: {facts['activity']} ({facts['version']})"
            for (session, episode), facts in sorted(episodes(rows, detector).items())
            if not facts["caught"]
        ]
        alarms = []
        for index, (row, flag) in enumerate(zip(rows, detector["flags"], strict=True)):
            if flag and row["side"] == "normal":
                shown = ", ".join(f"{f}={row[f]:g}" for f in FEATURES if row[f])
                score = scores.get(name.split(",")[0])
                why = row["rules"] if score is None else f"score {score[index]:.2f}"
                alarms.append(
                    f"{row['session']} pair {row['pair']} minute {row['window']}: "
                    f"{row['activity']}, {why} [{shown}]"
                )
        found[name] = (missed, alarms)
    return found


def log_lines(session, number):
    """Print the Zeek records and alerts of one numbered pair, in order of time."""
    capture = ROOT / "data" / "test" / session / "session.pcap"
    records = zeek_records(capture)
    pair = sorted({pair for pair, _ in active_windows(records)})[number]
    mine = [record for record in records if record_pair(record) == pair]
    for record in sorted(mine, key=lambda record: record["ts"]):
        print(json.dumps(record))
    for alert in all_alerts(capture):
        if {alert["source"], alert["destination"]} == set(pair):
            print("ALERT", json.dumps(alert))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--logs", metavar="SESSION")
    parser.add_argument("--pair", type=int)
    args = parser.parse_args(argv)
    if args.logs:
        log_lines(args.logs, args.pair)
        return 0
    detectors, facts = load_frozen()
    rows = [row for row in load(TABLES / "test.csv") if row["side"] in SCORED]
    scores = {name: model.score(matrix(rows)) for name, model in detectors.items()}
    for name, (missed, alarms) in mistakes(
        rows, all_detectors(rows, scores, facts), scores
    ).items():
        print(f"\n== {name}: {len(missed)} attacks missed, {len(alarms)} false alarms")
        print("\n".join([f"missed  {line}" for line in missed] + [f"alarm   {a}" for a in alarms]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
