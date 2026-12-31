"""Score any saved packet capture with the frozen rules and ML detectors.

    python3 -m evaluation.score_pcap
    python3 -m evaluation.score_pcap path/to/capture.pcap --budget strict
    python3 -m evaluation.score_pcap path/to/capture.pcap --ecs-out out/alerts.ndjson

Runs Suricata, Zeek, and the frozen learning models against one capture without
needing labels. Prints every flagged (pair, minute) window and optionally
exports Elastic Common Schema (ECS) JSON lines for SIEM ingestion.
"""

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from detect.sensors import all_alerts, zeek_records
from evaluation.evaluate import MODELS
from evaluation.windows import WINDOW, active_windows, session_start, unit_of_alert
from lab.stack import ROOT
from ml.features import feature_rows
from ml.train import load_frozen, matrix

SAMPLE = ROOT / "data" / "samples" / "example-session" / "session.pcap"
RULE_META = {
    "1000001": ("Possible port scan", "T1046"),
    "1000002": ("Possible SSH password guessing", "T1110.001"),
    "1000003": ("Possible SQL injection", "T1190"),
    "1000004": ("Possible hidden page discovery", "T1595.003"),
    "LabScan::Slow_Scan": ("Slow port scan", "T1046"),
    "LabBeacon::Regular_Requests": ("Regular web requests", "T1071.001"),
    "LabDNS::High_Volume": ("High DNS subdomain volume", "T1048.003"),
}


def score_records(records, alerts, trained, facts, budget="equal"):
    """Score every active (pair, minute) window from Zeek records and rule alerts."""
    if not records:
        return []
    start = session_start(records)
    units = active_windows(records)
    features = feature_rows(records)
    raised = {unit: [] for unit in units}
    for alert in alerts:
        unit = unit_of_alert(alert, units, start)
        if unit is not None:
            raised[unit].append(alert)

    rows = [features[unit] for unit in units]
    x = matrix(rows)
    model_scores = {name: trained[name].score(x) for name in MODELS}
    thresholds = facts["thresholds"]

    results = []
    for index, unit in enumerate(units):
        pair, window = unit
        rules = sorted({alert["rule"] for alert in raised[unit]})
        scores = {name: float(model_scores[name][index]) for name in MODELS}
        flagged_models = [name for name in MODELS if scores[name] > thresholds[name][budget]]
        flagged = bool(rules or flagged_models)
        results.append(
            {
                "pair": pair,
                "window": window,
                "window_start": start + window * WINDOW,
                "window_end": start + (window + 1) * WINDOW,
                "rules": rules,
                "alerts": raised[unit],
                "scores": scores,
                "flagged_models": flagged_models,
                "flagged": flagged,
            }
        )
    return results


def to_ecs(scored, capture_name):
    """Build Elastic Common Schema (ECS) alert documents from scored windows."""
    docs = []
    for item in scored:
        source, destination = item["pair"]
        for alert in item["alerts"]:
            name, technique = RULE_META.get(alert["rule"], (alert["rule"], None))
            doc = {
                "@timestamp": datetime.fromtimestamp(alert["time"], tz=UTC).isoformat(),
                "ecs": {"version": "8.11.0"},
                "event": {
                    "kind": "alert",
                    "category": ["network", "intrusion_detection"],
                    "dataset": f"network-detection-lab.{alert['detector']}",
                },
                "rule": {"id": alert["rule"], "name": name, "ruleset": alert["detector"]},
                "source": {"ip": alert["source"]},
                "destination": {"ip": alert["destination"]},
                "file": {"name": capture_name},
            }
            if technique:
                doc["threat"] = {"framework": "MITRE ATT&CK", "technique": {"id": [technique]}}
            docs.append(doc)
        for model_name in item["flagged_models"]:
            docs.append(
                {
                    "@timestamp": datetime.fromtimestamp(item["window_end"], tz=UTC).isoformat(),
                    "ecs": {"version": "8.11.0"},
                    "event": {
                        "kind": "alert",
                        "category": ["network", "intrusion_detection"],
                        "dataset": "network-detection-lab.ml",
                        "risk_score": round(item["scores"][model_name], 4),
                    },
                    "rule": {"id": model_name, "name": model_name, "ruleset": "ml"},
                    "source": {"ip": source},
                    "destination": {"ip": destination},
                    "file": {"name": capture_name},
                }
            )
    return docs


def format_summary(scored, capture, budget):
    flagged = [item for item in scored if item["flagged"]]
    lines = [
        f"Capture: {capture}",
        f"Windows scored: {len(scored)}, flagged ({budget} budget): {len(flagged)}",
    ]
    if not flagged:
        lines.append("No alerts raised.")
        return "\n".join(lines)
    lines.append("")
    lines.append(f"{'pair':<31}{'min':>4}  {'rules':<28}{'models'}")
    for item in flagged:
        pair = f"{item['pair'][0]} <-> {item['pair'][1]}"
        rules = ", ".join(item["rules"]) or "-"
        models = ", ".join(
            f"{name} ({item['scores'][name]:.2f})" for name in item["flagged_models"]
        )
        lines.append(f"{pair:<31}{item['window'] + 1:>4}  {rules:<28}{models or '-'}")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", nargs="?", type=Path, default=SAMPLE)
    parser.add_argument("--budget", choices=["equal", "strict"], default="equal")
    parser.add_argument("--ecs-out", type=Path, default=None)
    args = parser.parse_args(argv)
    if not args.pcap.exists():
        print(f"Capture not found: {args.pcap}", file=sys.stderr)
        return 1
    trained, facts = load_frozen()
    records = zeek_records(args.pcap)
    alerts = all_alerts(args.pcap)
    scored = score_records(records, alerts, trained, facts, budget=args.budget)
    print(format_summary(scored, args.pcap, args.budget))
    if args.ecs_out:
        args.ecs_out.parent.mkdir(parents=True, exist_ok=True)
        docs = to_ecs(scored, args.pcap.name)
        args.ecs_out.write_text("".join(json.dumps(doc) + "\n" for doc in docs))
        print(f"\nWrote {len(docs)} ECS alerts to {args.ecs_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
