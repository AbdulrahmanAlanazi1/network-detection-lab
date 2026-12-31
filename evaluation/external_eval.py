"""Run the frozen v1.0 rules and ML models on external public packet captures.

    python3 -m evaluation.external_eval \
        --capture "CTU-Normal-28 (Alexa top 1,000)=normal:out/external/ctu-normal-28.pcap" \
        --capture "CTU-13 Scenario 1 (Neris botnet)=malware:out/external/ctu13-scenario1-neris.pcap" \
        --capture "CTU-13 Scenario 5 (Virut botnet)=malware:out/external/ctu13-scenario5-virut.pcap"

Tests cross-dataset domain shift with zero retraining and zero threshold
changes. Keeps frozen v1.0 artefacts untouched and writes a standalone report.
"""

import argparse
import bisect
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

from detect.sensors import all_alerts, zeek_records
from evaluation.evaluate import MODELS, percent
from evaluation.windows import WINDOW, active_windows, record_pair, session_start, window_of
from lab.stack import ROOT
from ml.features import TRAILING, describe
from ml.train import load_frozen, markdown, matrix

OUTPUT = ROOT / "docs" / "results" / "external-ctu13.md"


def fast_feature_rows(records):
    """Same 19 features as ml.features.feature_rows, using bisect for large captures."""
    start = session_start(records)
    by_pair = defaultdict(list)
    for record in records:
        pair = record_pair(record)
        if pair:
            by_pair[pair].append(record)
    times_by_pair = {}
    for pair, items in by_pair.items():
        items.sort(key=lambda r: r["ts"])
        times_by_pair[pair] = [r["ts"] for r in items]

    units = active_windows(records)
    rows = {}
    for pair, number in units:
        low = start + number * WINDOW
        high = low + WINDOW
        items = by_pair[pair]
        ts_list = times_by_pair[pair]
        i_trail = bisect.bisect_left(ts_list, high - TRAILING)
        i_low = bisect.bisect_left(ts_list, low, i_trail)
        i_high = bisect.bisect_left(ts_list, high, i_low)
        rows[(pair, number)] = describe(items[i_low:i_high], items[i_trail:i_high])
    return units, start, rows


def map_alerts_to_units(alerts, units, start):
    """Map each sensor alert to its (pair, window) unit using binary search."""
    windows_by_pair = defaultdict(list)
    for pair, number in units:
        windows_by_pair[pair].append(number)
    raised = defaultdict(set)
    for alert in alerts:
        pair = tuple(sorted((alert["source"], alert["destination"])))
        numbers = windows_by_pair.get(pair)
        if not numbers:
            continue
        target = window_of(alert["time"], start)
        pos = bisect.bisect_right(numbers, target)
        if pos > 0:
            raised[(pair, numbers[pos - 1])].add(alert["rule"])
    return raised


def evaluate_capture(name, kind, pcap, trained, facts):
    """Run frozen Suricata, Zeek, and ML models on one external capture."""
    records = zeek_records(pcap)
    alerts = all_alerts(pcap)
    units, start, features = fast_feature_rows(records)
    raised = map_alerts_to_units(alerts, units, start)

    rows = [features[unit] for unit in units]
    x = matrix(rows)
    scores = {model_name: trained[model_name].score(x) for model_name in MODELS}
    rule_flags = np.array([bool(raised.get(unit)) for unit in units])
    thresholds = facts["thresholds"]

    detectors = {"Rules": rule_flags}
    for budget in ("equal", "strict"):
        for model_name in MODELS:
            detectors[f"{model_name}, {budget}"] = (
                scores[model_name] > thresholds[model_name][budget]
            )
    detectors["Rules OR Random forest (strict)"] = rule_flags | detectors["Random forest, strict"]

    counts = {det: int(flags.sum()) for det, flags in detectors.items()}
    rates = {det: float(flags.mean()) if len(units) else 0.0 for det, flags in detectors.items()}
    rule_counts = Counter(alert["rule"] for alert in alerts)
    log_counts = Counter(r["log"] for r in records)
    ts_values = [r["ts"] for r in records if record_pair(r)]
    duration_min = (max(ts_values) - min(ts_values)) / 60.0 if len(ts_values) >= 2 else 0.0

    return {
        "name": name,
        "kind": kind,
        "pcap": Path(pcap).name,
        "size_mb": Path(pcap).stat().st_size / (1024 * 1024),
        "duration_min": duration_min,
        "pairs": len({pair for pair, _ in units}),
        "windows": len(units),
        "log_counts": dict(log_counts),
        "rule_counts": dict(rule_counts),
        "flagged": counts,
        "rates": rates,
    }


def render_report(summaries):
    overview = [
        [
            s["name"],
            s["kind"],
            f"{s['size_mb']:.0f} MB",
            f"{s['duration_min']:.1f} min",
            f"{s['pairs']:,}",
            f"{s['windows']:,}",
            ", ".join(
                f"{log}: {s['log_counts'][log]:,}"
                for log in ("conn", "http", "dns", "ssl", "ssh")
                if s["log_counts"].get(log)
            )
            or "none",
        ]
        for s in summaries
    ]

    det_names = list(summaries[0]["flagged"]) if summaries else []
    flag_rows = []
    for det in det_names:
        line = [det]
        for s in summaries:
            line.append(f"{s['flagged'][det]:,} / {s['windows']:,} ({percent(s['rates'][det])})")
        flag_rows.append(line)

    rule_lines = []
    for s in summaries:
        fired = ", ".join(
            f"`{rule}` ({count:,})" for rule, count in sorted(s["rule_counts"].items())
        )
        rule_lines.append([s["name"], fired or "none"])

    return f"""# External public dataset test (Stratosphere Lab / CTU-13)

Written by `python3 -m evaluation.external_eval` using the **frozen v1.0**
Suricata rules, Zeek scripts, 19-feature extractor, and ML models from
`ml/frozen/` with **no retraining and no threshold adjustments**.

This test directly probes Pitfall 9 (lab-only evaluation) from
[docs/pitfalls.md](../pitfalls.md): how do detectors built and tuned on a small
synthetic lab behave when handed real-world captures from an unrelated network?

## Captures tested

All captures come from the public Stratosphere Lab Malware Capture Facility
Project (Czech Technical University in Prague, CTU-13 and CTU-Normal datasets).
Because the captures are large (223 MB total), they are downloaded locally into
`out/external/` rather than committed to git.

{markdown(["Capture", "Traffic type", "Size", "Duration", "Host pairs", "Windows", "Key Zeek logs"], overview)}

## Windows flagged by each frozen v1.0 detector

For `CTU-Normal-28` (normal web browsing of Alexa Top 1,000 sites, zero
attacks), **every flagged window is a false alarm**. For the two CTU-13 botnet
captures (recorded on infected VMs running real Neris and Virut malware, which
also generate background OS and DNS traffic), flagged windows show how much of
the unfamiliar real-world malware traffic trips the lab-trained detectors.

{markdown(["Detector", *(s["name"] for s in summaries)], flag_rows)}

## Which v1.0 rules fired

{markdown(["Capture", "Rules that fired (alert count)"], rule_lines)}

## What this domain-shift test shows

- **Real-world traffic breaks lab-tuned thresholds immediately.** Normal web
  browsing across real internet hosts (`CTU-Normal-28`) produces patterns,
  HTTPS connections, CDN lookups, and HTTP 404s that never existed in the
  synthetic lab, pushing false alarms far outside the lab's calibrated budget.
- **Unseen malware families do not match lab-only training assumptions.**
  Neris and Virut generate real botnet C2, fast-flux DNS, spam, and probing
  from outside the six synthetic attack scripts. Rules only fire when a
  specific signature or threshold is actually crossed (such as port scanning,
  high DNS volume, or regular HTTP requests), and the supervised models reflect
  domain shift rather than general threat understanding.
- **Honest conclusion:** strong in-lab precision and recall do not transfer
  automatically to real networks without re-tuning, allow-listing, and training
  on traffic from the target environment.

## Dataset citation

Garcia, Sebastian; Grill, Martin; Stiborek, Jan; Zunino, Alejandro (2014).
"An empirical comparison of botnet detection methods." *Computers & Security*,
45, 100-123. Public captures retrieved from https://mcfp.felk.cvut.cz/publicDatasets/.
"""


def parse_capture_spec(spec):
    name, rest = spec.split("=", 1)
    kind, path = rest.split(":", 1)
    return name.strip(), kind.strip(), Path(path.strip())


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--capture",
        action="append",
        required=True,
        help="Specification in the form 'Label=normal|malware:path/to/file.pcap'",
    )
    parser.add_argument("--out", type=Path, default=OUTPUT)
    args = parser.parse_args(argv)
    trained, facts = load_frozen()
    summaries = []
    for spec in args.capture:
        name, kind, path = parse_capture_spec(spec)
        if not path.exists():
            print(f"Capture not found: {path}", file=sys.stderr)
            return 1
        summaries.append(evaluate_capture(name, kind, path, trained, facts))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(render_report(summaries))
    print(f"Wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
