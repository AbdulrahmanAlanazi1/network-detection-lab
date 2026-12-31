"""Writes the web report: one page with the results, a chart and every attack.

    python3 -m evaluation.report

It uses the same saved table, frozen detectors and sums as evaluation.evaluate,
and writes docs/index.html. The page needs no other files and no internet.
"""

import argparse
import json
from html import escape
from pathlib import Path

import numpy as np
from sklearn.metrics import precision_recall_curve

from evaluation import scoring
from evaluation.evaluate import MODELS, all_detectors
from evaluation.table import TABLES, load
from evaluation.windows import SCORED
from lab.stack import ROOT
from ml.train import attack_kinds, load_frozen, matrix, never_seen

PAGE = ROOT / "docs" / "index.html"
TEMPLATE = Path(__file__).with_name("report.html")
CODE = "https://github.com/AbdulrahmanAlanazi1/network-detection-lab"
RARE_DEFAULT = 1 / 10_000
NAMES = {
    "port-scan": "Port scan",
    "ssh-guess": "SSH password guessing",
    "sql-injection": "SQL injection",
    "page-discovery": "Hidden page discovery",
    "web-beacon": "Web beaconing",
    "dns-exfil": "Data hidden in DNS",
}
LANES = {"Rules": "Rules", "Random forest, equal": "Random forest"}


def cells(values, tag="td"):
    return "".join(f"<{tag}>{value}</{tag}>" for value in values)


def headline(rows, detectors, matched):
    """One line for each detector: attacks caught and false alarms."""
    lines = []
    _, normal = scoring.sides(rows)
    for name, detector in [*detectors.items(), *matched.items()]:
        found = scoring.episodes(rows, detector)
        caught = ["{} of {}".format(*scoring.tally(found, version=v)) for v in ("loud", "quiet")]
        alarms = int((detector["flags"] & normal).sum())
        head = f'<th scope="row">{escape(name)}</th>'
        lines.append(f"<tr>{head}{cells([*caught, alarms])}</tr>")
    return "\n".join(lines)


def caught_grid(rows, detectors):
    found = [scoring.episodes(rows, detector) for detector in detectors.values()]
    lines = []
    for activity, version in attack_kinds(rows):
        line = f'<th scope="row">{escape(NAMES.get(activity, activity))}, {version}</th>'
        for episodes in found:
            hit, whole = scoring.tally(episodes, activity=activity, version=version)
            level = 0 if not hit else 2 if hit / whole > 0.75 else 1
            line += f'<td class="level{level}">{hit} of {whole}</td>'
        lines.append(f"<tr>{line}</tr>")
    return "\n".join(lines)


def unseen_grid(rows, scores, facts):
    """Random forest on each attack when trained with it vs. without it."""
    lines = []
    totals = [[0, 0], [0, 0]]
    for activity, version in attack_kinds(rows):
        line = f'<th scope="row">{escape(NAMES.get(activity, activity))}, {version}</th>'
        for slot, name in enumerate(("Random forest", never_seen(activity))):
            flags = scores[name] > facts["thresholds"][name]["equal"]
            found = scoring.episodes(rows, {"flags": flags, "immediate": False})
            hit, whole = scoring.tally(found, activity=activity, version=version)
            totals[slot][0] += hit
            totals[slot][1] += whole
            level = 0 if not hit else 2 if hit / whole > 0.75 else 1
            line += f'<td class="level{level}">{hit} of {whole}</td>'
        lines.append(f"<tr>{line}</tr>")
    summary = '<th scope="row"><strong>All attacks</strong></th>'
    for hit, whole in totals:
        level = 0 if not hit else 2 if whole and hit / whole > 0.75 else 1
        summary += f'<td class="level{level}"><strong>{hit} of {whole}</strong></td>'
    lines.append(f"<tr>{summary}</tr>")
    return "\n".join(lines)


def rare_rates(rows, detectors):
    """Per-detector recall and false alarm rate for the base-rate slider."""
    is_attack, normal = scoring.sides(rows)
    items = []
    for name, detector in detectors.items():
        hit = float((detector["flags"] & is_attack).sum() / is_attack.sum())
        false = float((detector["flags"] & normal).sum() / normal.sum())
        capped = false == 0
        if capped:
            false = float(scoring.highest_rate_not_ruled_out(int(normal.sum())))
        items.append({"name": name, "recall": hit, "false": false, "capped": capped})
    return items


def rare_rows(rates, base_rate=RARE_DEFAULT):
    lines = []
    for item in rates:
        share = scoring.true_alert_share(item["recall"], item["false"], base_rate)
        words = f"1 in {1 / share:,.0f}" if share else "none"
        star = "*" if item["capped"] else ""
        head = f'<th scope="row">{escape(item["name"])}</th>'
        body = cells(
            [
                f"{item['recall'] * 100:.1f}%",
                f"{item['false'] * 100:.2f}%{star}",
                f"{share * 100:.2f}%",
                words,
            ]
        )
        lines.append(f"<tr>{head}{body}</tr>")
    return "\n".join(lines)


def curves(rows, scores, rules):
    """The points of the precision and recall chart, thinned out to keep the page small."""
    is_attack, _ = scoring.sides(rows)
    lines = {}
    for name in MODELS:
        precision, recall, _ = precision_recall_curve(is_attack, scores[name])
        points = {round(float(r), 3): round(float(p), 3) for p, r in zip(precision, recall)}
        lines[name] = sorted(points.items())
    hits = (rules & is_attack).sum()
    point = [round(float(hits / is_attack.sum()), 3), round(float(hits / max(rules.sum(), 1)), 3)]
    return {"lines": lines, "rules": point}


def timeline(rows, detectors):
    """For each session with attacks: every attack, minute by minute, and who noticed."""
    sessions = {}
    for number, row in enumerate(rows):
        if row["side"] == "attack":
            attacks = sessions.setdefault(row["session"], {})
            attacks.setdefault(row["episode"], []).append((number, row))
    parts = []
    for index, (session, attacks) in enumerate(sorted(sessions.items())):
        minutes = int(next(iter(attacks.values()))[0][1]["session_seconds"] // 60)
        lines = []
        for windows in sorted(attacks.values(), key=lambda w: int(w[0][1]["window"])):
            first = windows[0][1]
            label = f"{NAMES.get(first['activity'], first['activity'])}, {first['version']}"
            for position, (name, short) in enumerate(LANES.items()):
                flags = {
                    int(row["window"]): bool(detectors[name]["flags"][n]) for n, row in windows
                }
                boxes = ""
                for minute in range(minutes):
                    state = {None: "", True: "alert", False: "missed"}[flags.get(minute)]
                    words = {"": "", "alert": "alert", "missed": "attack, no alert"}[state]
                    hint = f' title="Minute {minute + 1}: {words}"' if state else ""
                    boxes += f'<td class="{state}"{hint}><span>{words}</span></td>'
                head = f'<th scope="rowgroup" rowspan="{len(LANES)}">{escape(label)}</th>'
                line = f'{head if not position else ""}<th scope="row">{short}</th>{boxes}'
                lines.append(f'<tr class="lane{position}">{line}</tr>')
        ticks = cells(["Attack", "Detector", *range(1, minutes + 1)], "th")
        opened = " open" if not index else ""
        parts.append(
            f"<details{opened}><summary>{escape(session)}</summary>"
            f'<div class="scroll"><table class="time"><thead><tr>{ticks}</tr></thead>'
            f"<tbody>{''.join(lines)}</tbody></table></div></details>"
        )
    return "\n".join(parts)


def hybrid_rows(rows, detectors, scores, facts):
    """Compare standalone detectors with simple Rules OR ML hybrids."""
    _, normal = scoring.sides(rows)
    rule_flags = detectors["Rules"]["flags"]

    def unseen_caught(budget, use_rules):
        hits = 0
        total = 0
        for activity, version in attack_kinds(rows):
            name = never_seen(activity)
            flags = scores[name] > facts["thresholds"][name][budget]
            if use_rules:
                flags = flags | rule_flags
            found = scoring.episodes(rows, {"flags": flags, "immediate": False})
            hit, whole = scoring.tally(found, activity=activity, version=version)
            hits += hit
            total += whole
        return f"{hits} of {total}"

    combos = [
        ("Rules", rule_flags, True, None),
        (
            "Random forest (strict)",
            detectors["Random forest, strict"]["flags"],
            False,
            ("strict", False),
        ),
        (
            "Random forest (equal)",
            detectors["Random forest, equal"]["flags"],
            False,
            ("equal", False),
        ),
        (
            "Rules OR Isolation Forest (strict)",
            rule_flags | detectors["Isolation Forest, strict"]["flags"],
            False,
            None,
        ),
        (
            "Rules OR Random forest (strict)",
            rule_flags | detectors["Random forest, strict"]["flags"],
            False,
            ("strict", True),
        ),
    ]
    lines = []
    for name, flags, immediate, unseen_spec in combos:
        found = scoring.episodes(rows, {"flags": flags, "immediate": immediate})
        caught = ["{} of {}".format(*scoring.tally(found, version=v)) for v in ("loud", "quiet")]
        alarms = int((flags & normal).sum())
        if unseen_spec is None:
            all_caught = scoring.tally(found)
            unseen_text = f"{all_caught[0]} of {all_caught[1]}"
        else:
            unseen_text = unseen_caught(*unseen_spec)
        head = f'<th scope="row">{escape(name)}</th>'
        lines.append(f"<tr>{head}{cells([*caught, alarms, unseen_text])}</tr>")
    return "\n".join(lines)


def page(rows, trained, facts):
    rows = [row for row in rows if row["side"] in SCORED]
    is_attack, normal = scoring.sides(rows)
    features = matrix(rows)
    scores = {name: model.score(features) for name, model in trained.items()}
    detectors = all_detectors(rows, scores, facts)
    equal = {name: d for name, d in detectors.items() if not name.endswith("strict")}
    alarms = int((detectors["Rules"]["flags"] & normal).sum())
    limit = scoring.threshold_for_alarms(scores["Random forest"], normal, alarms)
    matched = {
        "Random forest, as few false alarms as the rules": {
            "flags": np.asarray(scores["Random forest"]) > limit,
            "immediate": False,
        }
    }
    rates = rare_rates(rows, equal)
    kinds = {row["session"]: row["session_kind"] for row in rows}
    values = {
        "sessions": len(kinds),
        "attack_sessions": sum(kind == "attack" for kind in kinds.values()),
        "attack_windows": int(is_attack.sum()),
        "normal_windows": int(normal.sum()),
        "headline": headline(rows, equal, matched),
        "columns": cells([escape(name.replace(", equal", "")) for name in equal], "th"),
        "grid": caught_grid(rows, equal),
        "unseen": unseen_grid(rows, scores, facts),
        "hybrid": hybrid_rows(rows, detectors, scores, facts),
        "rare_rows": rare_rows(rates),
        "rare_data": json.dumps(rates),
        "curves": json.dumps(curves(rows, scores, detectors["Rules"]["flags"])),
        "timeline": timeline(rows, detectors),
        "code": CODE,
    }
    text = TEMPLATE.read_text()
    for name, value in values.items():
        text = text.replace("{{" + name + "}}", str(value))
    return text


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--table", type=Path, default=TABLES / "test.csv")
    parser.add_argument("--out", type=Path, default=PAGE)
    args = parser.parse_args(argv)
    trained, facts = load_frozen()
    args.out.write_text(page(load(args.table), trained, facts))
    print(f"Wrote {args.out}")


if __name__ == "__main__":
    main()
