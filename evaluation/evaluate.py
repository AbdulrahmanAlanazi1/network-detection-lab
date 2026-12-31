"""Scores the frozen detectors on the test sessions and writes the results.

    python3 -m evaluation.evaluate

It reads the saved table of test windows and the detectors in ml/frozen/, and
writes every table and chart in docs/results/. It trains nothing and chooses
nothing: the thresholds were fixed on the development sessions.
"""

import argparse
import sys
from pathlib import Path

import numpy as np
from sklearn.metrics import average_precision_score, precision_recall_curve

from evaluation import charts, scoring
from evaluation.table import TABLES, load
from evaluation.windows import SCORED
from lab.stack import ROOT
from ml.train import attack_kinds, load_frozen, markdown, matrix, never_seen, rules_fingerprint

RESULTS = ROOT / "docs" / "results"
MODELS = ["Baseline", "Isolation Forest", "Random forest"]
RARE = 1 / 10_000


def percent(value, digits=1):
    return f"{value:.{digits}%}"


def with_interval(value, bounds):
    low, high = bounds
    return f"{percent(value)} ({percent(low)} to {percent(high)})"


def all_detectors(rows, scores, facts):
    """Return {name: flags for every row, and whether alerts come at once}."""
    rules = np.array([bool(row["rules"]) for row in rows])
    found = {"Rules": {"flags": rules, "immediate": True}}
    for budget in facts["budgets"]:
        for name in MODELS:
            flags = scores[name] > facts["thresholds"][name][budget]
            found[f"{name}, {budget}"] = {"flags": flags, "immediate": False}
    return found


def caught_table(rows, detectors):
    kinds = attack_kinds(rows)
    found = {name: scoring.episodes(rows, d) for name, d in detectors.items()}
    counts = [[scoring.tally(e, activity=a, version=v) for e in found.values()] for a, v in kinds]
    names = [f"{activity} ({version})" for activity, version in kinds]
    lines = [
        [name, *(f"{hit} of {whole}" for hit, whole in line)]
        for name, line in zip(names, counts, strict=True)
    ]
    for version in ("loud", "quiet"):
        totals = [scoring.tally(e, version=version) for e in found.values()]
        lines.append([f"**All {version}**", *(f"**{hit} of {whole}**" for hit, whole in totals)])
    return names, counts, lines


def episode_share(rows, detector, version):
    """The share of attacks caught, with its interval."""
    found = scoring.episodes(rows, detector)
    whole, part = {}, {}
    for (session, _), episode in found.items():
        if episode["version"] == version:
            whole[session] = whole.get(session, 0) + 1
            part[session] = part.get(session, 0) + episode["caught"]
    bounds = scoring.interval(rows, part, whole)
    return with_interval(sum(part.values()) / sum(whole.values()), bounds)


def quality_table(rows, detectors):
    is_attack, normal = scoring.sides(rows)
    lines = []
    for name, detector in detectors.items():
        flags = detector["flags"]
        hits, alarms = flags & is_attack, flags & normal
        count = lambda chosen: scoring.per_session(rows, chosen)
        shares = [
            (hits, flags & (is_attack | normal)),  # precision
            (hits, is_attack),  # recall
            (alarms, normal),  # false alarms
        ]
        lines.append([
            name,
            *(with_interval(part.sum() / max(whole.sum(), 1),
                            scoring.interval(rows, count(part), count(whole)))
              if whole.any() else "no alerts" for part, whole in shares),
            f"{scoring.alarms_per_hour(rows, flags):.1f}",
        ])  # fmt: skip
    return lines


def average_precision_interval(rows, is_attack, scores):
    sessions = np.array([row["session"] for row in rows])
    names, weights = scoring.resampled_sessions(rows, times=500)
    column = np.array([names.index(session) for session in sessions])
    values = [
        average_precision_score(is_attack, scores, sample_weight=weight[column])
        for weight in weights
    ]
    return tuple(np.percentile(values, [2.5, 97.5]))


def results(rows, detectors_trained, facts, folder, title):
    after, lookups = (sum(row["side"] == side for row in rows) for side in ("after", "lookup"))
    rows = [row for row in rows if row["side"] in SCORED]
    is_attack, normal = scoring.sides(rows)
    features = matrix(rows)
    scores = {name: model.score(features) for name, model in detectors_trained.items()}
    detectors = all_detectors(rows, scores, facts)
    folder.mkdir(parents=True, exist_ok=True)

    names, counts, caught = caught_table(rows, detectors)
    first = 1 + len(MODELS)  # the rules and the equal budget
    headers = [name.replace(", ", ",\n") for name in detectors]
    charts.caught_grid(names, headers[:first], [line[:first] for line in counts], folder)

    curves, precisions = {}, []
    for name in MODELS:
        precision, recall, _ = precision_recall_curve(is_attack, scores[name])
        curves[name] = (recall, precision)
        value = average_precision_score(is_attack, scores[name])
        low, high = average_precision_interval(rows, is_attack, scores[name])
        precisions.append([name, f"{value:.2f} ({low:.2f} to {high:.2f})"])
    rules = detectors["Rules"]["flags"]
    point = (
        (rules & is_attack).sum() / is_attack.sum(),
        (rules & is_attack).sum() / max(rules.sum(), 1),
    )
    charts.precision_recall(curves, point, folder)

    sources = {n: scoring.false_alarm_sources(rows, d["flags"]) for n, d in detectors.items()}
    activities = sorted({row["activity"] for row in rows if row["side"] == "normal"})
    source_lines = [
        [activity, sum(r["activity"] == activity and r["side"] == "normal" for r in rows),
         *(sources[name][activity] or "" for name in detectors)]
        for activity in activities
    ]  # fmt: skip

    alarms = int((rules & normal).sum())
    matched = {"Rules": detectors["Rules"]}
    for name in MODELS:
        threshold = scoring.threshold_for_alarms(scores[name], normal, alarms)
        matched[name] = {"flags": scores[name] > threshold, "immediate": False}
    matched_lines = [
        [name, int((d["flags"] & normal).sum()),
         *("{} of {}".format(*scoring.tally(scoring.episodes(rows, d), version=version))
           for version in ("loud", "quiet"))]
        for name, d in matched.items()
    ]  # fmt: skip

    unseen = []
    for activity, version in attack_kinds(rows):
        line = [f"{activity} ({version})"]
        for budget in facts["budgets"]:
            for name in ("Random forest", never_seen(activity)):
                flags = scores[name] > facts["thresholds"][name][budget]
                found = scoring.episodes(rows, {"flags": flags, "immediate": False})
                line.append(
                    "{} of {}".format(*scoring.tally(found, activity=activity, version=version))
                )
        unseen.append(line)

    rare = []
    for name, detector in detectors.items():
        hit = (detector["flags"] & is_attack).sum() / is_attack.sum()
        false = (detector["flags"] & normal).sum() / normal.sum()
        note = ""
        if false == 0:
            false, note = (
                scoring.highest_rate_not_ruled_out(normal.sum()),
                " (no false alarm seen, so this uses the highest rate the test cannot rule out)",
            )
        share = scoring.true_alert_share(hit, false, RARE)
        rare.append([name, percent(hit), percent(false, 2) + note, percent(share, 2),
                     f"1 in {1 / share:,.0f}" if share else "none"])  # fmt: skip

    delays = []
    for name, detector in detectors.items():
        found = scoring.episodes(rows, detector)
        middle = scoring.median_delays(found)
        delays.append([name, *(f"{middle[v]:.0f} s, from {scoring.tally(found, version=v)[0]}" if v in middle else "none caught" for v in ("loud", "quiet"))])  # fmt: skip

    sessions = {row["session"]: row["session_kind"] for row in rows}
    with_attacks = sum(kind == "attack" for kind in sessions.values())
    shares = [[name, *(episode_share(rows, d, v) for v in ("loud", "quiet"))] for name, d in detectors.items()]  # fmt: skip
    loud = scoring.tally(scoring.episodes(rows, detectors["Rules"]), version="loud")[1]
    budgets = {name: percent(value) for name, value in facts["budgets"].items()}
    column = list(detectors)
    text = f"""# {title}

Written by `python3 -m evaluation.evaluate`. Do not edit it by hand.

{len(sessions)} sessions: {with_attacks} with attacks and {len(sessions) - with_attacks} with normal use only. One unit is a pair of
computers in one 60-second window. There are {is_attack.sum()} attack windows and {normal.sum()} normal
windows. {after + lookups} more windows are left out for every detector: {after} in the five
minutes after an attack by the same pair, and {lookups} name lookups by attacking
clients, which are neither clearly attack nor normal use.

*Equal* and *strict* are the two false alarm budgets, {budgets["equal"]} and {budgets["strict"]} of normal
windows. They and the thresholds were fixed on the development sessions, so the
rates on this page can differ from them. *Equal* is the share that the rules
flagged there.

**This is a small sample.** The brackets hold 95% intervals from drawing whole
sessions again and again. When two intervals overlap widely, this test does
not show which detector is better.

## Attacks caught

An attack counts as caught when at least one of its windows is flagged.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="caught-dark.svg">
  <img src="caught.svg" alt="Attacks caught by each detector at the equal budget">
</picture>

{markdown(["Attack", *column], caught)}

{markdown(["Detector", "Loud attacks caught", "Quiet attacks caught"], shares)}

An interval with no width only means that every session agreed. It is not
certainty: {loud} caught out of {loud} still allows a true rate as low as {percent(scoring.lowest_likely_share(loud, loud), 0)} (95%
Wilson interval).

## Windows: precision, recall and false alarms

Precision is the share of flagged windows that are attacks. Recall is the share
of attack windows that are flagged. The last column counts false alarms per
hour in the sessions with normal use only, {scoring.normal_hours(rows):.1f} hours in all.

{markdown(["Detector", "Precision", "Recall", "Normal windows flagged", "False alarms per hour"], quality_table(rows, detectors))}

With {normal.sum()} normal windows, this test cannot show a false alarm rate below about
{percent(scoring.highest_rate_not_ruled_out(normal.sum()), 2)}, even for a detector that raised none.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="precision-recall-dark.svg">
  <img src="precision-recall.svg" alt="Precision and recall of each model at every threshold, and of the rules">
</picture>

Each line is one model at every threshold, and the dot is the rules. Further up
and to the right is better.

Average precision sums up each curve. Guessing would give {is_attack.mean():.2f}.

{markdown(["Detector", "Average precision"], precisions)}

## The same number of false alarms

Here each model's threshold is moved until it raises as many false alarms on
this test as the rules did. This uses the answers, so it is a comparison and
not something anyone could do in advance.

{markdown(["Detector", "False alarms", "Loud attacks caught", "Quiet attacks caught"], matched_lines)}

## What set off the false alarms

{markdown(["Normal activity", "Windows", *column], source_lines)}

## An attack type the model has never seen

"Never seen" is a random forest that was trained without any example of the
attack in that line.

{markdown(["Attack", "Equal: known", "Equal: never seen", "Strict: known", "Strict: never seen"], unseen)}

## Time to the first alert

The middle value over the attacks that were caught. A rule alerts during the
window. A model has to wait until the minute is over.

{markdown(["Detector", "Loud attacks", "Quiet attacks"], delays)}

## If attacks were rare

In this lab, {percent(is_attack.mean(), 0)} of the windows are attacks. Suppose it were 1 in 10,000, with
the same recall and the same share of normal windows flagged. Then most alerts
would be false:

{markdown(["Detector", "Recall", "Normal windows flagged", "Alerts that are real", "In other words"], rare)}
"""
    (folder / "README.md").write_text(text)
    return text


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--table", type=Path, default=TABLES / "test.csv")
    parser.add_argument("--out", type=Path, default=RESULTS)
    args = parser.parse_args(argv)
    if not args.table.exists():
        print(f"{args.table} does not exist. Create the test sessions first.")
        return 1
    detectors, facts = load_frozen()
    if rules_fingerprint() != facts["rules_sha256"]:
        print("The rules have changed since they were frozen, so this would not be a fair test.")
        return 1
    print(results(load(args.table), detectors, facts, args.out, "Results on the test sessions"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
