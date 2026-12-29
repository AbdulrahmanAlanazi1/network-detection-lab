"""Chooses settings and thresholds, trains the detectors, and saves them.

    python3 -m ml.train            show the results
    python3 -m ml.train --freeze   also save the detectors in ml/frozen/

Only the development sessions are used. Every score reported here is for a
session that the detector did not learn from: the sessions are dealt into ten
groups, and each group is scored by a detector trained on the other nine.
"""

import argparse
import hashlib
import json
import platform
import sys
from pathlib import Path

import joblib
import numpy as np
import sklearn
from joblib import Parallel, delayed
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.model_selection import GroupKFold, StratifiedGroupKFold, cross_val_predict
from sklearn.tree import DecisionTreeClassifier

from detect.sensors import RULES
from evaluation.table import TABLES, load
from evaluation.windows import SCORED
from lab.stack import ROOT
from ml.detectors import CANDIDATES
from ml.features import FEATURES

FROZEN = ROOT / "ml" / "frozen"
REPORT = ROOT / "docs" / "ml" / "development-results.md"
GROUPS = 10
JOBS = 4  # trainings to run at once
STRICT = 0.01  # the second budget: one normal window in a hundred
SUSPICIOUS = 0.95  # a single feature this good is worth a closer look


def never_seen(activity):
    """The name of the random forest that was trained without this attack type."""
    return f"Random forest without {activity}"


def matrix(rows):
    return np.array([[row[name] for name in FEATURES] for row in rows])


def out_of_session_scores(build, settings, rows, hide=None):
    """Score every row with a detector that never saw the row's session.

    hide is an attack type to leave out of the training as well.
    """
    features = matrix(rows)
    is_attack = np.array([row["side"] == "attack" for row in rows])
    hidden = np.array(
        [is_a and row["activity"] == hide for is_a, row in zip(is_attack, rows, strict=True)]
    )
    sessions = [row["session"] for row in rows]
    scores = np.zeros(len(rows))
    for train, test in GroupKFold(GROUPS).split(features, is_attack, sessions):
        train = train[~hidden[train]]
        detector = build(**settings).fit(features[train], is_attack[train])
        scores[test] = detector.score(features[test])
    return scores


def threshold_for(normal_scores, budget):
    """Return the lowest threshold that flags at most this share of normal windows.

    A window is flagged when its score is higher than the threshold.
    """
    highest_first = np.sort(normal_scores)[::-1]
    return float(highest_first[int(budget * len(normal_scores))])


def caught(rows, flagged, activity, version):
    """Return (attacks with at least one flagged window, attacks)."""
    episodes = {}
    for row, flag in zip(rows, flagged, strict=True):
        if row["side"] == "attack" and (row["activity"], row["version"]) == (activity, version):
            key = (row["session"], row["episode"])
            episodes[key] = episodes.get(key, False) or bool(flag)
    return sum(episodes.values()), len(episodes)


def attack_kinds(rows):
    return sorted({(row["activity"], row["version"]) for row in rows if row["side"] == "attack"})


def single_feature_check(rows):
    """Say how well each feature separates each attack from normal use on its own.

    A tiny decision tree gets one feature. 0.5 is a coin toss and 1.0 is
    perfect (area under the ROC curve). A tree is used because an attack can
    sit in the middle of a feature's range, not only at one end.
    """
    features = matrix(rows)
    normal = np.array([row["side"] == "normal" for row in rows])
    sessions = np.array([row["session"] for row in rows])
    result = {}
    for kind in attack_kinds(rows):
        mine = np.array([(r["activity"], r["version"]) == kind for r in rows])
        use = normal | mine
        folds = StratifiedGroupKFold(min(5, len(set(sessions[mine]))))
        for column, name in enumerate(FEATURES):
            tree = DecisionTreeClassifier(max_depth=3, class_weight="balanced", random_state=0)
            guess = cross_val_predict(
                tree, features[use][:, [column]], mine[use],
                groups=sessions[use], cv=folds, method="predict_proba",
            )[:, 1]  # fmt: skip
            result[kind, name] = roc_auc_score(mine[use], guess)
    return result


def choose_settings(rows):
    """Try every setting and keep the one with the best average precision."""
    is_attack = [row["side"] == "attack" for row in rows]
    tries = [(name, b, one) for name, (b, options) in CANDIDATES.items() for one in options]
    all_scores = Parallel(JOBS)(
        delayed(out_of_session_scores)(build, settings, rows) for _, build, settings in tries
    )
    chosen = {}
    for (name, _, settings), scores in zip(tries, all_scores, strict=True):
        precision = average_precision_score(is_attack, scores)
        if name not in chosen or precision > chosen[name]["average_precision"]:
            chosen[name] = {
                "settings": settings, "average_precision": precision, "scores": scores,
            }  # fmt: skip
    return chosen


def fingerprint(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def rules_fingerprint():
    """One fingerprint for all rule files, so that a changed rule is noticed."""
    files = sorted(path for path in RULES.rglob("*") if path.is_file())
    text = "".join(f"{path.relative_to(RULES)} {fingerprint(path)}\n" for path in files)
    return hashlib.sha256(text.encode()).hexdigest()


def markdown(header, lines):
    parts = [header, ["---"] * len(header), *lines]
    return "\n".join("| " + " | ".join(map(str, line)) + " |" for line in parts)


def scores_without_each_attack(rows, settings):
    """Score the rows with random forests that never saw one attack type."""
    activities = sorted({activity for activity, _ in attack_kinds(rows)})
    build = CANDIDATES["Random forest"][0]
    scores = Parallel(JOBS)(
        delayed(out_of_session_scores)(build, settings, rows, hide=activity)
        for activity in activities
    )
    return dict(zip(activities, scores, strict=True))


def report(rows, chosen, budgets, thresholds, without):
    normal = np.array([row["side"] == "normal" for row in rows])
    by_rules = np.array([bool(row["rules"]) for row in rows])
    kinds = attack_kinds(rows)

    alarms = {"Rules": by_rules}
    for name, found in chosen.items():
        for budget in budgets:
            alarms[f"{name}, {budget} budget"] = found["scores"] > thresholds[name][budget]
    main = [["**Normal windows flagged**", *(int((a & normal).sum()) for a in alarms.values())]]
    for kind in kinds:
        counts = [caught(rows, a, *kind) for a in alarms.values()]
        main.append([f"{kind[0]} ({kind[1]})", *(f"{hit} of {all_}" for hit, all_ in counts)])

    unseen = []
    for activity, scores in without.items():
        for version in ("loud", "quiet"):
            line = [f"{activity} ({version})"]
            for budget in budgets:
                known = alarms[f"Random forest, {budget} budget"]
                flagged = scores > thresholds[never_seen(activity)][budget]
                line += [
                    "{} of {}".format(*caught(rows, a, activity, version)) for a in (known, flagged)
                ]
            unseen.append(line)

    single = single_feature_check(rows)
    best = []
    for kind in kinds:
        ranked = sorted(FEATURES, key=lambda name: -single[kind, name])
        strong = [n for n in ranked if single[kind, n] >= SUSPICIOUS]
        best.append([
            f"{kind[0]} ({kind[1]})", f"`{ranked[0]}` ({single[kind, ranked[0]]:.2f})",
            ", ".join(f"`{n}`" for n in strong) or "none",
        ])  # fmt: skip

    chosen_rows = [
        [name, ", ".join(f"{k} = {v}" for k, v in found["settings"].items()) or "none to choose",
         f"{found['average_precision']:.2f}"]
        for name, found in chosen.items()
    ]  # fmt: skip
    sessions = len({row["session"] for row in rows})
    share = {name: f"{value:.1%}" for name, value in budgets.items()}
    return f"""# Learning detectors on the development sessions

Written by `python3 -m ml.train --freeze` from `data/tables/dev.csv`: {sessions} sessions,
{len(rows) - normal.sum()} attack windows and {normal.sum()} normal windows. Every score is for a session the detector
did not learn from. The settings and thresholds were chosen on these same
sessions, so the numbers are a little too kind. The fair test uses new sessions.

## Settings

Average precision sums up the balance between missed attacks and false alarms.
A perfect detector has 1. Guessing would give {1 - normal.mean():.2f}, the share of attack windows.

{markdown(["Detector", "Settings chosen", "Average precision"], chosen_rows)}

## Attacks caught

There are two false alarm budgets. *Equal* allows a detector to flag as many
normal windows as the rules did, {share["equal"]}. *Strict* allows {share["strict"]}. An attack counts
as caught when at least one of its windows is flagged.

{markdown(["Attack", *alarms], main)}

## An attack type it has never seen

For each line, the random forest was trained again without any example of that
attack type. "Known" is the normal random forest from the table above.

{markdown(["Attack", "Equal: known", "Equal: never seen", "Strict: known", "Strict: never seen"], unseen)}

## What a single feature can do

0.5 is a coin toss and 1.00 separates that attack from normal use perfectly.
`features.md` discusses every feature that reaches {SUSPICIOUS}.

{markdown(["Attack", "Best single feature", f"All features of {SUSPICIOUS} or more"], best)}
"""


def freeze(rows, chosen, budgets, thresholds, table):
    """Train each detector on every development session and save it."""
    is_attack = np.array([row["side"] == "attack" for row in rows])
    detectors = {
        name: CANDIDATES[name][0](**found["settings"]).fit(matrix(rows), is_attack)
        for name, found in chosen.items()
    }
    build, _ = CANDIDATES["Random forest"]
    for activity in sorted({activity for activity, _ in attack_kinds(rows)}):
        others = [row for row in rows if row["side"] == "normal" or row["activity"] != activity]
        detectors[never_seen(activity)] = build(**chosen["Random forest"]["settings"]).fit(
            matrix(others), np.array([row["side"] == "attack" for row in others])
        )
    FROZEN.mkdir(parents=True, exist_ok=True)
    joblib.dump(detectors, FROZEN / "detectors.joblib", compress=3)
    facts = {
        "features": FEATURES,
        "budgets": budgets,
        "thresholds": thresholds,
        "settings": {name: found["settings"] for name, found in chosen.items()},
        "trained_on": {"file": str(table.relative_to(ROOT)), "sha256": fingerprint(table)},
        "rules_sha256": rules_fingerprint(),
        "detectors_sha256": fingerprint(FROZEN / "detectors.joblib"),
        "versions": {
            "python": platform.python_version(),
            "scikit-learn": sklearn.__version__,
            "numpy": np.__version__,
        },
    }
    (FROZEN / "frozen.json").write_text(json.dumps(facts, indent=2) + "\n")


def load_frozen(folder=FROZEN):
    """Return (detectors, facts), after checking that the saved file is ours.

    Loading a joblib file can run code that is hidden in it, so the file must
    match the fingerprint in frozen.json before it is opened.
    """
    facts = json.loads((folder / "frozen.json").read_text())
    path = folder / "detectors.joblib"
    if fingerprint(path) != facts["detectors_sha256"]:
        raise ValueError(f"{path} does not match its fingerprint in frozen.json")
    return joblib.load(path), facts


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--freeze", action="store_true")
    args = parser.parse_args(argv)

    table = TABLES / "dev.csv"
    rows = [row for row in load(table) if row["side"] in SCORED]
    normal = np.array([row["side"] == "normal" for row in rows])
    by_rules = np.array([bool(row["rules"]) for row in rows])
    budgets = {"equal": float(by_rules[normal].mean()), "strict": STRICT}

    chosen = choose_settings(rows)
    without = scores_without_each_attack(rows, chosen["Random forest"]["settings"])
    all_scores = {name: found["scores"] for name, found in chosen.items()}
    all_scores |= {never_seen(activity): scores for activity, scores in without.items()}
    thresholds = {
        name: {b: threshold_for(scores[normal], share) for b, share in budgets.items()}
        for name, scores in all_scores.items()
    }
    text = report(rows, chosen, budgets, thresholds, without)
    print(text)
    if args.freeze:
        freeze(rows, chosen, budgets, thresholds, table)
        REPORT.parent.mkdir(parents=True, exist_ok=True)
        REPORT.write_text(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
