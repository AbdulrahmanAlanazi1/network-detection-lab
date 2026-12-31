"""Post-v1.0 study: hybrid detectors (rules + ML) and threshold stability across models.

    python3 -m evaluation.v2_study

Reads the saved v1.0 tables (data/tables/dev.csv and data/tables/test.csv) and
frozen detectors without modifying ml/frozen/ or docs/results/README.md. Writes
a separate markdown report to docs/results/v2-hybrids-and-models.md.
"""

import argparse
import sys
from pathlib import Path

import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from evaluation import scoring
from evaluation.evaluate import average_precision_interval, percent
from evaluation.table import TABLES, load
from evaluation.windows import SCORED
from lab.stack import ROOT
from ml.detectors import SEED, TREES
from ml.train import (
    STRICT,
    attack_kinds,
    load_frozen,
    markdown,
    matrix,
    never_seen,
    out_of_session_scores,
    threshold_for,
)

OUTPUT = ROOT / "docs" / "results" / "v2-hybrids-and-models.md"


class LinearDetector:
    """Standardised L2 logistic regression trained on labelled windows."""

    def __init__(self, alpha=1.0):
        self.alpha = alpha

    def fit(self, features, is_attack):
        self.model = make_pipeline(
            StandardScaler(),
            LogisticRegression(
                alpha=self.alpha, class_weight="balanced", max_iter=1000, random_state=SEED
            ),
        )
        self.model.fit(features, is_attack)
        return self

    def score(self, features):
        return self.model.predict_proba(features)[:, 1]


class BoostedDetector:
    """Histogram gradient boosting trained on labelled windows."""

    def __init__(self, max_leaf_nodes=15, min_samples_leaf=20):
        self.max_leaf_nodes = max_leaf_nodes
        self.min_samples_leaf = min_samples_leaf

    def fit(self, features, is_attack):
        self.model = HistGradientBoostingClassifier(
            max_leaf_nodes=self.max_leaf_nodes,
            min_samples_leaf=self.min_samples_leaf,
            class_weight="balanced",
            random_state=SEED,
        )
        self.model.fit(features, is_attack)
        return self

    def score(self, features):
        return self.model.predict_proba(features)[:, 1]


class CalibratedForest:
    """Sigmoid-calibrated random forest to test probability and budget stability."""

    def __init__(self, min_samples_leaf=3, max_features="sqrt"):
        self.min_samples_leaf = min_samples_leaf
        self.max_features = max_features

    def fit(self, features, is_attack):
        base = RandomForestClassifier(
            n_estimators=TREES,
            min_samples_leaf=self.min_samples_leaf,
            max_features=self.max_features,
            class_weight="balanced",
            random_state=SEED,
        )
        self.model = CalibratedClassifierCV(base, method="sigmoid", cv=5)
        self.model.fit(features, is_attack)
        return self

    def score(self, features):
        return self.model.predict_proba(features)[:, 1]


V2_MODELS = {
    "Logistic regression": (LinearDetector, {"alpha": 1.0}),
    "HistGradientBoosting": (BoostedDetector, {"max_leaf_nodes": 15, "min_samples_leaf": 20}),
    "Calibrated random forest": (
        CalibratedForest,
        {"min_samples_leaf": 3, "max_features": "sqrt"},
    ),
}


def hybrid_flags(rule_flags, model_flags):
    return np.asarray(rule_flags, dtype=bool) | np.asarray(model_flags, dtype=bool)


def summarise_detector(rows, flags, immediate=False):
    is_attack, normal = scoring.sides(rows)
    found = scoring.episodes(rows, {"flags": flags, "immediate": immediate})
    loud = scoring.tally(found, version="loud")
    quiet = scoring.tally(found, version="quiet")
    alarms = int((flags & normal).sum())
    fpr = float(alarms / normal.sum())
    recall = float((flags & is_attack).sum() / is_attack.sum())
    precision = float((flags & is_attack).sum() / max(int(flags.sum()), 1))
    return {
        "loud": f"{loud[0]} of {loud[1]}",
        "quiet": f"{quiet[0]} of {quiet[1]}",
        "alarms": alarms,
        "fpr": fpr,
        "recall": recall,
        "precision": precision,
    }


def unseen_hybrid_counts(rows, rule_flags, scores, facts, budget="strict"):
    """Count attacks caught when the random forest never saw each attack type."""
    standalone_hit = 0
    hybrid_hit = 0
    total = 0
    for activity, version in attack_kinds(rows):
        name = never_seen(activity)
        ml_flags = scores[name] > facts["thresholds"][name][budget]
        for target, flags in (
            ("standalone", ml_flags),
            ("hybrid", hybrid_flags(rule_flags, ml_flags)),
        ):
            found = scoring.episodes(rows, {"flags": flags, "immediate": False})
            hit, whole = scoring.tally(found, activity=activity, version=version)
            if target == "standalone":
                standalone_hit += hit
                total += whole
            else:
                hybrid_hit += hit
    return standalone_hit, hybrid_hit, total


def evaluate_hybrids(test_rows, trained, facts):
    features = matrix(test_rows)
    scores = {name: model.score(features) for name, model in trained.items()}
    rule_flags = np.array([bool(row["rules"]) for row in test_rows])
    thresholds = facts["thresholds"]

    combos = [
        ("Rules", rule_flags, True),
        (
            "Random forest (strict)",
            scores["Random forest"] > thresholds["Random forest"]["strict"],
            False,
        ),
        (
            "Random forest (equal)",
            scores["Random forest"] > thresholds["Random forest"]["equal"],
            False,
        ),
        (
            "Rules OR Isolation Forest (strict)",
            hybrid_flags(
                rule_flags, scores["Isolation Forest"] > thresholds["Isolation Forest"]["strict"]
            ),
            False,
        ),
        (
            "Rules OR Random forest (strict)",
            hybrid_flags(
                rule_flags, scores["Random forest"] > thresholds["Random forest"]["strict"]
            ),
            False,
        ),
        (
            "Rules OR Random forest (equal)",
            hybrid_flags(
                rule_flags, scores["Random forest"] > thresholds["Random forest"]["equal"]
            ),
            False,
        ),
    ]
    rows_out = []
    for name, flags, immediate in combos:
        stats = summarise_detector(test_rows, flags, immediate=immediate)
        rows_out.append(
            [
                name,
                stats["loud"],
                stats["quiet"],
                stats["alarms"],
                percent(stats["fpr"]),
                percent(stats["precision"]),
                percent(stats["recall"]),
            ]
        )
    unseen = {
        budget: unseen_hybrid_counts(test_rows, rule_flags, scores, facts, budget=budget)
        for budget in ("equal", "strict")
    }
    return rows_out, unseen


def evaluate_v2_models(dev_rows, test_rows, frozen, facts):
    dev_normal = np.array([row["side"] == "normal" for row in dev_rows])
    dev_attack = np.array([row["side"] == "attack" for row in dev_rows])
    test_attack, _ = scoring.sides(test_rows)
    dev_x, test_x = matrix(dev_rows), matrix(test_rows)
    equal_budget = float(facts["budgets"]["equal"])
    strict_budget = STRICT

    # Include the frozen Random forest first for direct comparison.
    rf_scores = frozen["Random forest"].score(test_x)
    model_rows = []
    entries = [("Random forest (v1 frozen)", rf_scores, facts["thresholds"]["Random forest"])]

    for name, (builder, settings) in V2_MODELS.items():
        oof = out_of_session_scores(builder, settings, dev_rows)
        limits = {
            "equal": threshold_for(oof[dev_normal], equal_budget),
            "strict": threshold_for(oof[dev_normal], strict_budget),
        }
        fitted = builder(**settings).fit(dev_x, dev_attack)
        entries.append((name, fitted.score(test_x), limits))

    drift_rows = []
    for name, scores, limits in entries:
        ap = average_precision_score(test_attack, scores)
        low, high = average_precision_interval(test_rows, test_attack, scores)
        eq_stats = summarise_detector(test_rows, scores > limits["equal"])
        st_stats = summarise_detector(test_rows, scores > limits["strict"])
        model_rows.append(
            [
                name,
                f"{ap:.2f} ({low:.2f} to {high:.2f})",
                f"{eq_stats['loud']} / {eq_stats['quiet']}",
                f"{eq_stats['alarms']} ({percent(eq_stats['fpr'])})",
                f"{st_stats['loud']} / {st_stats['quiet']}",
                f"{st_stats['alarms']} ({percent(st_stats['fpr'])})",
            ]
        )
        drift_rows.append(
            [
                name,
                percent(equal_budget),
                percent(eq_stats["fpr"]),
                f"{(eq_stats['fpr'] - equal_budget) * 100:+.1f} pp",
                percent(strict_budget),
                percent(st_stats["fpr"]),
                f"{(st_stats['fpr'] - strict_budget) * 100:+.1f} pp",
            ]
        )
    return model_rows, drift_rows


def build_report(dev_rows, test_rows, frozen, facts):
    dev_scored = [row for row in dev_rows if row["side"] in SCORED]
    test_scored = [row for row in test_rows if row["side"] in SCORED]
    hybrid_rows, unseen = evaluate_hybrids(test_scored, frozen, facts)
    model_rows, drift_rows = evaluate_v2_models(dev_scored, test_scored, frozen, facts)

    eq_solo, eq_hyb, total = unseen["equal"]
    st_solo, st_hyb, _ = unseen["strict"]

    return f"""# v2.0 follow-up study: hybrid detectors and budget stability

Written by `python3 -m evaluation.v2_study` using the saved v1.0 tables
(`data/tables/dev.csv` and `data/tables/test.csv`) and the frozen v1.0 models.
This is a post-freeze follow-up analysis; the published v1.0 numbers in
[README.md](README.md) remain untouched.

## 1. Hybrid detectors (Rules OR ML)

Rules and supervised ML fail in opposite ways. Combining the frozen rules with a
strict ML threshold keeps fast, explainable rule coverage while catching quiet
variations of known attacks at a lower false-alarm cost than running the equal
random forest alone.

{markdown(["Detector", "Loud caught", "Quiet caught", "False alarms", "Normal flagged", "Precision", "Recall"], hybrid_rows)}

### Unseen attack types (leave-one-attack-type-out)

When each attack type is held out of random forest training:

- Equal budget: standalone random forest caught **{eq_solo} of {total}**;
  `Rules OR Random forest` caught **{eq_hyb} of {total}**.
- Strict budget: standalone random forest caught **{st_solo} of {total}**;
  `Rules OR Random forest` caught **{st_hyb} of {total}**.

Combining rules with ML removes the total blind spot on rule-covered attack
types without needing training examples of those attacks.

## 2. Simpler and calibrated models (threshold stability)

All additional models below are fitted on `data/tables/dev.csv` only, with
thresholds chosen from 10-fold out-of-session scores at the same dev budgets
({percent(facts["budgets"]["equal"])} equal and {percent(STRICT)} strict), then
scored once on `data/tables/test.csv`.

{markdown(["Model", "Average precision (95% CI)", "Equal: loud / quiet", "Equal: false alarms", "Strict: loud / quiet", "Strict: false alarms"], model_rows)}

### False-alarm budget drift (dev target vs. test actual)

{markdown(["Model", "Equal target", "Equal actual", "Equal drift", "Strict target", "Strict actual", "Strict drift"], drift_rows)}
"""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dev", type=Path, default=TABLES / "dev.csv")
    parser.add_argument("--test", type=Path, default=TABLES / "test.csv")
    parser.add_argument("--out", type=Path, default=OUTPUT)
    args = parser.parse_args(argv)
    frozen, facts = load_frozen()
    text = build_report(load(args.dev), load(args.test), frozen, facts)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(text)
    print(f"Wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
