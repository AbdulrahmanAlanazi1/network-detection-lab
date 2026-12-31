"""Unit tests for the v2 hybrid and model-stability study."""

import numpy as np

from evaluation import evaluate, v2_study
from ml.train import never_seen
from tests.unit.test_evaluate import FirstFeature, made_up_rows


def test_hybrid_flags_combines_rules_and_model_alerts():
    rules = np.array([True, False, False, True])
    model = np.array([False, True, False, True])
    assert v2_study.hybrid_flags(rules, model).tolist() == [True, True, False, True]


def test_v2_models_fit_and_score_cleanly():
    rows = [row for row in made_up_rows() if row["side"] in ("attack", "normal")]
    x = v2_study.matrix(rows)
    y = np.array([row["side"] == "attack" for row in rows])
    for builder, settings in (
        (v2_study.LinearDetector, {"alpha": 1.0}),
        (v2_study.BoostedDetector, {"max_leaf_nodes": 8, "min_samples_leaf": 2}),
    ):
        scores = builder(**settings).fit(x, y).score(x)
        assert scores.shape == (len(rows),)
        assert np.all(np.isfinite(scores))


def test_evaluate_hybrids_improves_unseen_attack_recall():
    rows = [row for row in made_up_rows() if row["side"] in ("attack", "normal")]
    names = [*evaluate.MODELS, never_seen("port-scan")]
    facts = {
        "budgets": {"equal": 0.2, "strict": 0.01},
        "thresholds": {name: {"equal": 3.5, "strict": 8.0} for name in names},
    }

    class ZeroModel:
        def score(self, features):
            return np.zeros(len(features))

    trained = dict.fromkeys(evaluate.MODELS, FirstFeature()) | {
        never_seen("port-scan"): ZeroModel()
    }
    hybrid_rows, unseen = v2_study.evaluate_hybrids(rows, trained, facts)
    assert any(row[0] == "Rules OR Random forest (strict)" for row in hybrid_rows)
    solo, hybrid, total = unseen["strict"]
    assert solo == 0
    assert hybrid == 2
    assert total == 4
