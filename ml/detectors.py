"""The three detectors that learn from data.

All three have the same two methods. fit() learns from the development
windows. score() returns one number per window, and a higher number means more
suspicious. A threshold on that number, chosen in ml/train.py, makes an alert.
"""

import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier

from ml.features import FEATURES

SEED = 7
TREES = 300


class Baseline:
    """How many times higher than usual is the most unusual count?

    It learns the 99th percentile of a few counts in normal use. A window's
    score is its highest count divided by that usual maximum.
    """

    COUNTS = (
        "connections",
        "longest_search",
        "different_ports_5m",
        "refused_ports_5m",
        "missing_pages_5m",
        "ssh_sessions_5m",
        "dns_characters_5m",
    )

    def fit(self, features, is_attack):
        self.columns = [FEATURES.index(name) for name in self.COUNTS]
        normal = features[~is_attack][:, self.columns]
        self.usual = np.maximum(np.percentile(normal, 99, axis=0), 1)
        return self

    def score(self, features):
        return (features[:, self.columns] / self.usual).max(axis=1)


class NormalForest:
    """An Isolation Forest that only ever sees normal traffic.

    It learns what is usual and calls the rest suspicious, so it needs no
    examples of attacks.
    """

    def __init__(self, **settings):
        self.settings = settings

    def fit(self, features, is_attack):
        self.model = IsolationForest(n_estimators=TREES, random_state=SEED, **self.settings)
        self.model.fit(features[~is_attack])
        return self

    def score(self, features):
        # scikit-learn gives unusual rows a lower number, so turn it round.
        return -self.model.score_samples(features)


class AttackForest:
    """A random forest that learns from labelled attacks and normal traffic.

    Attack windows are rarer, so they are given more weight to balance them.
    """

    def __init__(self, **settings):
        self.settings = settings

    def fit(self, features, is_attack):
        self.model = RandomForestClassifier(
            n_estimators=TREES, class_weight="balanced", random_state=SEED, **self.settings
        )
        self.model.fit(features, is_attack)
        return self

    def score(self, features):
        return self.model.predict_proba(features)[:, 1]


# Each detector with the settings that ml/train.py tries.
CANDIDATES = {
    "Baseline": (Baseline, [{}]),
    "Isolation Forest": (
        NormalForest,
        [
            {"max_samples": samples, "max_features": share}
            for samples in (64, 256)
            for share in (0.5, 1.0)
        ],
    ),
    "Random forest": (
        AttackForest,
        [
            {"min_samples_leaf": leaf, "max_features": share}
            for leaf in (1, 3, 10)
            for share in ("sqrt", 0.5)
        ],
    ),
}
