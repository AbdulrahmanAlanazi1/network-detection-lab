import numpy as np
import pytest

from ml.detectors import CANDIDATES, Baseline, NormalForest
from ml.features import FEATURES


@pytest.fixture
def windows():
    """300 quiet windows, and 20 that are extreme in the five-minute features."""
    random = np.random.default_rng(1)
    features = random.uniform(0, 5, (320, len(FEATURES)))
    is_attack = np.arange(320) >= 300
    for name in FEATURES[-8:]:
        features[is_attack, FEATURES.index(name)] += 50
    return features, is_attack


@pytest.mark.parametrize("name", CANDIDATES)
def test_obvious_attacks_score_higher_than_normal_use(windows, name):
    features, is_attack = windows
    build, settings = CANDIDATES[name]
    scores = build(**settings[0]).fit(features, is_attack).score(features)
    assert np.median(scores[is_attack]) > np.percentile(scores[~is_attack], 95)


@pytest.mark.parametrize("name", CANDIDATES)
def test_training_twice_gives_the_same_scores(windows, name):
    build, settings = CANDIDATES[name]
    first, second = (build(**settings[-1]).fit(*windows).score(windows[0]) for _ in range(2))
    assert (first == second).all()


@pytest.mark.parametrize("build", [Baseline, NormalForest])
def test_two_detectors_never_learn_from_attacks(windows, build):
    features, is_attack = windows
    changed = features.copy()
    changed[is_attack] = 9999
    probe = features[:10]
    before = build().fit(features, is_attack).score(probe)
    after = build().fit(changed, is_attack).score(probe)
    assert (before == after).all()
