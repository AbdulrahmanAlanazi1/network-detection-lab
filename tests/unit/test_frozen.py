"""The saved detectors must be the ones that the table and the settings describe."""

import numpy as np
import pytest
import sklearn

from evaluation.table import load
from evaluation.windows import SCORED
from lab.stack import ROOT
from ml import train
from ml.detectors import CANDIDATES
from ml.features import FEATURES


@pytest.fixture(scope="module")
def frozen():
    return train.load_frozen()


def test_nothing_changed_since_the_freeze(frozen):
    _, facts = frozen
    assert facts["features"] == FEATURES
    assert facts["rules_sha256"] == train.rules_fingerprint()
    assert facts["trained_on"]["sha256"] == train.fingerprint(ROOT / facts["trained_on"]["file"])
    assert facts["versions"]["scikit-learn"] == sklearn.__version__


@pytest.mark.parametrize("name", CANDIDATES)
def test_training_again_gives_the_same_detector(frozen, name):
    detectors, facts = frozen
    rows = [r for r in load(ROOT / facts["trained_on"]["file"]) if r["side"] in SCORED]
    features = train.matrix(rows)
    is_attack = np.array([row["side"] == "attack" for row in rows])
    again = CANDIDATES[name][0](**facts["settings"][name]).fit(features, is_attack)
    np.testing.assert_allclose(again.score(features), detectors[name].score(features))
