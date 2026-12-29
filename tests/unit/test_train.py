import numpy as np
import pytest

from ml import train
from ml.features import FEATURES


def row(session, side, activity="browse", version="", episode="ep1", value=0.0):
    about = {"session": session, "side": side, "activity": activity}
    return about | {"version": version, "episode": episode} | dict.fromkeys(FEATURES, value)


def test_threshold_never_goes_over_the_budget():
    scores = np.array([1, 1, 2, 3, 4, 5, 6, 7, 8, 9])
    assert (scores > train.threshold_for(scores, 0.2)).sum() == 2
    assert (scores > train.threshold_for(scores, 0.0)).sum() == 0
    # Two windows share the score 1, so 85% cannot be reached exactly.
    assert (scores > train.threshold_for(scores, 0.85)).mean() <= 0.85


def test_an_attack_is_caught_by_one_window():
    rows = [row("s1", "attack", "port-scan", "loud"), row("s1", "attack", "port-scan", "loud")]
    rows += [row("s2", "attack", "port-scan", "loud"), row("s1", "normal")]
    assert train.caught(rows, [False, True, False, True], "port-scan", "loud") == (1, 2)


def test_no_session_is_scored_by_a_detector_that_learned_from_it(monkeypatch):
    """Each session has its own value, so the detector can tell which it has seen."""
    monkeypatch.setattr(train, "GROUPS", 3)
    rows = [row(f"s{n}", side, value=n) for n in range(6) for side in ("normal", "attack")]

    class Memory:
        def fit(self, features, is_attack):
            self.seen = set(features[:, 0])
            return self

        def score(self, features):
            return np.array([value in self.seen for value in features[:, 0]], dtype=float)

    assert train.out_of_session_scores(Memory, {}, rows).sum() == 0


def test_a_hidden_attack_type_is_never_trained_on(monkeypatch):
    monkeypatch.setattr(train, "GROUPS", 2)
    trained = []

    class Watcher:
        def fit(self, features, is_attack):
            trained.extend(features[:, 0])
            return self

        def score(self, features):
            return np.zeros(len(features))

    rows = [row(f"s{n}", "attack", "port-scan", "loud", value=1) for n in range(2)]
    rows += [row(f"s{n}", "attack", "dns-exfil", "loud", value=2) for n in range(2)]
    train.out_of_session_scores(Watcher, {}, rows, hide="port-scan")
    assert set(trained) == {2}


def test_a_changed_detector_file_is_not_opened(tmp_path):
    (tmp_path / "detectors.joblib").write_bytes(b"something else")
    (tmp_path / "frozen.json").write_text('{"detectors_sha256": "0"}')
    with pytest.raises(ValueError, match="does not match"):
        train.load_frozen(tmp_path)
