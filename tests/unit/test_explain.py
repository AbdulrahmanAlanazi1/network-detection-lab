from evaluation.explain import mistakes
from ml.features import FEATURES


def test_misses_and_false_alarms_are_named():
    def row(side, activity, value, rules=""):
        about = {
            "session": "test-01", "pair": 3, "window": 2, "side": side, "activity": activity,
            "version": "quiet", "episode": activity, "rules": rules, "first_alert": 1.0,
        }  # fmt: skip
        return about | {"window_end": 60.0} | dict.fromkeys(FEATURES, value)

    rows = [row("attack", "port-scan", 1.0), row("normal", "health-check", 2.0, "Beacon")]
    detectors = {
        "Rules": {"flags": [False, True], "immediate": True},
        "Baseline, equal": {"flags": [True, False], "immediate": False},
    }
    found = mistakes(rows, detectors, {"Baseline": [2.0, 0.0]})
    missed, alarms = found["Rules"]
    assert missed == ["test-01 port-scan: port-scan (quiet)"]
    assert alarms[0].startswith("test-01 pair 3 minute 2: health-check, Beacon [connections=2")
    assert found["Baseline, equal"] == ([], [])
