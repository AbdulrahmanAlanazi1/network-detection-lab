"""The whole results page, from a made-up table and detectors that are easy to follow."""

from evaluation import evaluate
from ml.features import FEATURES
from ml.train import never_seen


class FirstFeature:
    """Scores a window by its first feature and nothing else."""

    def score(self, features):
        return features[:, 0]


def made_up_rows():
    rows = []
    for number in range(4):
        kind = "normal" if number < 2 else "attack"
        about = {
            "session": f"s{number}", "session_kind": kind, "session_seconds": 900.0,
            "rules": "", "first_alert": None, "window_end": None, "version": "",
        }  # fmt: skip
        for window in range(5):
            quiet = about | {"side": "normal", "activity": "browse", "episode": "ep01"}
            rows.append(quiet | dict.fromkeys(FEATURES, float(window)))
        if kind == "attack":
            attack = about | {"side": "attack", "activity": "port-scan", "window_end": 60.0}
            loud = attack | {"version": "loud", "episode": "ep02", "rules": "1000001"}
            rows.append(loud | {"first_alert": 2.0} | dict.fromkeys(FEATURES, 9.0))
            quiet = attack | {"version": "quiet", "episode": "ep03"}
            rows.append(quiet | dict.fromkeys(FEATURES, 1.0))
            rows.append(quiet | {"side": "after"} | dict.fromkeys(FEATURES, 9.0))
    return rows


def run(folder):
    names = [*evaluate.MODELS, never_seen("port-scan")]
    facts = {
        "budgets": {"equal": 0.2, "strict": 0.01},
        "thresholds": {name: {"equal": 3.5, "strict": 8.0} for name in names},
    }
    detectors = dict.fromkeys(names, FirstFeature())
    return evaluate.results(made_up_rows(), detectors, facts, folder, "Made up")


def test_results_page_counts_attacks_and_false_alarms(tmp_path):
    text = run(tmp_path)
    lines = {line.split(" | ")[0].strip("| "): line for line in text.splitlines() if "|" in line}
    assert "**All loud** | **2 of 2** | **2 of 2**" in lines["**All loud**"]
    assert "**0 of 2** | **0 of 2**" in lines["**All quiet**"]
    # In each session, one of five normal windows is over the equal threshold.
    assert lines["browse"].split(" | ")[1:4] == ["20", "", "4"]
    assert "2 more windows are left out for every detector: 2 in the five" in text


def test_same_data_gives_the_same_files(tmp_path):
    first, second = tmp_path / "a", tmp_path / "b"
    assert run(first) == run(second)
    names = sorted(path.name for path in first.iterdir())
    assert names == [
        "README.md",
        "caught-dark.svg",
        "caught.svg",
        "precision-recall-dark.svg",
        "precision-recall.svg",
    ]
    assert all((first / n).read_bytes() == (second / n).read_bytes() for n in names)
