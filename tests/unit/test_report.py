"""The web report, from the same made-up table as the results page."""

from evaluation import evaluate, report
from ml.train import never_seen
from tests.unit.test_evaluate import FirstFeature, made_up_rows


def make_page():
    names = [*evaluate.MODELS, never_seen("port-scan")]
    facts = {
        "budgets": {"equal": 0.2, "strict": 0.01},
        "thresholds": {name: {"equal": 3.5, "strict": 8.0} for name in names},
    }
    rows = [row | {"window": number % 5} for number, row in enumerate(made_up_rows())]
    return report.page(rows, dict.fromkeys(names, FirstFeature()), facts)


def test_page_shows_what_each_detector_caught():
    page = make_page()
    assert '<th scope="row">Rules</th><td>2 of 2</td><td>0 of 2</td><td>0</td>' in page
    assert '<th scope="row">Port scan, loud</th><td class="level2">2 of 2</td>' in page
    assert '<th scope="row">Port scan, quiet</th><td class="level0">0 of 2</td>' in page
    assert "Never seen in training" in page
    assert "Rules OR Random forest (strict)" in page
    assert 'id="rarity"' in page
    assert "docs/incident-report.md" in page
    assert page.count("<details") == 2


def test_page_is_complete_and_loads_nothing_from_elsewhere():
    page = make_page()
    assert "{{" not in page
    assert "src=" not in page and "@import" not in page and "url(" not in page
