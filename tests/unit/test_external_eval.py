"""Unit tests for evaluation/external_eval.py."""

from evaluation import external_eval
from ml.features import feature_rows


def sample_records():
    base = 1_700_000_000.0
    return [
        {
            "log": "conn",
            "ts": base + i * 25.0,
            "id.orig_h": "192.0.2.10",
            "id.resp_h": "192.0.2.20",
            "id.resp_p": 80 + i,
            "conn_state": "REJ",
        }
        for i in range(6)
    ]


def test_fast_feature_rows_matches_ml_features():
    records = sample_records()
    expected = feature_rows(records)
    units, _start, actual = external_eval.fast_feature_rows(records)
    assert set(units) == set(expected)
    assert actual == expected


def test_map_alerts_to_units_assigns_to_latest_prior_window():
    records = sample_records()
    units, start, _ = external_eval.fast_feature_rows(records)
    alerts = [
        {
            "time": start + 130.0,
            "detector": "suricata",
            "rule": "1000001",
            "source": "192.0.2.10",
            "destination": "192.0.2.20",
        }
    ]
    raised = external_eval.map_alerts_to_units(alerts, units, start)
    assert raised[(("192.0.2.10", "192.0.2.20"), 2)] == {"1000001"}


def test_render_report_contains_table_and_citation():
    summaries = [
        {
            "name": "Example-Normal",
            "kind": "normal",
            "pcap": "normal.pcap",
            "size_mb": 12.0,
            "duration_min": 5.0,
            "pairs": 3,
            "windows": 10,
            "log_counts": {"conn": 40, "http": 12},
            "rule_counts": {},
            "flagged": {"Rules": 0, "Random forest, equal": 2},
            "rates": {"Rules": 0.0, "Random forest, equal": 0.2},
        }
    ]
    text = external_eval.render_report(summaries)
    assert "Example-Normal" in text
    assert "2 / 10 (20.0%)" in text
    assert "Garcia, Sebastian" in text
    assert "\u2014" not in text
    assert "\u2192" not in text
