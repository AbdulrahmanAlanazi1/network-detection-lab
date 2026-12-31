"""Unit tests for scoring an arbitrary capture and exporting ECS alerts."""

import json

from evaluation import score_pcap
from evaluation.evaluate import MODELS
from tests.unit.test_evaluate import FirstFeature


def fake_records():
    base = 1_700_000_000.0
    return [
        {
            "log": "conn",
            "ts": base + i,
            "id.orig_h": "10.77.5.100",
            "id.resp_h": "10.77.5.10",
            "id.resp_p": 80 + i,
            "conn_state": "REJ",
        }
        for i in range(6)
    ]


def fake_alerts():
    return [
        {
            "time": 1_700_000_002.0,
            "detector": "suricata",
            "rule": "1000001",
            "source": "10.77.5.100",
            "destination": "10.77.5.10",
        }
    ]


def fake_models():
    trained = dict.fromkeys(MODELS, FirstFeature())
    facts = {"thresholds": {name: {"equal": 3.0, "strict": 10.0} for name in MODELS}}
    return trained, facts


def test_score_records_flags_rules_and_models():
    trained, facts = fake_models()
    scored = score_pcap.score_records(fake_records(), fake_alerts(), trained, facts, "equal")
    assert len(scored) == 1
    item = scored[0]
    assert item["flagged"] is True
    assert item["rules"] == ["1000001"]
    assert item["flagged_models"] == list(MODELS)


def test_score_records_respects_strict_budget():
    trained, facts = fake_models()
    scored = score_pcap.score_records(fake_records(), [], trained, facts, "strict")
    assert len(scored) == 1
    assert scored[0]["flagged"] is False
    assert scored[0]["flagged_models"] == []


def test_to_ecs_includes_mitre_technique_and_ml_alerts():
    trained, facts = fake_models()
    scored = score_pcap.score_records(fake_records(), fake_alerts(), trained, facts, "equal")
    docs = score_pcap.to_ecs(scored, "sample.pcap")
    assert len(docs) == 1 + len(MODELS)
    rule_doc = docs[0]
    assert rule_doc["event"]["kind"] == "alert"
    assert rule_doc["rule"]["id"] == "1000001"
    assert rule_doc["threat"]["technique"]["id"] == ["T1046"]
    ml_docs = [doc for doc in docs if doc["rule"]["ruleset"] == "ml"]
    assert len(ml_docs) == len(MODELS)
    assert all(json.loads(json.dumps(doc))["file"]["name"] == "sample.pcap" for doc in docs)


def test_format_summary_lists_flagged_windows():
    trained, facts = fake_models()
    scored = score_pcap.score_records(fake_records(), fake_alerts(), trained, facts, "equal")
    text = score_pcap.format_summary(scored, "sample.pcap", "equal")
    assert "Windows scored: 1, flagged (equal budget): 1" in text
    assert "1000001" in text
    assert "Random forest" in text
