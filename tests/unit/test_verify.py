"""The verifier must flag attacks that are missing or were cut short."""

import json

from lab import verify


def write_session(folder, labels):
    """Write a minimal session folder: a manifest with no hash and the given labels."""
    (folder / "manifest.json").write_text(json.dumps({"pcap_sha256": None}))
    (folder / "session.pcap").write_bytes(b"")
    with (folder / "labels.jsonl").open("w") as handle:
        for label in labels:
            handle.write(json.dumps(label) + "\n")


def label(episode_id="ep01", exit_code=0, **extra):
    base = {
        "episode_id": episode_id,
        "kind": "attack",
        "attack_type": "sql-injection",
        "version": "quiet",
        "source": "10.77.0.100",
        "destination": "10.77.0.10",
        "dest_ports": [80],
        "start_epoch": 0.0,
        "end_epoch": 1.0,
        "exit_code": exit_code,
    }
    base.update(extra)
    return base


def test_cut_short_attack_is_flagged(tmp_path, monkeypatch):
    # Present in the pcap, but the client was killed before it finished.
    monkeypatch.setattr(verify, "check_episode", lambda pcap, lbl: 5)
    write_session(tmp_path, [label(exit_code=137)])
    ok, problems, _ = verify.verify_session(tmp_path)
    assert not ok
    assert any("cut short" in problem for problem in problems)


def test_clean_attack_passes(tmp_path, monkeypatch):
    monkeypatch.setattr(verify, "check_episode", lambda pcap, lbl: 5)
    write_session(tmp_path, [label(exit_code=0)])
    ok, problems, _ = verify.verify_session(tmp_path)
    assert ok, problems


def test_missing_attack_is_flagged(tmp_path, monkeypatch):
    monkeypatch.setattr(verify, "check_episode", lambda pcap, lbl: 0)
    write_session(tmp_path, [label(exit_code=0)])
    ok, problems, _ = verify.verify_session(tmp_path)
    assert not ok
    assert any("not in pcap" in problem for problem in problems)
