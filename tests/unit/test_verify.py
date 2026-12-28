"""The verifier's time-window logic, checked without Docker."""

from lab import verify


def test_only_packets_inside_the_window_count(monkeypatch):
    label = {"source": "10.77.0.5", "destination": "10.77.0.10", "dest_ports": [80],
             "start_epoch": 100.0, "end_epoch": 110.0, "kind": "attack", "attack_type": "x",
             "version": "loud", "episode_id": "ep01"}  # fmt: skip
    # three inside [97,113], two outside
    monkeypatch.setattr(verify, "packet_times", lambda *a: [50.0, 99.0, 105.0, 112.0, 200.0])
    assert verify.check_episode(None, label) == 3


def test_missing_episode_counts_zero(monkeypatch):
    label = {"source": "a", "destination": "b", "dest_ports": [], "start_epoch": 0,
             "end_epoch": 1, "kind": "attack", "attack_type": "x", "version": "loud",
             "episode_id": "ep01"}  # fmt: skip
    monkeypatch.setattr(verify, "packet_times", lambda *a: [])
    assert verify.check_episode(None, label) == 0
