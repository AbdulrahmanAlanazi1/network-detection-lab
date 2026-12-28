"""The numbers used to choose thresholds must be counted correctly."""

from detect.tune import characters, distinct, owner, peak, quantities


def test_peak_counts_only_what_falls_in_the_window():
    events = [(0, 1), (5, 1), (9, 1), (30, 1), (31, 1)]
    assert peak(events, 10, len) == 3
    assert peak(events, 100, len) == 5
    assert peak([], 10, len) == 0


def test_a_window_does_not_include_its_far_end():
    assert peak([(0, 1), (10, 1)], 10, len) == 1


def test_a_port_tried_twice_counts_once():
    assert peak([(0, 80), (1, 80), (2, 81)], 10, distinct) == 2


def test_repeated_names_carry_nothing():
    assert characters([("a.lab", "xx"), ("a.lab", "xx"), ("a.lab", "yyy"), ("b.lab", "z")]) == 5


def test_only_failed_connections_count_as_failed_ports():
    def connection(port, state):
        return {"log": "conn", "proto": "tcp", "ts": port, "id.resp_p": port, "conn_state": state}

    result = quantities([connection(1, "REJ"), connection(2, "S0"), connection(3, "SF")])
    assert result["failed ports in 10 min"] == 2
    assert result["connections in 10 s"] == 3


def test_alert_belongs_to_the_right_pair_and_time():
    label = {"source": "a", "destination": "b", "start_epoch": 100, "end_epoch": 200}
    assert owner({"source": "b", "destination": "a", "time": 150}, [label]) is label
    assert owner({"source": "a", "destination": "c", "time": 150}, [label]) is None
    assert owner({"source": "a", "destination": "b", "time": 99}, [label]) is None
    assert owner({"source": "a", "destination": "b", "time": 261}, [label]) is None
