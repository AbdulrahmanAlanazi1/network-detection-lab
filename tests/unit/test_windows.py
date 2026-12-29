from evaluation.windows import active_windows, session_start, truth, unit_of_alert

CLIENT, SHOP, DNS = "10.0.0.100", "10.0.0.10", "10.0.0.53"
START = 1000.0


def record(time, source=CLIENT, destination=SHOP):
    return {"log": "conn", "ts": START + time, "id.orig_h": source, "id.resp_h": destination}


def label(kind, start, end, source=CLIENT, destination=SHOP):
    return {
        "kind": kind, "source": source, "destination": destination,
        "start_epoch": START + start, "end_epoch": START + end,
    }  # fmt: skip


def sides(records, labels):
    found = truth(active_windows(records), labels, session_start(records))
    return {number: side for (_, number), (side, _) in found.items()}


def test_only_windows_with_traffic_count():
    units = active_windows([record(0), record(59), record(200), {"log": "packet_filter", "ts": 1}])
    assert [number for _, number in units] == [0, 3]


def test_attack_windows_overlap_the_attack():
    records = [record(t) for t in (0, 70, 130, 190)]
    assert sides(records, [label("attack", 65, 125)]) == {
        0: "normal",
        1: "attack",
        2: "attack",
        3: "left out",
    }


def test_five_minutes_after_an_attack_are_left_out_and_then_it_is_normal_again():
    records = [record(t) for t in (0, 350, 430)]
    assert sides(records, [label("attack", 0, 50)]) == {0: "attack", 5: "left out", 7: "normal"}


def test_other_pairs_of_normal_clients_are_not_affected_by_an_attack():
    records = [record(0), record(0, "10.0.0.101")]
    labels = [label("attack", 0, 50), label("normal", 0, 50, "10.0.0.101")]
    found = truth(active_windows(records), labels, START)
    assert sorted(side for side, _ in found.values()) == ["attack", "normal"]


def test_a_name_lookup_by_an_attacker_is_left_out():
    records = [record(0), record(0, CLIENT, DNS)]
    found = truth(active_windows(records), [label("attack", 0, 50)], START)
    assert found[((SHOP, CLIENT), 0)][0] == "attack"
    assert found[((CLIENT, DNS), 0)][0] == "left out"


def test_an_alert_about_the_answer_belongs_to_the_same_pair():
    units = active_windows([record(0), record(130)])
    alert = {"source": SHOP, "destination": CLIENT, "time": START + 131}
    assert unit_of_alert(alert, units, START) == ((SHOP, CLIENT), 2)


def test_a_late_alert_belongs_to_the_window_before():
    units = active_windows([record(59.9)])
    alert = {"source": CLIENT, "destination": SHOP, "time": START + 59.9 + 60.2}
    assert unit_of_alert(alert, units, START + 59.9) == ((SHOP, CLIENT), 0)
    alert["source"] = "10.0.0.9"
    assert unit_of_alert(alert, units, START) is None
