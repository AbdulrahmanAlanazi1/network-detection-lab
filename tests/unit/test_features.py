import pytest

from ml.features import FEATURES, LEFT_OUT, feature_rows, gaps

CLIENT, SHOP, DNS = "10.0.0.100", "10.0.0.10", "10.0.0.53"


def conn(time, port=80, state="SF", destination=SHOP, client=CLIENT):
    return {
        "log": "conn", "ts": 1000.0 + time, "id.orig_h": client, "id.resp_h": destination,
        "id.resp_p": port, "conn_state": state,
    }  # fmt: skip


def http(time, uri, status=200, body=0):
    return conn(time) | {
        "log": "http", "uri": uri, "status_code": status, "request_body_len": body
    }  # fmt: skip


def only_row(records):
    (row,) = feature_rows(records).values()
    return row


def test_every_row_has_exactly_the_listed_features():
    assert list(only_row([conn(0)])) == FEATURES + LEFT_OUT


def test_scan_shows_many_ports_and_refusals():
    row = only_row([conn(i, port=100 + i, state="REJ") for i in range(9)] + [conn(9)])
    assert (row["different_ports"], row["refused_share"]) == (10, 0.9)
    assert row["refused_ports_5m"] == 9


def test_five_minute_features_see_earlier_windows_but_never_later_ones():
    records = [conn(t, port=t + 1, state="REJ") for t in (0, 100, 250, 400)]
    rows = {number: row["refused_ports_5m"] for (_, number), row in feature_rows(records).items()}
    assert rows == {0: 1, 1: 2, 4: 3, 6: 2}


def test_pairs_do_not_mix():
    rows = feature_rows([conn(0), conn(1), conn(2, client="10.0.0.101")])
    assert sorted(row["connections"] for row in rows.values()) == [1, 2]


def test_web_features():
    row = only_row([http(0, "/search?q=x%27+OR+1", body=9), http(1, "/a", 404), http(2, "/a", 404)])
    assert row["web_requests"] == 3
    assert row["missing_page_share"] == row["different_page_share"] == pytest.approx(2 / 3)
    assert row["longest_search"] == len("x' OR 1")
    assert row["symbol_share"] == pytest.approx(1 / 7)
    assert row["posted_bytes"] == 9


def test_dns_features_count_each_name_once():
    lookup = conn(0, port=53, destination=DNS) | {"log": "dns", "query": "abcd.shop.lab"}
    row = only_row([lookup, lookup | {"ts": 1001.0}, lookup | {"query": "shop.lab"}])
    assert row["dns_queries"] == 3
    assert row["dns_characters_5m"] == 4


def test_a_timer_is_even_and_a_person_is_not():
    assert gaps([0, 20, 40, 60]) == (20, 0)
    assert gaps([0, 1, 30, 32])[1] > 0.5
    assert gaps([5]) == (300.0, 1.0)
    assert gaps([0, 20]) == (20, 1.0)


def test_addresses_and_clock_times_do_not_change_the_features():
    records = [conn(t, port=t + 1) for t in (0, 30, 90)]
    moved = [
        r | {"ts": r["ts"] + 86400, "id.orig_h": "10.9.9.1", "id.resp_h": "10.9.9.2"}
        for r in records
    ]
    assert list(feature_rows(records).values()) == list(feature_rows(moved).values())
