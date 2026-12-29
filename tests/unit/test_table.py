import pytest

from evaluation.table import load, save, unit_rows
from ml.features import FEATURES

CLIENT, SHOP = "10.0.0.100", "10.0.0.10"
MANIFEST = {"kind": "attack", "duration": 900}
LABEL = {
    "kind": "attack", "attack_type": "port-scan", "version": "loud", "episode_id": "ep01",
    "source": CLIENT, "destination": SHOP, "start_epoch": 1010.0, "end_epoch": 1030.0,
}  # fmt: skip


def conn(time):
    return {
        "log": "conn", "ts": time, "id.orig_h": CLIENT, "id.resp_h": SHOP, "id.resp_p": 80,
        "conn_state": "SF",
    }  # fmt: skip


def alert(time, source=CLIENT, destination=SHOP):
    return {"time": time, "rule": "1000001", "source": source, "destination": destination}


def test_alert_and_times_land_on_the_right_row():
    rows = unit_rows("s", MANIFEST, [LABEL], [conn(1000), conn(1020)], [alert(1025), alert(1022)])
    (row,) = rows
    assert (row["side"], row["rules"]) == ("attack", "1000001")
    assert (row["first_alert"], row["window_end"]) == (12.0, 50.0)


def test_an_alert_that_fits_no_traffic_is_an_error():
    with pytest.raises(ValueError, match="belongs to no traffic"):
        unit_rows("s", MANIFEST, [LABEL], [conn(1000)], [alert(1001, source="10.0.0.9")])


def test_table_survives_saving_and_holds_no_addresses(tmp_path):
    rows = unit_rows("s", MANIFEST, [LABEL], [conn(1000)], [])
    save(rows, tmp_path / "t.csv")
    assert "10.0.0" not in (tmp_path / "t.csv").read_text()
    (loaded,) = load(tmp_path / "t.csv")
    assert loaded["window_end"] == 50.0 and loaded["first_alert"] is None
    assert all(loaded[name] == rows[0][name] for name in FEATURES)
