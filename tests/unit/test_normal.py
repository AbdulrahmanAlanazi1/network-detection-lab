"""Normal activities must stay in the lab and resemble the attacks they shadow."""

import random

import pytest

from traffic import normal, wire
from traffic.targets import Targets

LAB_ADDRESSES = {"10.77.0.10", "10.77.0.20", "10.77.0.53"}


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    seen = []
    monkeypatch.setattr(wire, "sleep", lambda *a: None)
    monkeypatch.setattr(
        wire, "port_is_open", lambda address, *a, **k: seen.append(address) or False
    )
    monkeypatch.setattr(
        wire, "http_request", lambda address, *a, **k: seen.append(address) or (200, 10)
    )
    monkeypatch.setattr(wire, "dns_query", lambda server, *a, **k: seen.append(server) or True)
    return seen


@pytest.mark.parametrize("name", sorted(normal.ACTIVITIES))
def test_activity_stays_in_the_lab(no_network, name):
    normal.ACTIVITIES[name](Targets(), random.Random(1))
    assert no_network and set(no_network) <= LAB_ADDRESSES


def test_mistyped_login_ends_with_the_right_password(monkeypatch):
    bodies = []
    monkeypatch.setattr(wire, "sleep", lambda *a: None)
    monkeypatch.setattr(
        wire, "http_request", lambda a, n, p, m="GET", body=None: bodies.append(body) or (200, 1)
    )
    normal.mistyped_login(Targets(), random.Random(1))
    assert bodies[-1].endswith("lab-alice-pass")
    assert all("wrong" in b for b in bodies[:-1])


def test_odd_search_uses_the_sql_words(monkeypatch):
    paths = []
    monkeypatch.setattr(wire, "sleep", lambda *a: None)
    monkeypatch.setattr(wire, "http_request", lambda a, n, p, **k: paths.append(p) or (200, 1))
    normal.odd_search(Targets(), random.Random(1))
    assert any("union" in p or "select" in p for p in paths)
