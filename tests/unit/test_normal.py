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
    monkeypatch.setattr(
        wire, "ssh_login_fails", lambda address, *a, **k: seen.append(address) or False
    )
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


def test_ssh_user_gets_in_at_the_end(monkeypatch):
    for seed in range(20):
        passwords = []
        monkeypatch.setattr(wire, "ssh_login_fails", lambda a, u, p, s=passwords: s.append(p))
        normal.ssh_login(Targets(), random.Random(seed))
        assert passwords[-1] == "sunshine1"
        assert "sunshine1" not in passwords[:-1]


def test_every_attacked_service_also_has_normal_users(no_network):
    """If only attackers used a server, any contact with it would give them away."""
    for name in normal.ACTIVITIES:
        normal.ACTIVITIES[name](Targets(), random.Random(1))
    assert set(no_network) == LAB_ADDRESSES


def everything_sent(monkeypatch, name, seeds):
    """Run an activity many times and return the arguments of each network action."""
    sent = []
    for action in ("http_request", "dns_query", "port_is_open", "ssh_login_fails"):
        monkeypatch.setattr(wire, action, lambda *a, **k: sent.append(a) or (200, 1))
    for seed in range(seeds):
        normal.ACTIVITIES[name](Targets(), random.Random(seed))
    return sent


def test_some_honest_searches_contain_quotes_and_are_long(monkeypatch):
    searches = [args[2] for args in everything_sent(monkeypatch, "odd-search", 20)]
    assert any("%27" in path for path in searches)
    assert max(map(len, searches)) > 60


def test_content_network_names_are_sometimes_short(monkeypatch):
    lengths = [len(args[1].split(".")[0]) for args in everything_sent(monkeypatch, "cdn-names", 20)]
    assert min(lengths) <= 8 and max(lengths) >= 30


def test_telemetry_sizes_vary_around_the_size_of_a_beacon(monkeypatch):
    sizes = [len(args[4]) for args in everything_sent(monkeypatch, "app-telemetry", 20)]
    assert min(sizes) < 26 < max(sizes)


def test_database_retry_never_tries_enough_ports_to_be_a_scan(monkeypatch):
    for _ in range(20):
        ports = {args[1] for args in everything_sent(monkeypatch, "database-retry", 1)}
        assert 1 <= len(ports) <= 3


def test_scheduled_ssh_job_always_has_the_right_password(monkeypatch):
    assert {args[2] for args in everything_sent(monkeypatch, "ssh-job", 5)} == {"sunshine1"}
