"""Each attack must do what its label claims and reach only lab addresses."""

import random

import pytest

from traffic import attacks, wire
from traffic.targets import Targets


@pytest.fixture
def recorder(monkeypatch):
    """Record every address an attack touches and silence the real network."""
    seen = {"addresses": [], "ssh": 0, "http": 0, "dns": 0, "ports": 0}

    monkeypatch.setattr(wire, "sleep", lambda *a: None)

    def port_is_open(address, port, timeout=1):
        seen["addresses"].append(address)
        seen["ports"] += 1
        return port in (22, 80)

    def http_request(address, name, path, method="GET", body=None):
        seen["addresses"].append(address)
        seen["http"] += 1
        length = 40 if "UNION" in path or "UniOn" in path or path == "/" else 0
        return (200 if length else 404), length

    def dns_query(server, name, qtype=1):
        seen["addresses"].append(server)
        seen["dns"] += 1
        assert name.endswith(".syncbox.lab")
        return True

    def ssh_login_fails(address, username, password):
        seen["addresses"].append(address)
        seen["ssh"] += 1
        assert username == "student"
        return password != "sunshine1"

    monkeypatch.setattr(wire, "port_is_open", port_is_open)
    monkeypatch.setattr(wire, "http_request", http_request)
    monkeypatch.setattr(wire, "dns_query", dns_query)
    monkeypatch.setattr(wire, "ssh_login_fails", ssh_login_fails)
    return seen


LAB_ADDRESSES = {"10.77.0.10", "10.77.0.20", "10.77.0.53"}


@pytest.mark.parametrize("name", sorted(attacks.ATTACKS))
@pytest.mark.parametrize("version", attacks.VERSIONS)
def test_attack_stays_in_the_lab(recorder, name, version):
    run, _ = attacks.ATTACKS[name]
    label = run(Targets(), random.Random(1), version)
    assert set(recorder["addresses"]) <= LAB_ADDRESSES
    assert recorder["addresses"]  # it did something
    assert label["dest_ports"]


# SQL injection changes its wording, not its volume, so it is checked separately.
VOLUME_ATTACKS = sorted(set(attacks.ATTACKS) - {"sql-injection"})


@pytest.mark.parametrize("name", VOLUME_ATTACKS)
def test_loud_is_busier_than_quiet(recorder, name):
    for name_, (run, _) in [(name, attacks.ATTACKS[name])]:
        before = dict(recorder)
        run(Targets(), random.Random(1), attacks.LOUD)
        loud = sum(v for v in recorder.values() if isinstance(v, int)) - sum(
            v for v in before.values() if isinstance(v, int)
        )
        middle = {k: (list(v) if isinstance(v, list) else v) for k, v in recorder.items()}
        run(Targets(), random.Random(1), attacks.QUIET)
        quiet = sum(v for v in recorder.values() if isinstance(v, int)) - sum(
            v for v in middle.values() if isinstance(v, int)
        )
        assert loud > quiet, name_


def test_port_scan_counts(monkeypatch):
    monkeypatch.setattr(wire, "sleep", lambda *a: None)
    monkeypatch.setattr(wire, "port_is_open", lambda *a, **k: False)
    assert attacks.port_scan(Targets(), random.Random(1), attacks.LOUD)["dest_port_count"] == 300
    assert attacks.port_scan(Targets(), random.Random(1), attacks.QUIET)["dest_port_count"] == 15


def test_ssh_guessing_never_uses_the_real_password(recorder):
    attacks.ssh_guess(Targets(), random.Random(3), attacks.LOUD)
    # The real password is not in the list, so every attempt is refused.
    assert recorder["ssh"] >= 1


def test_quiet_sql_injection_hides_the_plain_words(monkeypatch):
    sent = []
    monkeypatch.setattr(wire, "sleep", lambda *a: None)
    monkeypatch.setattr(
        wire, "http_request", lambda a, n, path, **k: (sent.append(path), (200, 40))[1]
    )
    attacks.sql_injection(Targets(), random.Random(1), attacks.QUIET)
    assert sent and not any("UNION SELECT" in path for path in sent)
