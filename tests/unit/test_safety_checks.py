"""Each safety check must refuse on its own, without needing Docker."""

import errno
import socket

import pytest

from traffic import safety


def resolve_to(*addresses):
    def fake(name, port, **options):
        return [(None, None, None, "", (address, port)) for address in addresses]

    return fake


@pytest.mark.parametrize("addresses", [("8.8.8.8",), ("10.77.0.10", "192.168.1.5"), ("::1",)])
def test_refuses_a_target_outside_the_lab(monkeypatch, addresses):
    monkeypatch.setattr(safety.socket, "getaddrinfo", resolve_to(*addresses))
    with pytest.raises(safety.UnsafeError, match="outside"):
        safety.check_target()


def test_refuses_an_unknown_name(monkeypatch):
    def fail(*args, **options):
        raise socket.gaierror("unknown")

    monkeypatch.setattr(safety.socket, "getaddrinfo", fail)
    with pytest.raises(safety.UnsafeError, match="cannot find"):
        safety.check_target()


def test_accepts_a_target_inside_the_lab(monkeypatch):
    monkeypatch.setattr(safety.socket, "getaddrinfo", resolve_to("10.77.0.10"))
    assert safety.check_target() == "10.77.0.10"


@pytest.mark.parametrize("error", [None, errno.ETIMEDOUT, errno.ECONNREFUSED, errno.EHOSTUNREACH])
def test_refuses_if_packets_could_leave(monkeypatch, error):
    monkeypatch.setattr(safety, "connection_error", lambda *args: error)
    with pytest.raises(safety.UnsafeError, match="route"):
        safety.check_no_internet()


def test_refuses_if_only_one_outside_address_is_reachable(monkeypatch):
    monkeypatch.setattr(
        safety,
        "connection_error",
        lambda family, *args: None if family == socket.AF_INET6 else errno.ENETUNREACH,
    )
    with pytest.raises(safety.UnsafeError, match="route"):
        safety.check_no_internet()


def test_accepts_no_route(monkeypatch):
    monkeypatch.setattr(safety, "connection_error", lambda *args: errno.ENETUNREACH)
    safety.check_no_internet()


@pytest.mark.parametrize("error", [None, errno.ECONNREFUSED])
def test_refuses_if_the_host_answers(monkeypatch, error):
    monkeypatch.setattr(safety, "connection_error", lambda *args: error)
    with pytest.raises(safety.UnsafeError, match="host"):
        safety.check_host_is_hidden("10.77.0.10")
