import random
import socket

from traffic import attacks


def test_port_scan_tries_300_different_ports(monkeypatch):
    tried = []

    def fake_connect(self, destination):
        tried.append(destination)
        return 0 if destination[1] % 2 else 111

    monkeypatch.setattr(socket.socket, "connect_ex", fake_connect)
    found = attacks.port_scan("10.77.0.10", random.Random(1))
    assert len(set(tried)) == 300
    assert {address for address, port in tried} == {"10.77.0.10"}
    assert found and all(port % 2 for port in found)
