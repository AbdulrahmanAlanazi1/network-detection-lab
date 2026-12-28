"""Prove, with real containers, that the attack runner refuses unsafe networks.

Nothing here can attack anything outside the lab: the checks run first, and
every unsafe case must stop with the "refused" exit code.
"""

import subprocess
import uuid

import pytest

from traffic.client import REFUSED

pytestmark = pytest.mark.docker
ATTACK = ["attack", "port-scan", "--seed", "1"]
ISOLATED = "com.docker.network.bridge.gateway_mode_ipv4=isolated"


def docker(*args):
    return subprocess.run(
        ["docker", *args], check=False, capture_output=True, text=True, timeout=60
    )


@pytest.fixture(scope="module", autouse=True)
def client_image():
    built = docker(
        "build",
        "-q",
        "-f",
        "lab/Dockerfile",
        "--target",
        "client",
        "-t",
        "detection-lab/client",
        ".",
    )
    assert built.returncode == 0, built.stderr


@pytest.fixture
def make_network():
    names = []

    def make(subnet, *options):
        name = f"refusal-test-{uuid.uuid4().hex[:8]}"
        result = docker("network", "create", "--subnet", subnet, *options, name)
        assert result.returncode == 0, result.stderr
        names.append(name)
        return name

    yield make
    for name in names:
        docker("network", "rm", name)


def attack(network, target):
    return docker(
        "run", "--rm", "--network", network, "--add-host", f"shop.lab:{target}",
        "detection-lab/client", *ATTACK,
    )  # fmt: skip


def test_refuses_a_target_outside_the_lab(make_network):
    network = make_network("10.77.251.0/24", "--internal", "-o", ISOLATED)
    result = attack(network, "192.0.2.1")
    assert result.returncode == REFUSED
    assert "outside" in result.stderr


def test_refuses_when_there_is_a_route_out(make_network):
    network = make_network("10.77.252.0/24")
    result = attack(network, "10.77.252.10")
    assert result.returncode == REFUSED
    assert "route" in result.stderr


def test_refuses_when_the_host_answers(make_network):
    network = make_network("10.77.253.0/24", "--internal")
    result = attack(network, "10.77.253.10")
    assert result.returncode == REFUSED
    assert "host answers" in result.stderr


def test_attack_has_no_target_option():
    result = docker(
        "run", "--rm", "--network", "none", "detection-lab/client", *ATTACK, "--target", "x"
    )
    assert result.returncode == 2
    assert "unrecognized arguments" in result.stderr
