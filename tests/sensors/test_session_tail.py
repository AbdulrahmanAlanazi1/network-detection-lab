"""The capture must keep running until the session clock ends.

If the capture is stopped the moment the last episode's thread returns, that
episode's final packets are lost before the capture flushes them, and there is
no normal tail after the attacks. This runs a short real session whose last
episode is a fast web attack and checks that its packets are in the pcap.
"""

import subprocess

import pytest

from lab import session as session_module
from traffic.plan import Episode, Plan

pytestmark = pytest.mark.docker

NET = "10.77.9"


def packets_to_web(pcap, source):
    command = [
        "docker", "run", "--rm", "--network", "none", "--volume", f"{pcap.parent}:/d:ro",
        "--entrypoint", "tcpdump", "detection-lab/base",
        "-n", "-r", f"/d/{pcap.name}", f"src host {source} and dst host {NET}.10 and port 80",
    ]  # fmt: skip
    output = subprocess.run(command, capture_output=True, text=True, timeout=60, check=True).stdout
    return output.count("\n")


def test_last_episode_is_captured(tmp_path):
    # A long-ish idle gap before the final web attack, so the capture would stop
    # early under the old behaviour and lose the attack.
    episodes = [
        Episode("ep01", "normal", "browse", None, None, 111, 4.0, 60, 7, 10, [80]),
        Episode(
            "ep02", "attack", "page-discovery", "T1595.003", "loud", 112, 22.0, 30, 1, 10, [80]
        ),
    ]
    plan = Plan("tailtest", 1, "attack", NET, 30, episodes)
    session = session_module.run_session(plan, tmp_path, git_commit="test", build=False)

    last = session.runs[-1]
    assert last.episode.id == "ep02"
    assert last.exit_code == 0, last.output
    pcap = tmp_path / "session.pcap"
    assert pcap.exists()
    assert packets_to_web(pcap, f"{NET}.112") > 0, "the last episode's packets were not captured"
