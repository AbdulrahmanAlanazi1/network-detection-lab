"""Starts, uses and removes one copy of the lab, using Docker Compose."""

import json
import os
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).parent.parent
CLIENT_IMAGE = "detection-lab/client"
SERVERS = ["segment", "target", "ssh", "dns", "collector", "capture"]
SENSORS = ["suricata", "zeek"]

# What each program prints once it is really listening.
READY = {
    "ssh": "Server listening",
    "dns": "started, version",
    "capture": "listening on eth0",
    "suricata": "Engine started",
    "zeek": "listening on eth0",
}


class Stack:
    def __init__(self, project="detection-lab", net="10.77.0", live=False):
        self.project = project
        self.net = net
        self.services = SERVERS + (SENSORS if live else [])
        self.environment = {**os.environ, "LAB_PROJECT": project, "LAB_NET": net}

    def compose(self, *args, check=True):
        """Run Docker Compose and return what it printed."""
        # Naming every profile means that no container is ever left behind.
        command = ["docker", "compose", "--profile", "live", "--profile", "build-only", *args]
        result = subprocess.run(
            command, cwd=ROOT, env=self.environment, capture_output=True, text=True, check=False
        )
        if check and result.returncode:
            raise RuntimeError(f"{' '.join(command)} failed:\n{result.stderr}")
        return result.stdout

    def build(self):
        self.compose("build")

    def start(self, timeout=60):
        """Start the lab and wait until every service is listening."""
        self.compose("up", "--detach", "--no-build", *self.services)
        deadline = time.monotonic() + timeout
        waiting = {name for name in self.services if READY.get(name)}
        while waiting:
            waiting = {n for n in waiting if READY[n] not in self.compose("logs", n)}
            if waiting and time.monotonic() > deadline:
                raise RuntimeError(f"not ready after {timeout} seconds: {sorted(waiting)}")
            time.sleep(0.5)

    def start_client(self, host_number, *args):
        """Start a client at one address. Return the running process."""
        command = [
            "docker", "run", "--rm", "--label", f"lab-client={self.project}",
            "--network", f"{self.project}_lab",
            "--ip", f"{self.net}.{host_number}",
            "--env", f"LAB_DNS={self.net}.53",
            "--env", f"LAB_TARGET={self.net}.10",
            "--env", f"LAB_COLLECTOR={self.net}.20",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            CLIENT_IMAGE, *args,
        ]  # fmt: skip
        return subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
        )

    def stop(self):
        """Stop everything, which makes the sensors finish writing their logs."""
        self.compose("stop", "--timeout", "10")

    def copy(self, service, source, destination):
        self.compose("cp", f"{service}:{source}", str(destination))

    def remove(self):
        """Remove every container and the network, even after a crash."""
        find = ["docker", "ps", "-aq", "--filter", f"label=lab-client={self.project}"]
        found = subprocess.run(find, capture_output=True, text=True, check=False)
        clients = found.stdout.split()
        if clients:
            subprocess.run(["docker", "rm", "-f", *clients], capture_output=True, check=False)
        self.compose("down", "--timeout", "1", "--volumes", "--remove-orphans", check=False)


def sensor_image(name):
    """Return the exact pinned image that compose.yaml uses for a sensor."""
    config = json.loads(Stack().compose("config", "--format", "json"))
    return config["services"][name]["image"]
