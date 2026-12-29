"""Builds a session plan from a seed, so a session can be repeated and checked.

A plan lists episodes: who does what, from which address, and when. The runner
turns a plan into real traffic, and the labels come from the same plan, so the
answer key always matches what ran.

Nothing here touches the network. A plan is plain data that can be saved as JSON.
"""

import random
from dataclasses import asdict, dataclass, field

from traffic.attacks import ATTACKS, VERSIONS
from traffic.normal import ACTIVITIES

# Worst-case seconds each attack can take, loud and quiet, used only to decide
# how late in the session it may start so it still finishes. These are upper
# bounds from the longest gaps in traffic/attacks.py, not the typical time; the
# real timing comes from the activity itself. An estimate that is too low lets
# an episode start too late and be cut off when the session ends.
RUNTIME = {
    "port-scan": (60, 700),  # quiet: 15 ports x up to 45 s between them
    "ssh-guess": (60, 400),  # quiet: 6 guesses x up to 60 s, plus handshakes
    "sql-injection": (15, 180),  # quiet: 4 payloads x up to 40 s
    "page-discovery": (30, 320),  # quiet: 6 paths x up to 45 s
    "web-beacon": (260, 400),  # quiet: 8 beats x up to 45 s with jitter
    "dns-exfil": (30, 180),  # quiet: 6 queries x up to 25 s
}
NORMAL_RUNTIME = 380  # the longest: a health check, 12 beats x 30 s, or 9 slow checks x 40 s

# Ports to look for when checking an episode is really in the pcap. An empty
# list means "any port": a port scan touches hundreds, so it is matched on the
# host pair alone.
PORTS = {
    "port-scan": [],
    "ssh-guess": [22],
    "sql-injection": [80],
    "page-discovery": [80],
    "web-beacon": [80],
    "dns-exfil": [53],
    "cdn-names": [53],
    "ssh-login": [22],
    "ssh-job": [22],
    "database-retry": [],
}

# The last part of the server's address. Anything not listed goes to the shop, 10.
DEST_HOST = {"web-beacon": 20, "app-telemetry": 20, "dns-exfil": 53, "cdn-names": 53}

# Client addresses are drawn from this range, at random, so the address never
# says whether a client is normal or an attacker.
HOST_RANGE = range(100, 250)
TAIL = 40  # leave this many seconds after the last episode ends


@dataclass
class Episode:
    id: str
    kind: str  # "attack" or "normal"
    name: str
    technique: str | None
    version: str | None
    source_host: int
    start_offset: float
    estimated_seconds: int
    seed: int
    dest_host: int
    dest_ports: list

    def command(self):
        """The client command that runs this episode."""
        base = [self.kind, self.name, "--seed", str(self.seed)]
        return base + (["--version", self.version] if self.version else [])


@dataclass
class Plan:
    session_id: str
    seed: int
    kind: str
    net: str
    duration: int
    episodes: list = field(default_factory=list)

    def as_dict(self):
        return {**asdict(self), "episodes": [asdict(e) for e in self.episodes]}


def _place(rng, episodes_wanted, duration):
    """Give each wanted (kind, name, version, runtime) a host and a start time."""
    hosts = rng.sample(list(HOST_RANGE), len(episodes_wanted))
    placed = []
    for index, (kind, name, technique, version, runtime) in enumerate(episodes_wanted):
        latest = max(1, duration - runtime - TAIL)
        start = round(rng.uniform(1, latest), 1)
        episode_seed = rng.randrange(1, 10**6)
        dest_host = DEST_HOST.get(name, 10)
        placed.append(
            Episode(
                f"ep{index + 1:02d}",
                kind,
                name,
                technique,
                version,
                hosts[index],
                start,
                runtime,
                episode_seed,
                dest_host,
                PORTS.get(name, [80]),
            )
        )
    return sorted(placed, key=lambda e: e.start_offset)


def balanced_versions(seed):
    """Return two choices of version for all six attacks, each the opposite of the other.

    Each has three loud and three quiet attacks. Used together, they give every
    attack once in each version.
    """
    names = sorted(ATTACKS)
    loud = set(random.Random(seed).sample(names, len(names) // 2))
    first = {name: "loud" if name in loud else "quiet" for name in names}
    second = {name: "quiet" if name in loud else "loud" for name in names}
    return first, second


def build_plan(session_id, seed, kind, net="10.77.0", duration=900, versions=None):
    """Return a repeatable plan. kind is "attack" or "normal".

    An attack session has a random few attacks, or exactly those in versions,
    which is {attack: "loud" or "quiet"}.
    """
    rng = random.Random(seed)
    wanted = []

    # Normal activity runs in every session.
    for _ in range(rng.randint(6, 10)):
        name = rng.choice(sorted(ACTIVITIES))
        wanted.append(("normal", name, None, None, NORMAL_RUNTIME))

    if kind == "attack":
        if versions:
            chosen = sorted(versions.items())
        else:
            names = rng.sample(sorted(ATTACKS), rng.randint(3, 5))
            chosen = [(name, rng.choice(VERSIONS)) for name in names]
        for name, version in chosen:
            technique = ATTACKS[name][1]
            runtime = RUNTIME[name][0 if version == "loud" else 1]
            wanted.append(("attack", name, technique, version, runtime))

    rng.shuffle(wanted)
    episodes = _place(rng, wanted, duration)
    return Plan(session_id, seed, kind, net, duration, episodes)
