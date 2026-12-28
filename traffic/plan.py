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

# Roughly how long each activity takes, loud and quiet, used only to fit
# episodes inside the session. The real timing comes from the activity itself.
RUNTIME = {
    "port-scan": (30, 480),
    "ssh-guess": (40, 330),
    "sql-injection": (10, 160),
    "page-discovery": (20, 300),
    "web-beacon": (250, 260),
    "dns-exfil": (10, 160),
}
NORMAL_RUNTIME = 240  # a safe upper estimate for any normal activity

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
}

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
        dest_host = {"web-beacon": 20, "dns-exfil": 53, "cdn-names": 53}.get(name, 10)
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


def build_plan(session_id, seed, kind, net="10.77.0", duration=900):
    """Return a repeatable plan. kind is "attack" or "normal"."""
    rng = random.Random(seed)
    wanted = []

    # Normal activity runs in every session.
    for _ in range(rng.randint(6, 10)):
        name = rng.choice(sorted(ACTIVITIES))
        wanted.append(("normal", name, None, None, NORMAL_RUNTIME))

    if kind == "attack":
        chosen = rng.sample(sorted(ATTACKS), rng.randint(3, 5))
        for name in chosen:
            version = rng.choice(VERSIONS)
            technique = ATTACKS[name][1]
            runtime = RUNTIME[name][0 if version == "loud" else 1]
            wanted.append(("attack", name, technique, version, runtime))

    rng.shuffle(wanted)
    episodes = _place(rng, wanted, duration)
    return Plan(session_id, seed, kind, net, duration, episodes)
