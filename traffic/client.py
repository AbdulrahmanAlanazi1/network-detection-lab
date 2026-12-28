"""Runs one activity inside a client container.

    client check                                 run the safety checks and stop
    client normal browse --seed 1
    client attack port-scan --seed 1 --version loud

The safety checks run before any activity, so nothing can act on an
unisolated network.
"""

import argparse
import os
import random
import sys
from pathlib import Path

from traffic import safety
from traffic.attacks import ATTACKS, LOUD, VERSIONS
from traffic.normal import ACTIVITIES
from traffic.targets import Targets

REFUSED = 3  # exit code when a safety check fails


def build_parser():
    parser = argparse.ArgumentParser(prog="client")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check")
    normal = commands.add_parser("normal")
    normal.add_argument("activity", choices=sorted(ACTIVITIES))
    normal.add_argument("--seed", type=int, required=True)
    attack = commands.add_parser("attack")
    attack.add_argument("activity", choices=sorted(ATTACKS))
    attack.add_argument("--seed", type=int, required=True)
    attack.add_argument("--version", choices=VERSIONS, default=LOUD)
    return parser


def point_dns_at_the_lab():
    """Resolve names through the lab's DNS server, if one is given."""
    if server := os.environ.get("LAB_DNS"):
        Path("/etc/resolv.conf").write_text(f"nameserver {server}\n")


def main(argv=None):
    args = build_parser().parse_args(argv)
    point_dns_at_the_lab()
    try:
        safety.require_safe_lab()
    except safety.UnsafeError as error:
        print(f"REFUSED: {error}", file=sys.stderr)
        return REFUSED
    if args.command == "check":
        print("safe: the lab is isolated")
        return 0

    targets = Targets()
    rng = random.Random(args.seed)
    if args.command == "attack":
        run, _ = ATTACKS[args.activity]
        result = run(targets, rng, args.version)
    else:
        result = ACTIVITIES[args.activity](targets, rng)
    print(f"{args.activity} finished: {result}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
