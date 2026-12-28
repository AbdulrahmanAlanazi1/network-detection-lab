"""Runs one activity inside a client container.

client check                   run the safety checks and stop
client normal browse --seed 1
client attack port-scan --seed 1
"""

import argparse
import os
import random
import sys
from pathlib import Path

from traffic import safety
from traffic.attacks import ATTACKS
from traffic.normal import ACTIVITIES

REFUSED = 3  # exit code when a safety check fails


def main():
    parser = argparse.ArgumentParser(prog="client")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check")
    for command, choices in (("normal", ACTIVITIES), ("attack", ATTACKS)):
        subparser = commands.add_parser(command)
        subparser.add_argument("activity", choices=sorted(choices))
        subparser.add_argument("--seed", type=int, required=True)
    args = parser.parse_args()

    if server := os.environ.get("LAB_DNS"):
        Path("/etc/resolv.conf").write_text(f"nameserver {server}\n")

    try:
        address = safety.require_safe_lab()
    except safety.UnsafeError as error:
        print(f"REFUSED: {error}", file=sys.stderr)
        return REFUSED
    if args.command == "check":
        print("safe: the lab is isolated")
        return 0

    activity = {**ACTIVITIES, **ATTACKS}[args.activity]
    result = activity(address, random.Random(args.seed))
    print(f"{args.activity} finished: {result}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
