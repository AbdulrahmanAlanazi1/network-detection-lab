"""A short tour: one normal user, one port scan, two live sensors.

Run it with "make demo". Results stay in out/demo until "make clean".
"""

import argparse
import random
import shutil

from lab.stack import ROOT, Stack

OUTPUT = ROOT / "out" / "demo"


def count_zeek_records(folder):
    """Count the lines in each Zeek log, leaving out the # header lines."""
    counts = {}
    for log in sorted(folder.glob("*.log")):
        lines = log.read_text(errors="replace").splitlines()
        counts[log.stem] = sum(not line.startswith("#") for line in lines)
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=random.randrange(10**6))
    seed = parser.parse_args().seed

    # Any address can be the attacker, so an address never gives it away.
    user, attacker = random.Random(seed).sample(range(100, 250), 2)
    lab = Stack(live=True)
    shutil.rmtree(OUTPUT, ignore_errors=True)
    OUTPUT.mkdir(parents=True)
    try:
        print("Building the images...", flush=True)
        lab.build()
        print("Starting the lab, Suricata and Zeek...", flush=True)
        lab.start()
        print(
            f"Seed {seed}: user is {lab.net}.{user}, attacker is {lab.net}.{attacker}", flush=True
        )
        clients = [
            lab.start_client(user, "normal", "browse", "--seed", str(seed)),
            lab.start_client(attacker, "attack", "port-scan", "--seed", str(seed)),
        ]
        for client in clients:
            text = client.communicate(timeout=120)[0]
            print("  " + text.strip())
            if client.returncode:
                raise SystemExit("A client failed, so the demo stopped.")
        lab.stop()
        lab.copy("suricata", "/var/log/suricata/fast.log", OUTPUT)
        lab.copy("zeek", "/logs", OUTPUT / "zeek")
        lab.copy("capture", "/session.pcap", OUTPUT)
    finally:
        print("Cleaning up...", flush=True)
        lab.remove()

    print("\nSuricata alerts:")
    print((OUTPUT / "fast.log").read_text() or "  none\n")
    print("Zeek records (its alert scripts come in a later stage):")
    for name, count in count_zeek_records(OUTPUT / "zeek").items():
        print(f"  {name}: {count}")
    print(f"\nPacket capture and logs: {OUTPUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
