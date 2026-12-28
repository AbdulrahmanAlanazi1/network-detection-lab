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


def zeek_alerts(folder):
    """Return the messages of the alerts raised by our Zeek scripts."""
    log = folder / "notice.log"
    if not log.exists():
        return []
    lines = log.read_text().splitlines()
    names = next(line for line in lines if line.startswith("#fields")).split("\t")[1:]
    rows = [dict(zip(names, line.split("\t"))) for line in lines if not line.startswith("#")]
    return [f"{row['note']}  {row['msg']}" for row in rows if row["note"].startswith("Lab")]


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
    print("Zeek alerts:")
    print("\n".join(zeek_alerts(OUTPUT / "zeek")) or "  none")
    print("\nZeek records:")
    for name, count in count_zeek_records(OUTPUT / "zeek").items():
        print(f"  {name}: {count}")
    print(f"\nPacket capture and logs: {OUTPUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
