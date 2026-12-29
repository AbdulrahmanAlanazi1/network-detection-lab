"""Creates a set of recorded sessions, so the detectors have data to work on.

Each session gets its own seed, its own subnet and its own Compose project, so
sessions can run side by side. The runner is resumable: a session whose
manifest already exists is skipped, so you can stop and start again.

    python3 -m lab.make_sessions --stage dev --count 20 --duration 900 --jobs 4

Development and test sessions are built the same way but with different seeds
and folders. Test sessions are only created once the detectors
are frozen, under the git tag detectors-frozen.
"""

import argparse
import concurrent.futures
import subprocess
import sys
from pathlib import Path

from lab.session import run_session
from lab.stack import ROOT, Stack
from traffic.plan import balanced_versions, build_plan

# One development session in three has no attacks, and one test session in two.
# The test needs more normal traffic, because false alarms are rare.
NORMAL_EVERY = {"dev": 3, "test": 2}
BASE_SEED = {"dev": 1000, "test": 5000}


def git_commit():
    try:
        out = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True
        )
        return out.stdout.strip()
    except subprocess.CalledProcessError:
        return "unknown"


def plan_for(stage, index, duration):
    """Build the plan for one session: its seed, subnet and whether it attacks."""
    seed = BASE_SEED[stage] + index
    kind = "normal" if index % NORMAL_EVERY[stage] == 0 else "attack"
    versions = None
    if stage == "test" and kind == "attack":
        # Every attack session has all six attacks. Two attack sessions in a row
        # share a draw and use opposite versions, so each attack is loud exactly
        # as often as it is quiet.
        order = index // 2
        versions = balanced_versions(BASE_SEED[stage] + order // 2)[order % 2]
    net = f"10.77.{index + 1}"  # a distinct /24 per session, all inside 10.77.0.0/16
    return build_plan(f"{stage}-{index:02d}", seed, kind, net, duration, versions)


def make_sessions(stage, count, duration, jobs, out_root):
    """Create the sessions that are not already there. Return the list made."""
    out_root = Path(out_root)
    commit = git_commit()
    Stack().build()  # build the images once; the sessions reuse them

    todo = []
    for index in range(count):
        plan = plan_for(stage, index, duration)
        folder = out_root / plan.session_id
        if (folder / "manifest.json").exists():
            print(f"skip {plan.session_id}: already done")
            continue
        todo.append((plan, folder))

    made = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
        futures = {
            pool.submit(run_session, plan, folder, commit, False): plan.session_id
            for plan, folder in todo
        }
        for future in concurrent.futures.as_completed(futures):
            name = futures[future]
            future.result()
            made.append(name)
            print(f"done {name} ({len(made)}/{len(todo)})")
    return made


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", choices=sorted(BASE_SEED), default="dev")
    parser.add_argument("--count", type=int, default=20)
    parser.add_argument("--duration", type=int, default=900, help="session length in seconds")
    parser.add_argument("--jobs", type=int, default=1, help="sessions to run at once")
    parser.add_argument("--out", default=None)
    args = parser.parse_args(argv)
    out_root = args.out or (ROOT / "data" / args.stage)
    made = make_sessions(args.stage, args.count, args.duration, args.jobs, out_root)
    print(f"\nMade {len(made)} new session(s) under {out_root}.")
    print(f"Check them with:  python3 -m lab.verify {out_root}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
