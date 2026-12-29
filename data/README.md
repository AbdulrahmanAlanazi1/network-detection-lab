# Session data

Each session is one recorded run of the lab: real traffic captured to a pcap,
with an answer key that says exactly which attacks ran and when.

## What a session folder holds

- `session.pcap` — every packet that reached the servers during the session
- `labels.jsonl` — one line per episode: id, kind (attack or normal), attack
  type, ATT&CK technique, loud or quiet, source, destination, ports, and the
  start and end times (both as seconds into the session and as wall-clock time)
- `manifest.json` — the seed, the sensor image digests, the git commit, and the
  pcap's SHA-256 and size
- `plan.json` — the plan the session was built from, before it ran

The labels are the answer key. They live only here, in the session folder, which
no detector container ever mounts, so no detector can read the answers.

## Why the pcaps are not in git

The pcaps are large and are regenerated from the seeds, so git holds only the
seeds and hashes (`samples/dev-sessions.md` and `samples/test-sessions.md`) and
one small worked example (`samples/example-session/`). Create the full development set with:

    make sessions        # 20 sessions, 15 minutes each, into data/dev/
    make verify          # confirm every labelled episode is in its pcap

The 24 test sessions come from `make test-sessions`. The feature tables of both
sets are in `tables/`, so `make evaluate` needs no pcaps.

## Why there are 20 development sessions

The plan was about 12. In the first 12, no session happened to contain slow SSH
password guessing, so nothing could be learned about it. 20 is enough for every
attack to appear at least twice in both its loud and its quiet version.

## A note on session length

Each session is 15 minutes (900 seconds). The last attack is scheduled to end
well before then, so the capture holds a stretch of ordinary traffic after the
attacks, which the trailing features in later stages need.

The hashes in `samples/dev-sessions.md` are from these 15-minute sessions. A
single 15-minute session runs longer than one foreground command is allowed on
the project's cloud machine, so the development set is generated there as a
background job. `make sessions` produces 15-minute sessions on any machine.

The pcaps are not byte-for-byte reproducible. The plan from a seed is fixed, but
the real timing of packets varies a little from run to run, so `make reproduce`
gives sessions that match in structure, not identical files or hashes.
